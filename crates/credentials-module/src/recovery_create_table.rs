use std::{
    collections::VecDeque,
    fmt,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

pub(crate) use credentials_core::recovery::ConfirmedRecoveryKeyState as RecoveryBaseline;
use credentials_core::recovery::{RecoveryChangeActor, RecoveryFileKind, RecoveryKey};
use tokio::sync::watch;

use crate::recovery_create_route::Refusal;

pub(crate) const CREATE_REQUEST_LIFETIME_LIMIT_MS: u64 = 600_000;
const CREATE_REQUESTS_MAX: usize = 4;
const CREATE_FILES_MAX: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreateSurface {
    Desktop,
    Admin,
}

impl CreateSurface {
    pub(crate) fn for_actor(actor: RecoveryChangeActor) -> Self {
        match actor {
            RecoveryChangeActor::RouteAdmin => Self::Admin,
            _ => Self::Desktop,
        }
    }
}

pub(crate) struct CreateRequest {
    pub(crate) key: RecoveryKey,
    pub(crate) replace: bool,
    pub(crate) baseline: RecoveryBaseline,
    pub(crate) files: Vec<RecoveryFileKind>,
    #[cfg(test)]
    lifetime: std::sync::Arc<()>,
}

impl fmt::Debug for CreateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateRequest").finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Entry {
    id: String,
    surface: CreateSurface,
    prepared_at: Instant,
    request: CreateRequest,
}

impl Entry {
    fn deadline(&self) -> Instant {
        self.prepared_at + Duration::from_millis(CREATE_REQUEST_LIFETIME_LIMIT_MS)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DuplicateRequestId;

/// In-memory create requests shared by the desktop and admin surfaces.
/// The table owns each unclaimed key; recovery words are never stored here.
pub(crate) struct CreateRequests {
    entries: Mutex<VecDeque<Entry>>,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    changed: watch::Sender<()>,
}

impl fmt::Debug for CreateRequests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateRequests").finish_non_exhaustive()
    }
}

impl Default for CreateRequests {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
            clock: Box::new(|| tokio::time::Instant::now().into_std()),
            changed: watch::channel(()).0,
        }
    }
}

impl CreateRequests {
    fn lock(&self) -> MutexGuard<'_, VecDeque<Entry>> {
        self.entries.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn lock_open(&self) -> (Instant, MutexGuard<'_, VecDeque<Entry>>) {
        let mut entries = self.lock();
        let now = (self.clock)();
        let len = entries.len();
        Self::prune_expired(&mut entries, now);
        if entries.len() != len {
            self.changed.send_replace(());
        }
        (now, entries)
    }

    fn prune_expired(entries: &mut VecDeque<Entry>, now: Instant) {
        entries.retain(|entry| entry.deadline() > now);
    }

    pub(crate) fn insert(
        &self,
        id: String,
        key: RecoveryKey,
        replace: bool,
        baseline: RecoveryBaseline,
        surface: CreateSurface,
    ) -> Result<(), DuplicateRequestId> {
        let (prepared_at, mut entries) = self.lock_open();
        if entries.iter().any(|entry| entry.id == id) {
            return Err(DuplicateRequestId);
        }
        if entries.len() == CREATE_REQUESTS_MAX {
            entries.pop_front();
        }
        entries.push_back(Entry {
            id,
            surface,
            prepared_at,
            request: CreateRequest {
                key,
                replace,
                baseline,
                files: Vec::new(),
                #[cfg(test)]
                lifetime: Default::default(),
            },
        });
        self.changed.send_replace(());
        Ok(())
    }

    pub(crate) fn take(&self, id: &str, surface: CreateSurface) -> Option<CreateRequest> {
        let (_, mut entries) = self.lock_open();
        let position = entries
            .iter()
            .position(|entry| entry.id == id && entry.surface == surface)?;
        let entry = entries.remove(position)?;
        self.changed.send_replace(());
        Some(entry.request)
    }

    pub(crate) fn with_open<T>(
        &self,
        id: &str,
        surface: CreateSurface,
        action: impl FnOnce(&RecoveryKey, Duration) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let (now, entries) = self.lock_open();
        let entry = entries
            .iter()
            .find(|entry| entry.id == id && entry.surface == surface)
            .ok_or(Refusal::RequestUnknown)?;
        action(&entry.request.key, entry.deadline() - now)
    }

    fn with_file_slot<T>(
        &self,
        id: &str,
        surface: CreateSurface,
        action: impl FnOnce(&mut CreateRequest) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let (_, mut entries) = self.lock_open();
        let entry = entries
            .iter_mut()
            .find(|entry| entry.id == id && entry.surface == surface)
            .ok_or(Refusal::RequestUnknown)?;
        if entry.request.files.len() >= CREATE_FILES_MAX {
            return Err(Refusal::FileLimitReached);
        }
        action(&mut entry.request)
    }

    pub(crate) fn copy_key_for_file(
        &self,
        id: &str,
        surface: CreateSurface,
    ) -> Result<RecoveryKey, Refusal> {
        self.with_file_slot(id, surface, |request| {
            Ok(RecoveryKey::new(*request.key.expose()))
        })
    }

    /// Record the file only after the supplied action succeeds, before confirm can take the entry.
    pub(crate) fn record_file<T>(
        &self,
        id: &str,
        surface: CreateSurface,
        kind: RecoveryFileKind,
        action: impl FnOnce(&RecoveryKey) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        self.with_file_slot(id, surface, |request| {
            let result = action(&request.key)?;
            request.files.push(kind);
            Ok(result)
        })
    }

    pub(crate) fn sweep(&self, now: Instant) {
        let mut entries = self.lock();
        Self::prune_expired(&mut entries, now);
        self.changed.send_replace(());
    }

    /// Run one deadline-driven sweeper for this table for the lifetime of the daemon.
    pub(crate) async fn run_sweeper(&self) {
        let mut changed = self.changed.subscribe();
        loop {
            let deadline = {
                let (_, entries) = self.lock_open();
                // Acknowledge the changes covered by this snapshot under the same
                // lock, so the next update can't be missed and a sweep doesn't
                // wake the task again for its own update.
                changed.borrow_and_update();
                entries.iter().map(Entry::deadline).min()
            };
            if let Some(deadline) = deadline {
                tokio::select! {
                    _ = changed.changed() => {},
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                        self.sweep((self.clock)());
                    }
                }
            } else {
                let _ = changed.changed().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::pin,
        sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering},
            Arc, Barrier, Weak,
        },
        task::{Context, Wake, Waker},
    };

    use credentials_core::recovery::encode_words;
    use tokio::{sync::Notify, time::Instant as TokioInstant};

    use super::*;

    fn add(requests: &CreateRequests, id: &str) {
        requests
            .insert(
                id.into(),
                RecoveryKey::new([42; 32]),
                false,
                RecoveryBaseline::NoKey,
                CreateSurface::Desktop,
            )
            .unwrap();
    }

    fn open_ids(requests: &CreateRequests) -> Vec<String> {
        requests
            .lock()
            .iter()
            .map(|entry| entry.id.clone())
            .collect()
    }

    // The test keeps only a weak reference, so it can observe the owning request
    // dropping without retaining the key or inspecting its freed memory.
    fn lifetime(requests: &CreateRequests, id: &str) -> Weak<()> {
        let entries = requests.lock();
        let entry = entries.iter().find(|entry| entry.id == id).unwrap();
        Arc::downgrade(&entry.request.lifetime)
    }

    fn clocked() -> (CreateRequests, Arc<AtomicU64>) {
        let start = Instant::now();
        let elapsed_ms = Arc::new(AtomicU64::new(0));
        let clock_ms = Arc::clone(&elapsed_ms);
        let requests = CreateRequests {
            clock: Box::new(move || {
                start + Duration::from_millis(clock_ms.load(Ordering::Relaxed))
            }),
            ..CreateRequests::default()
        };
        (requests, elapsed_ms)
    }

    #[test]
    fn create_requests_hold_four_and_drop_the_oldest_on_fifth() {
        let (requests, _) = clocked();
        for id in ["first", "second", "third", "fourth"] {
            add(&requests, id);
        }
        let first = lifetime(&requests, "first");
        let second = lifetime(&requests, "second");
        assert_eq!(open_ids(&requests), ["first", "second", "third", "fourth"]);
        assert!(first.upgrade().is_some());

        add(&requests, "fifth");
        assert_eq!(open_ids(&requests), ["second", "third", "fourth", "fifth"]);
        assert!(requests.take("first", CreateSurface::Desktop).is_none());
        assert!(first.upgrade().is_none());
        assert!(second.upgrade().is_some());
    }

    #[test]
    fn create_request_is_kept_at_599999_ms_and_dropped_at_600000_ms() {
        let (requests, elapsed_ms) = clocked();
        add(&requests, "first");
        let first = lifetime(&requests, "first");

        elapsed_ms.store(599_999, Ordering::Relaxed);
        requests.sweep((requests.clock)());
        assert_eq!(open_ids(&requests), ["first"]);
        assert!(first.upgrade().is_some());
        add(&requests, "second");

        elapsed_ms.store(600_000, Ordering::Relaxed);
        requests.sweep((requests.clock)());
        assert_eq!(open_ids(&requests), ["second"]);
        assert!(first.upgrade().is_none());
    }

    #[test]
    fn take_refuses_expired_request_without_a_sweep() {
        let (requests, elapsed_ms) = clocked();
        add(&requests, "first");
        let first = lifetime(&requests, "first");
        elapsed_ms.store(600_000, Ordering::Relaxed);

        assert!(requests.take("first", CreateSurface::Desktop).is_none());
        assert!(first.upgrade().is_none());
    }

    #[test]
    fn insert_rejects_duplicate_id_without_eviction() {
        let (requests, _) = clocked();
        for id in ["first", "second", "third", "fourth"] {
            add(&requests, id);
        }
        let first = lifetime(&requests, "first");
        assert_eq!(
            requests.insert(
                "fourth".into(),
                RecoveryKey::new([43; 32]),
                false,
                RecoveryBaseline::NoKey,
                CreateSurface::Admin,
            ),
            Err(DuplicateRequestId)
        );
        assert_eq!(open_ids(&requests), ["first", "second", "third", "fourth"]);
        assert!(first.upgrade().is_some());
        let fourth = requests.take("fourth", CreateSurface::Desktop).unwrap();
        assert!(fourth.key.expose() == &[42; 32]);
    }

    #[test]
    fn concurrent_takes_claim_the_request_once() {
        let requests = CreateRequests::default();
        let gate = Barrier::new(3);
        requests
            .insert(
                "request".into(),
                RecoveryKey::new([87; 32]),
                true,
                RecoveryBaseline::Readable("previous-key-id".into()),
                CreateSurface::Desktop,
            )
            .unwrap();
        let result = std::thread::scope(|scope| {
            let take = || {
                gate.wait();
                requests.take("request", CreateSurface::Desktop)
            };
            let first = scope.spawn(take);
            let second = scope.spawn(take);
            gate.wait();
            [first.join().unwrap(), second.join().unwrap()]
        });
        let mut claimed = result.into_iter().flatten();
        let request = claimed.next().expect("one thread must receive the request");
        assert!(claimed.next().is_none());
        assert!(request.key.expose() == &[87; 32]);
        assert!(request.replace);
        assert!(request.baseline == RecoveryBaseline::Readable("previous-key-id".into()));
        assert!(open_ids(&requests).is_empty());
    }

    #[test]
    fn debug_omits_words_and_key_bytes() {
        let requests = CreateRequests::default();
        let key = RecoveryKey::new([167; 32]);
        let words = encode_words(&key);
        let decimal = format!("{:?}", key.expose());
        let hex = format!("{:x?}", key.expose());
        requests
            .insert(
                "id".into(),
                key,
                false,
                RecoveryBaseline::NoKey,
                CreateSurface::Desktop,
            )
            .unwrap();
        let entry_debug = format!("{:?}", requests.lock().front().unwrap());
        for debug in [
            format!("{requests:?}"),
            entry_debug,
            format!("{:?}", requests.take("id", CreateSurface::Desktop).unwrap()),
        ] {
            assert!(
                !debug.contains(words.expose().as_str()),
                "Debug shows words"
            );
            assert!(
                !debug.contains(&decimal) && !debug.contains(&hex),
                "Debug shows key bytes"
            );
        }
    }

    #[derive(Default)]
    struct WakeProbe {
        count: AtomicUsize,
        signaled: Notify,
    }

    impl Wake for WakeProbe {
        fn wake(self: Arc<Self>) {
            self.count.fetch_add(1, Ordering::Relaxed);
            self.signaled.notify_one();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn sweeper_wakes_once_to_empty_an_idle_table() {
        let requests = CreateRequests::default();
        let wakes = Arc::new(WakeProbe::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        let mut sweeper = pin!(requests.run_sweeper());
        assert!(sweeper.as_mut().poll(&mut cx).is_pending());

        let start = TokioInstant::now();
        add(&requests, "first");
        let first = lifetime(&requests, "first");
        assert_eq!(
            wakes.count.load(Ordering::Relaxed),
            1,
            "insert wakes the idle task"
        );
        wakes.signaled.notified().await;
        assert!(sweeper.as_mut().poll(&mut cx).is_pending());

        tokio::time::advance(Duration::from_millis(599_999)).await;
        assert_eq!(wakes.count.load(Ordering::Relaxed), 1, "no early wake");
        assert!(first.upgrade().is_some());
        // The timeout is only a guard against a missing timer wake; the probe
        // observes the sweeper's own waker rather than scheduling it itself.
        tokio::time::timeout_at(start + Duration::from_secs(601), wakes.signaled.notified())
            .await
            .expect("the expiration timer must wake the sweeper");
        assert_eq!(wakes.count.load(Ordering::Relaxed), 2);
        assert!(sweeper.as_mut().poll(&mut cx).is_pending());
        assert!(first.upgrade().is_none());
        assert!(open_ids(&requests).is_empty());

        tokio::time::sleep(Duration::from_secs(1_200)).await;
        assert_eq!(wakes.count.load(Ordering::Relaxed), 2, "no wake when empty");
    }
}
