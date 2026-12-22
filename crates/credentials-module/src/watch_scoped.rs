//! Held scoped-inventory subscriptions. Route teardown cancels publication promptly;
//! a separate snapshot budget stays occupied until blocking computations finish.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use serde_json::json;
use subc_protocol::{Flags, Frame, FrameType, Priority};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

use crate::read_surface::{ErrorBody, ListScopedParams, ReadError, ReadSurface};
use crate::{send, wrap_result, ModuleError};

pub(crate) const MAX_WATCHES: usize = 64;
const COALESCE: Duration = Duration::from_millis(250);
const MAX_SNAPSHOT_RETRY_SECONDS: u64 = 30;

#[derive(Clone, Copy, PartialEq)]
enum Stop {
    Running,
    Silent,
    Cancelled,
    Replaced,
    Finished,
}

struct Entry {
    corr: u64,
    stop: watch::Sender<Stop>,
    done: oneshot::Receiver<()>,
}

#[derive(Default)]
struct Registry {
    entries: HashMap<u16, Entry>,
    draining: bool,
}

#[cfg(test)]
type PolicySnapshotHook = Box<dyn FnOnce(serde_json::Value) -> serde_json::Value + Send>;

pub(crate) struct WatchHub {
    entries: Arc<Mutex<Registry>>,
    snapshots: Arc<Semaphore>,
    manifest_upstreams: Arc<crate::federation::manifest_watch::Hub>,
    #[cfg(test)]
    pub(crate) completed: watch::Sender<u64>,
    #[cfg(test)]
    pub(crate) exited: watch::Sender<u64>,
    #[cfg(test)]
    pub(crate) policy_snapshot_hook: Mutex<Option<PolicySnapshotHook>>,
    #[cfg(test)]
    pub(crate) bot_grants_clock: OnceLock<Box<dyn Fn() -> u64 + Send + Sync>>,
    #[cfg(test)]
    pub(crate) charge_basis_clock: OnceLock<Box<dyn Fn() -> u64 + Send + Sync>>,
}

impl Default for WatchHub {
    fn default() -> Self {
        process_epoch();
        Self {
            entries: Arc::default(),
            snapshots: Arc::new(Semaphore::new(MAX_WATCHES)),
            manifest_upstreams: Arc::default(),
            #[cfg(test)]
            completed: watch::channel(0).0,
            #[cfg(test)]
            exited: watch::channel(0).0,
            #[cfg(test)]
            policy_snapshot_hook: Mutex::default(),
            #[cfg(test)]
            bot_grants_clock: OnceLock::new(),
            #[cfg(test)]
            charge_basis_clock: OnceLock::new(),
        }
    }
}

pub(crate) struct CloseOnDrop(pub Arc<ReadSurface>);
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.watches.close_all();
    }
}

#[derive(Clone)]
enum Inventory {
    Scoped {
        caller: crate::federation::ingress::ScopedCaller,
        params: Arc<ListScopedParams>,
    },
    Connectors(Arc<crate::admin_surface::AdminSurface>),
    Manifest,
    Policy,
    BotGrants,
}

fn process_epoch() -> &'static str {
    static EPOCH: OnceLock<String> = OnceLock::new();
    EPOCH.get_or_init(|| {
        let mut bytes = [0; 16];
        SystemRandom::new().fill(&mut bytes).expect("OS randomness");
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    })
}

impl WatchHub {
    #[cfg(test)]
    pub(crate) fn contains(&self, channel: u16) -> bool {
        self.entries
            .lock()
            .expect("watches")
            .entries
            .contains_key(&channel)
    }

    pub(crate) fn close_all(&self) {
        for (_, entry) in self.entries.lock().expect("watches").entries.drain() {
            entry.stop.send_replace(Stop::Silent);
        }
    }

    pub(crate) fn close(&self, channel: u16) {
        if let Some(entry) = self
            .entries
            .lock()
            .expect("watches")
            .entries
            .remove(&channel)
        {
            entry.stop.send_replace(Stop::Silent);
        }
    }

    pub(crate) fn cancel(&self, channel: u16, corr: u64) {
        let mut entries = self.entries.lock().expect("watches");
        if entries
            .entries
            .get(&channel)
            .is_some_and(|entry| entry.corr == corr)
        {
            let entry = entries.entries.remove(&channel).expect("matched watch");
            entry.stop.send_replace(Stop::Cancelled);
        }
    }

    pub(crate) fn begin_finish(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let endings: Vec<_> = {
            let mut registry = self.entries.lock().expect("watches");
            // Process-lifetime latch: subc-protocol 0.31.0's
            // session::ModuleControlCommand::Draining documents that the daemon
            // kills the module at the drain ceiling regardless of module action.
            // That command has no resume/cancel counterpart; a new process gets
            // a new hub rather than reopening this one after drain.
            registry.draining = true;
            registry
                .entries
                .drain()
                .map(|(_, entry)| {
                    entry.stop.send_replace(Stop::Finished);
                    entry.done
                })
                .collect()
        };
        // Each task orders its data and terminal frames. Graceful shutdown can wait
        // for the final sends without making the drain command wait for route capacity.
        async move {
            for ending in endings {
                let _ = ending.await;
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn finish_all(&self) -> Result<(), ModuleError> {
        self.begin_finish().await;
        Ok(())
    }

    pub(crate) fn open(
        &self,
        surface: Arc<ReadSurface>,
        writer: mpsc::Sender<Frame>,
        header: subc_protocol::EnvelopeHeader,
        caller: crate::federation::ingress::ScopedCaller,
        params: ListScopedParams,
    ) -> bool {
        self.open_inventory(
            surface,
            writer,
            header,
            Inventory::Scoped {
                caller,
                params: Arc::new(params),
            },
        )
    }

    pub(crate) fn open_connectors(
        &self,
        surface: Arc<ReadSurface>,
        writer: mpsc::Sender<Frame>,
        header: subc_protocol::EnvelopeHeader,
        admin: Arc<crate::admin_surface::AdminSurface>,
    ) -> bool {
        self.open_inventory(surface, writer, header, Inventory::Connectors(admin))
    }

    pub(crate) fn open_manifest(
        &self,
        surface: Arc<ReadSurface>,
        writer: mpsc::Sender<Frame>,
        header: subc_protocol::EnvelopeHeader,
    ) -> bool {
        self.open_inventory(surface, writer, header, Inventory::Manifest)
    }

    pub(crate) fn open_policy(
        &self,
        surface: Arc<ReadSurface>,
        writer: mpsc::Sender<Frame>,
        header: subc_protocol::EnvelopeHeader,
    ) -> bool {
        self.open_inventory(surface, writer, header, Inventory::Policy)
    }

    pub(crate) fn open_bot_grants(
        &self,
        surface: Arc<ReadSurface>,
        writer: mpsc::Sender<Frame>,
        header: subc_protocol::EnvelopeHeader,
    ) -> bool {
        self.open_inventory(surface, writer, header, Inventory::BotGrants)
    }

    pub(crate) fn bot_grants_now(&self) -> u64 {
        #[cfg(test)]
        if let Some(clock) = self.bot_grants_clock.get() {
            return clock();
        }
        crate::callosum_fleet::now_ms()
    }

    pub(crate) fn charge_basis_now(&self) -> u64 {
        #[cfg(test)]
        if let Some(clock) = self.charge_basis_clock.get() {
            return clock();
        }
        crate::callosum_fleet::now_ms()
    }

    fn open_inventory(
        &self,
        surface: Arc<ReadSurface>,
        writer: mpsc::Sender<Frame>,
        header: subc_protocol::EnvelopeHeader,
        inventory: Inventory,
    ) -> bool {
        let (stop, stopped) = watch::channel(Stop::Running);
        let (finished, done) = oneshot::channel();
        {
            let mut entries = self.entries.lock().expect("watches");
            if entries.draining
                || (entries.entries.len() >= MAX_WATCHES
                    && !entries.entries.contains_key(&header.channel))
            {
                return false;
            }
            if let Some(old) = entries.entries.insert(
                header.channel,
                Entry {
                    corr: header.corr,
                    stop: stop.clone(),
                    done,
                },
            ) {
                old.stop.send_replace(Stop::Replaced);
            }
        }
        // Subscribe before the initial snapshot: a commit racing that snapshot must
        // either be included in it or wake the next recomputation.
        let writes = surface.subscribe_writes();
        let readiness = surface.store().grant_revoke_barrier().subscribe();
        let entries = Arc::clone(&self.entries);
        let snapshots = Arc::clone(&self.snapshots);
        let manifest_upstreams = Arc::clone(&self.manifest_upstreams);
        #[cfg(test)]
        let completed = self.completed.clone();
        #[cfg(test)]
        let exited = self.exited.clone();
        tokio::spawn(async move {
            let mut subscription = Subscription {
                surface,
                writer,
                header,
                inventory,
                stopped,
                writes,
                readiness,
                snapshots,
                manifest_upstreams,
                #[cfg(test)]
                completed,
            };
            let _ = subscription.run().await;
            let mut entries = entries.lock().expect("watches");
            if entries
                .entries
                .get(&header.channel)
                .is_some_and(|entry| entry.stop.same_channel(&stop))
            {
                entries.entries.remove(&header.channel);
            }
            let _ = finished.send(());
            #[cfg(test)]
            exited.send_modify(|count| *count += 1);
        });
        true
    }
}

pub(crate) async fn refusal(
    writer: &mpsc::Sender<Frame>,
    header: subc_protocol::EnvelopeHeader,
    ty: FrameType,
    code: ReadError,
) -> Result<(), ModuleError> {
    emit(
        writer,
        header,
        ty,
        serde_json::to_vec(&wrap_result(
            json!({"error": ErrorBody { code, class: code.class() }}),
        ))
        .map_err(ModuleError::Json)?,
    )
    .await
}

async fn emit(
    writer: &mpsc::Sender<Frame>,
    header: subc_protocol::EnvelopeHeader,
    ty: FrameType,
    body: Vec<u8>,
) -> Result<(), ModuleError> {
    let flags = Flags::new(false, Priority::Interactive, false);
    let flags = if ty == FrameType::StreamData {
        flags.with_admission_class(subc_protocol::AdmissionClass::Sheddable)
    } else {
        flags
    };
    let frame = Frame::build_with_version(
        header.ver,
        ty,
        flags,
        header.channel,
        header.epoch,
        header.corr,
        body,
    )
    .map_err(|error| ModuleError::Message(error.to_string()))?;
    send(writer, frame).await
}

struct Subscription {
    surface: Arc<ReadSurface>,
    writer: mpsc::Sender<Frame>,
    header: subc_protocol::EnvelopeHeader,
    inventory: Inventory,
    stopped: watch::Receiver<Stop>,
    writes: watch::Receiver<()>,
    readiness: credentials_core::store::grant_revoke_barrier::GrantRevokeChanges,
    snapshots: Arc<Semaphore>,
    manifest_upstreams: Arc<crate::federation::manifest_watch::Hub>,
    #[cfg(test)]
    completed: watch::Sender<u64>,
}

async fn snapshot<T: Send + 'static>(
    slots: Arc<Semaphore>,
    compute: impl FnOnce() -> Result<T, ReadError> + Send + 'static,
) -> Result<T, ReadError> {
    let permit = slots
        .acquire_owned()
        .await
        .expect("snapshot budget is open");
    tokio::task::spawn_blocking(move || {
        // Dropping the awaiting subscription cannot stop a submitted blocking job.
        // The job therefore owns its slot, including while queued for a worker.
        let _permit = permit;
        compute()
    })
    .await
    .unwrap_or(Err(ReadError::StoreError))
}

impl Subscription {
    async fn run(&mut self) -> Result<(), ModuleError> {
        if matches!(self.inventory, Inventory::Manifest) {
            if let credentials_core::store::SecretHomeRole::Remote { home_member } =
                self.surface.store().secret_home_role()
            {
                return self.run_manifest_remote(&home_member).await;
            }
        }
        let mut last = None;
        let mut seq = 0u64;
        let mut next_expiry_ms = None;
        let mut retry_backoff = crate::federation::hub::Backoff::default();
        let observes_readiness = matches!(
            self.inventory,
            Inventory::Scoped { .. } | Inventory::BotGrants
        );
        loop {
            let mut retry_delay = None;
            // Cancellation wins over a ready snapshot/send. Dropping a blocking
            // worker cannot stop SQLite, but it can prevent publishing its result.
            let stopped = &mut self.stopped;
            let surface = Arc::clone(&self.surface);
            let writer = self.writer.clone();
            let header = self.header;
            let inventory = self.inventory.clone();
            let snapshots = Arc::clone(&self.snapshots);
            tokio::select! {
                biased;
                _ = stopped.changed() => break,
                result = async {
                    if let Inventory::Connectors(admin) = &inventory {
                        if !crate::connectors::admit(header, &writer, admin).await? {
                            return Ok(false);
                        }
                    }
                    let snapshot = snapshot(snapshots, move || match inventory {
                        Inventory::Scoped { caller, params } => surface.watch_scoped_with_expiry(&caller, &params)
                            .map(|(view, keys, expiry)| (json!({"view":view, "keys":keys}), None, expiry)),
                        Inventory::Connectors(_) => crate::connectors::list(surface.store(), surface.watches.charge_basis_now()).and_then(|(reply, expiry)| {
                            reply["version"].as_str().map(|version| (json!({"version":version}), None, expiry)).ok_or(ReadError::StoreError)
                        }),
                        Inventory::Manifest => {
                            let reply = crate::manifest::watch_snapshot(surface.store());
                            if reply["error"]["code"] == "store_error" { Err(ReadError::StoreError) } else { Ok((reply, None, None)) }
                        }
                        Inventory::Policy => {
                            let (reply, rollout) = crate::manifest::policy_watch_snapshot(surface.store());
                            #[cfg(test)]
                            let reply = {
                                let hook = surface.watches.policy_snapshot_hook.lock().unwrap().take();
                                match hook {
                                    Some(hook) => hook(reply),
                                    None => reply,
                                }
                            };
                            // Rollout changes wake readers without adding a notice member.
                            if reply["error"]["code"] == "store_error" {
                                Err(ReadError::StoreError)
                            } else {
                                Ok((reply, rollout, None))
                            }
                        }
                        Inventory::BotGrants => crate::manifest::bot_grants_snapshot(&surface).map(|view| {
                            (json!({"mode": view.mode, "generation": view.generation}), None, view.next_expiry_ms)
                        }),
                    }).await;
                    match snapshot {
                        Ok((values, rollout, expiry)) => {
                            retry_backoff.reset();
                            next_expiry_ms = expiry;
                            if values.get("error").is_some() {
                                let body = serde_json::to_vec(&wrap_result(values)).map_err(ModuleError::Json)?;
                                emit(&writer, header, FrameType::Response, body).await?;
                                return Ok(false);
                            }
                            if last.as_ref().is_none_or(|(last_values, last_rollout)| {
                                *last_values != values || *last_rollout != rollout
                            }) {
                                seq += 1;
                                let mut notice = values.clone();
                                notice["kind"] = json!("changed");
                                notice["epoch"] = json!(process_epoch());
                                notice["seq"] = json!(seq);
                                let body = serde_json::to_vec(&notice).map_err(ModuleError::Json)?;
                                emit(&writer, header, FrameType::StreamData, body).await?;
                                last = Some((values, rollout));
                            }
                            Ok(true)
                        }
                        Err(code) if seq == 0 || code == ReadError::NotFound => {
                            // Domain refusals use Response even after notices: SDKs
                            // decode Error as subc's transport ErrorBody, not result.error.
                            refusal(&writer, header, FrameType::Response, code).await?;
                            Ok(false)
                        }
                        // A transient store failure must not masquerade as a smaller
                        // inventory. Keep the last digests while retrying the pending snapshot.
                        Err(_) => {
                            retry_delay = Some(retry_backoff.next_delay_capped(MAX_SNAPSHOT_RETRY_SECONDS));
                            Ok(true)
                        },
                    }
                } => { if !result? { return Ok(()); } }
            }
            #[cfg(test)]
            self.completed.send_modify(|count| *count += 1);
            tokio::select! {
                biased;
                _ = self.stopped.changed() => break,
                result = self.writes.changed() => { if result.is_err() { break; } }
                result = self.readiness.changed(), if observes_readiness => { if result.is_err() { break; } }
                _ = wait_for_expiry(next_expiry_ms, || match self.inventory {
                    Inventory::Scoped { .. } | Inventory::Connectors(_) => self.surface.watches.charge_basis_now(),
                    _ => self.surface.watches.bot_grants_now(),
                }) => { next_expiry_ms = None; }
                _ = wait_for_retry(retry_delay) => continue,
            }
            tokio::select! {
                biased;
                _ = self.stopped.changed() => break,
                _ = tokio::time::sleep(COALESCE) => {}
            }
            self.writes.borrow_and_update();
        }
        self.finish().await
    }

    async fn run_manifest_remote(&mut self, home: &str) -> Result<(), ModuleError> {
        use crate::federation::manifest_watch::State;
        let session = self
            .manifest_upstreams
            .subscribe(home, self.surface.remote().outbound_client());
        let mut current = session.current.clone();
        let mut seq = 0;
        let mut last = None;
        loop {
            let state = current.borrow_and_update().clone();
            tokio::select! {
                biased;
                _ = self.stopped.changed() => break,
                result = async {
                    match state {
                        State::Opening => {}
                        State::Current(value) => {
                            if last.as_ref() != Some(&value) {
                                seq += 1;
                                let mut notice = value.clone();
                                notice["kind"] = json!("changed");
                                notice["epoch"] = json!(process_epoch());
                                notice["seq"] = json!(seq);
                                emit(&self.writer, self.header, FrameType::StreamData, serde_json::to_vec(&notice).map_err(ModuleError::Json)?).await?;
                                last = Some(value);
                            }
                        }
                        State::Refused(reply) => {
                            emit(&self.writer, self.header, FrameType::Response, serde_json::to_vec(&wrap_result(reply)).map_err(ModuleError::Json)?).await?;
                            return Ok(false);
                        }
                        State::End => {
                            if seq == 0 {
                                emit(&self.writer, self.header, FrameType::Response, serde_json::to_vec(&wrap_result(json!({"error":{"code":"home_unavailable","class":"transient"}}))).map_err(ModuleError::Json)?).await?;
                            } else {
                                emit(&self.writer, self.header, FrameType::StreamEnd, Vec::new()).await?;
                            }
                            return Ok(false);
                        }
                    }
                    Ok::<_, ModuleError>(true)
                } => { if !result? { return Ok(()); } }
            }
            tokio::select! {
                biased;
                _ = self.stopped.changed() => break,
                result = current.changed() => { if result.is_err() { break; } }
            }
        }
        self.finish().await
    }

    async fn finish(&self) -> Result<(), ModuleError> {
        let stop = *self.stopped.borrow();
        match stop {
            Stop::Silent => Ok(()),
            Stop::Cancelled => send(&self.writer, crate::cancelled_watch_frame(self.header)?).await,
            Stop::Running | Stop::Replaced | Stop::Finished => {
                emit(&self.writer, self.header, FrameType::StreamEnd, Vec::new()).await
            }
        }
    }
}

async fn wait_for_retry(delay: Option<Duration>) {
    match delay {
        Some(delay) => tokio::time::sleep(delay).await,
        None => std::future::pending().await,
    }
}

async fn wait_for_expiry(expiry_ms: Option<u64>, now: impl FnOnce() -> u64) {
    if let Some(expiry_ms) = expiry_ms {
        let remaining = expiry_ms.saturating_sub(now());
        tokio::time::sleep(Duration::from_millis(remaining)).await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Condvar;
    use std::task::Poll;

    struct ReleaseOnDrop(Arc<(Mutex<bool>, Condvar)>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let (lock, changed) = &*self.0;
            *lock.lock().unwrap() = true;
            changed.notify_all();
        }
    }

    #[tokio::test]
    async fn cancelled_snapshots_keep_the_budget_until_blocking_jobs_finish() {
        let hub = WatchHub::default();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let release = ReleaseOnDrop(Arc::clone(&gate));
        let admitted = Arc::new(AtomicUsize::new(0));
        for _ in 0..MAX_WATCHES {
            let (started, arrived) = oneshot::channel();
            let gate = Arc::clone(&gate);
            let admitted = Arc::clone(&admitted);
            let mut pending = Box::pin(snapshot(Arc::clone(&hub.snapshots), move || {
                admitted.fetch_add(1, Ordering::SeqCst);
                started.send(()).unwrap();
                let (lock, changed) = &*gate;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = changed.wait(released).unwrap();
                }
                Ok(())
            }));
            tokio::select! {
                result = arrived => result.unwrap(),
                _ = &mut pending => panic!("snapshot finished before release"),
            }
            // This is the same future drop as the subscription's cancellation arm.
            drop(pending);
        }
        assert_eq!(admitted.load(Ordering::SeqCst), 64);
        assert_eq!(hub.snapshots.available_permits(), 0);
        let count = Arc::clone(&admitted);
        let mut next = Box::pin(snapshot(Arc::clone(&hub.snapshots), move || {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        std::future::poll_fn(|cx| {
            assert!(next.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(admitted.load(Ordering::SeqCst), 64);
        drop(release);
        next.await.unwrap();
        let _all = hub.snapshots.acquire_many(64).await.unwrap();
        assert_eq!(admitted.load(Ordering::SeqCst), 65);
    }
}
