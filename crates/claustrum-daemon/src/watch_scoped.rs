//! Held scoped-inventory subscriptions. Route teardown cancels publication promptly;
//! a separate snapshot budget stays occupied until blocking computations finish.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::json;
use subc_protocol::{Flags, Frame, FrameType, Priority};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

use crate::read_surface::{
    project_scoped_inventory, push_string, push_u32, transfer_key_fenced, ErrorBody,
    ListScopedParams, ReadError, ReadSurface, TransferKeyAccess, TransferKeyUse,
};
use crate::{send, wrap_result, ModuleError};

/// How many watches may be open at the same time in the whole vault. A refused program takes
/// the answer for a lack of permission and may never come back, so the limit only has to
/// stop a runaway, never a real installation. A program can keep one watch for each of the
/// things that can be watched: a hundred plugins come to a few hundred subscriptions at most.
///
/// An idle watch keeps its task, its last two digests and a few channel ends. That is
/// estimated at 4 KB from the sizes of those parts, so about 2 MB for all of them.
pub(crate) const MAX_WATCHES: usize = 512;
/// How many watches may read the store at the same time. A write wakes all of them at once,
/// and each read occupies a thread of the pool that all store work shares, so the rest wait
/// in line.
const MAX_SNAPSHOTS: usize = 64;
const COALESCE: Duration = Duration::from_millis(250);
const MAX_SNAPSHOT_RETRY_SECONDS: u64 = 30;

impl ReadSurface {
    #[cfg(test)]
    pub(crate) fn watch_scoped(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &ListScopedParams,
    ) -> Result<(String, String), ReadError> {
        self.watch_scoped_with_expiry(caller, params)
            .map(|(view, keys, _)| (view, keys))
    }

    pub(crate) fn watch_scoped_with_expiry(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &ListScopedParams,
    ) -> Result<(String, String, Option<u64>), ReadError> {
        let (kind, mut snapshot) = self.scoped_inventory(caller, params, true)?;
        let rows_access = TransferKeyAccess::Scoped {
            kind,
            id: &snapshot.principal_id,
            usage: TransferKeyUse::Ordinary,
        };
        let keys_access = TransferKeyAccess::Scoped {
            kind,
            id: &snapshot.principal_id,
            usage: TransferKeyUse::AnnounceVersion,
        };
        // The transfer key stays out of the view, but callosum watches its version
        // so it can publish the replacement public key.
        snapshot
            .list
            .rows
            .retain(|row| !transfer_key_fenced(&row.id, rows_access));
        let mut keys = std::mem::take(&mut snapshot.key_versions);
        keys.retain(|(id, _)| !transfer_key_fenced(id, keys_access));
        let (result, next_expiry) =
            project_scoped_inventory(snapshot, self.watches.charge_basis_now());
        keys.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut input = b"claustrum.watch_scoped.keys.v1".to_vec();
        input.push(1);
        push_u32(&mut input, keys.len());
        for (id, version) in keys {
            push_string(&mut input, &id);
            input.extend_from_slice(&version.to_be_bytes());
        }
        let digest = ring::digest::digest(&ring::digest::SHA256, &input);
        Ok((
            result.view,
            base64::engine::general_purpose::STANDARD.encode(digest.as_ref()),
            next_expiry,
        ))
    }
}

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

pub(crate) struct WatchHub {
    entries: Arc<Mutex<Registry>>,
    snapshots: Arc<Semaphore>,
    refused_for_room: AtomicU64,
    #[cfg(test)]
    pub(crate) completed: watch::Sender<u64>,
    #[cfg(test)]
    pub(crate) exited: watch::Sender<u64>,
    #[cfg(test)]
    pub(crate) bot_grants_clock: OnceLock<Box<dyn Fn() -> u64 + Send + Sync>>,
    #[cfg(test)]
    pub(crate) charge_basis_clock: OnceLock<Box<dyn Fn() -> u64 + Send + Sync>>,
}

impl Default for WatchHub {
    fn default() -> Self {
        process_epoch();
        crate::secret_watch::process_key();
        Self {
            entries: Arc::default(),
            snapshots: Arc::new(Semaphore::new(MAX_SNAPSHOTS)),
            refused_for_room: AtomicU64::new(0),
            #[cfg(test)]
            completed: watch::channel(0).0,
            #[cfg(test)]
            exited: watch::channel(0).0,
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
    Secrets(Arc<crate::admin_surface::AdminSurface>),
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
    /// How many watches were refused since the start because all places were taken. Only the
    /// health report may show it: the caller hears the same as without a permission.
    pub(crate) fn refused_for_room(&self) -> u64 {
        self.refused_for_room.load(Ordering::Relaxed)
    }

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

    pub(crate) fn open_secrets(
        &self,
        surface: Arc<ReadSurface>,
        writer: mpsc::Sender<Frame>,
        header: subc_protocol::EnvelopeHeader,
        admin: Arc<crate::admin_surface::AdminSurface>,
    ) -> bool {
        self.open_inventory(surface, writer, header, Inventory::Secrets(admin))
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
            if entries.draining {
                return false;
            }
            if entries.entries.len() >= MAX_WATCHES
                && !entries.entries.contains_key(&header.channel)
            {
                self.refused_for_room.fetch_add(1, Ordering::Relaxed);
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
    send(writer, watch_frame(header, ty, body)?).await
}

pub(crate) fn watch_frame(
    header: subc_protocol::EnvelopeHeader,
    ty: FrameType,
    body: Vec<u8>,
) -> Result<Frame, ModuleError> {
    let flags = Flags::new(false, Priority::Interactive, false);
    let flags = if ty == FrameType::StreamData {
        flags.with_admission_class(subc_protocol::AdmissionClass::Sheddable)
    } else {
        flags
    };
    Frame::build_with_version(
        header.ver,
        ty,
        flags,
        header.channel,
        header.epoch,
        header.corr,
        body,
    )
    .map_err(|error| ModuleError::Message(error.to_string()))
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
        let mut last = None;
        let mut seq = 0u64;
        let mut next_expiry_ms = None;
        let mut retry_backoff = crate::federation::hub::Backoff::default();
        let (mut peer_keys, mut reports) = match &self.inventory {
            Inventory::Secrets(admin) => (
                admin.secret_peer_updates(),
                Some(admin.secret_report_updates()),
            ),
            _ => (None, None),
        };
        let mut port_rules = matches!(self.inventory, Inventory::Secrets(_))
            .then(|| self.surface.store().subscribe_port_rules());
        let mut last_use = crate::secret_watch::LastUseNotices::new(
            matches!(self.inventory, Inventory::Secrets(_))
                .then(|| self.surface.store().subscribe_secret_last_use()),
        );
        let mut relay_due = None;
        let observes_readiness = matches!(
            self.inventory,
            Inventory::Scoped { .. } | Inventory::BotGrants
        );
        loop {
            let mut retry_delay = None;
            last_use.start_read();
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
                    let secret_admin = match &inventory {
                        Inventory::Secrets(admin) => Some(Arc::clone(admin)),
                        _ => None,
                    };
                    let secret_page = if let Some(admin) = &secret_admin {
                        if !crate::secret_watch::admit(header, &writer, admin).await? {
                            return Ok(false);
                        }
                        if seq == 0 {
                            crate::secret_watch::refresh_catalog(surface.store(), admin).await;
                            if let Some(port_rules) = &mut port_rules { port_rules.borrow_and_update(); }
                        }
                        let (page, due) = admin.secret_watch_page().await;
                        relay_due = due;
                        Some(page)
                    } else { None };
                    let snapshot = snapshot(snapshots, move || match inventory {
                        Inventory::Scoped { caller, params } => surface.watch_scoped_with_expiry(&caller, &params)
                            .map(|(view, keys, expiry)| (json!({"view":view, "keys":keys}), expiry, false, None)),
                        Inventory::Connectors(_) => crate::connectors::list(surface.store(), surface.watches.charge_basis_now()).and_then(|(reply, expiry)| {
                            reply["version"].as_str().map(|version| (json!({"version":version}), expiry, false, None)).ok_or(ReadError::StoreError)
                        }),
                        Inventory::Secrets(admin) => crate::secret_watch::snapshot(surface.store(), &secret_page.expect("secret page"), admin.secret_watch_inputs.now()),
                        Inventory::BotGrants => crate::manifest::bot_grants_snapshot(&surface).map(|view| {
                            (json!({"mode": view.mode, "generation": view.generation}), view.next_expiry_ms, view.shared_paused, None)
                        }),
                    }).await;
                    match snapshot {
                        Ok((values, expiry, shared_paused, without_use)) => {
                            if secret_admin.is_some() && values.get("error").is_some() {
                                crate::send_route_result(&writer, header, wrap_result(values)).await?;
                                return Ok(false);
                            }
                            retry_backoff.reset();
                            next_expiry_ms = expiry;
                            // Bot bindings stay listed through a pause, but watchers still
                            // need a wake to revisit use. Neither the wire shape nor the
                            // inventory generation changes solely because of readiness.
                            let next = (values, shared_paused);
                            if last.as_ref() != Some(&next) && last_use.publishable(without_use.as_deref()) {
                                seq += 1;
                                let mut notice = next.0.clone();
                                notice["kind"] = json!("changed");
                                notice["epoch"] = json!(process_epoch());
                                notice["seq"] = json!(seq);
                                let body = serde_json::to_vec(&notice).map_err(ModuleError::Json)?;
                                if let Some(admin) = secret_admin {
                                    if !crate::secret_watch::publish(&writer, header, &admin, body).await? {
                                        return Ok(false);
                                    }
                                } else {
                                    emit(&writer, header, FrameType::StreamData, body).await?;
                                }
                                last = Some(next);
                                last_use.published(without_use);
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
                _ = crate::secret_watch::update(&mut peer_keys) => {}
                _ = crate::secret_watch::update(&mut reports) => {}
                _ = crate::secret_watch::update(&mut port_rules) => {}
                _ = last_use.changed() => continue,
                _ = async { tokio::time::sleep_until(relay_due.expect("relay status due")).await }, if relay_due.is_some() => { relay_due = None; }
                _ = crate::wall_deadline::reached(next_expiry_ms, || match &self.inventory {
                    Inventory::Scoped { .. } | Inventory::Connectors(_) => self.surface.watches.charge_basis_now(),
                    Inventory::Secrets(admin) => admin.secret_watch_inputs.now().max(0) as u64,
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
            if let Some(peer_keys) = &mut peer_keys {
                peer_keys.borrow_and_update();
            }
            if let Some(reports) = &mut reports {
                reports.borrow_and_update();
            }
            if let Some(port_rules) = &mut port_rules {
                port_rules.borrow_and_update();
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::sync::atomic::AtomicUsize;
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
        for _ in 0..MAX_SNAPSHOTS {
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
