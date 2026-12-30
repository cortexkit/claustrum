use std::{
    future::ready,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use credentials_core::{
    fleet_record_guard::{
        note_early_arrival, FleetKeyBook, FleetReport, Recheck, ReportSink, ResultState,
    },
    store::fleet_records::{DesktopKeyChange, LocalRevokeSubmission, PendingLocalRevoke},
    EncryptedStore, StoreOpError,
};
use serde_json::{json, Value};
use tokio::{
    sync::{oneshot, watch, Notify, OwnedMutexGuard},
    time::{sleep_until, Instant},
};

use crate::{
    federation::{management_surface, OutboundClient, OutboundError, RouteCall},
    wall_deadline::reached,
    ReadSurface,
};

use super::{keybook, now_ms, CALL_BUDGET};

pub(crate) const RETRY_INTERVAL: Duration = Duration::from_secs(60);
pub(super) const REPORT: &str = "callosum.fleet_result_report";
pub(super) const REVOKE_SIGN: &str = "callosum.fleet_revoke_sign";
pub(super) const RESYNC: &str = "callosum.fleet_resync";
/// How long to wait for the caught-up notice before asking for it again. Each request makes
/// Connected Devices deliver every record anew, so it isn't repeated at the retry interval.
pub(super) const RESYNC_INTERVAL: Duration = Duration::from_secs(60);
/// THRESHOLD: minimum time between background status batches, except after reconnect.
const MIN_SHOWN_REVOKE_STATUS_INTERVAL: Duration = Duration::from_secs(5 * 60);

async fn revoke_store_work<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, StoreOpError> + Send + 'static,
) -> Result<T, StoreOpError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| StoreOpError::Store("fleet revoke store task did not complete".into()))?
}

#[derive(Default)]
pub(crate) struct Carrier {
    tail: Mutex<Option<oneshot::Receiver<()>>>,
    pub(crate) serial: Arc<tokio::sync::Mutex<()>>,
    wake: Notify,
    pub(crate) revoke_wake: Arc<Notify>,
    adoption_pending: AtomicBool,
    /// Set by `start` until a re-evaluation has succeeded with a KeyBook read since then.
    startup_read_pending: AtomicBool,
    /// True from `start` until its first KeyBook attempt has ended, successfully or not.
    first_attempt_pending: watch::Sender<bool>,
    #[cfg(test)]
    pub(crate) stub: std::sync::OnceLock<Stub>,
    #[cfg(test)]
    pub(super) revoke_pass_completed: Notify,
}

#[cfg(test)]
type StubReply =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, OutboundError>> + Send>>;
#[cfg(test)]
pub(crate) type Stub = Arc<dyn Fn(RouteCall) -> StubReply + Send + Sync>;

#[derive(Clone)]
pub(crate) struct Callosum {
    client: Option<OutboundClient>,
    #[cfg(test)]
    stub: Option<Stub>,
}

impl Callosum {
    pub(super) async fn call(&self, method: &str, params: Value) -> Option<Value> {
        self.request(method, params).await.ok()
    }

    pub(crate) async fn request(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, OutboundError> {
        let call = RouteCall {
            target: management_surface("callosum"),
            prelude: None,
            request: json!({"method": method, "params": params}),
        };
        #[cfg(test)]
        if let Some(stub) = &self.stub {
            return stub(call).await;
        }
        self.client
            .as_ref()
            .ok_or_else(|| OutboundError::Unavailable("no outbound client".into()))?
            .call("callosum", call, CALL_BUDGET)
            .await
    }

    async fn submit_revoke(&self, intent: &PendingLocalRevoke) -> Option<LocalRevokeSubmission> {
        let reply = self
            .request(REVOKE_SIGN, json!({"record": intent.record_json}))
            .await;
        revoke_submission(&intent.record_id, reply)
    }
}

fn revoke_submission(
    id: &str,
    reply: Result<Value, OutboundError>,
) -> Option<LocalRevokeSubmission> {
    let reply = match reply {
        Ok(reply) => reply,
        Err(OutboundError::ModuleRefused { code, .. } | OutboundError::Refused { code, .. })
            if code == "fed_bad_request" =>
        {
            tracing::warn!(target: "ck_claustrum::callosum_fleet::lifecycle", record_id = id, code, "fleet revoke submission refused");
            return Some(LocalRevokeSubmission::Refused);
        }
        Err(_) => return None,
    };
    if report_accepted(&reply) {
        if reply.get("record_id").and_then(Value::as_str) == Some(id) {
            return Some(LocalRevokeSubmission::Accepted);
        }
        tracing::warn!(
            target: "ck_claustrum::callosum_fleet::lifecycle",
            record_id = id,
            "fleet revoke queue reply did not name the submitted record"
        );
    }
    None
}

pub(crate) struct Ticket {
    previous: Option<oneshot::Receiver<()>>,
    done: oneshot::Sender<()>,
}

impl Ticket {
    pub(super) async fn enter(self) -> oneshot::Sender<()> {
        if let Some(previous) = self.previous {
            // The predecessor closes its sender on completion, including failure.
            let _ = previous.await;
        }
        self.done
    }
}

/// Held from before the first served request until the first KeyBook attempt has ended.
/// Dropping it also releases the waiting requests if the carrier task is cancelled.
struct StartupHold {
    surface: Arc<ReadSurface>,
    _serial: OwnedMutexGuard<()>,
}

impl StartupHold {
    async fn acquire(surface: &Arc<ReadSurface>) -> Self {
        let carrier = &surface.fleet_carrier;
        carrier.first_attempt_pending.send_replace(true);
        Self {
            surface: Arc::clone(surface),
            _serial: Arc::clone(&carrier.serial).lock_owned().await,
        }
    }
}

impl Drop for StartupHold {
    fn drop(&mut self) {
        self.surface
            .fleet_carrier
            .first_attempt_pending
            .send_replace(false);
    }
}

impl Carrier {
    /// Re-evaluate the fleet records with the local store alone, then return the
    /// carrier's task, or the store error that stopped startup.
    ///
    /// A KeyBook read can need replies that only the daemon's main loop hands over, so it
    /// happens in the returned task, which must be spawned and never awaited before that
    /// loop runs. Until the first read attempt has ended, the task keeps `serial`: record
    /// signing, deliveries and fleet changes then see its result, as they would if the
    /// daemon had waited for it.
    pub(crate) async fn start(
        surface: &Arc<ReadSurface>,
        client: Option<OutboundClient>,
        retry_interval: Duration,
    ) -> Result<
        impl std::future::Future<Output = ()> + Send + 'static,
        credentials_core::StoreOpError,
    > {
        let carrier = &surface.fleet_carrier;
        let writes = surface.subscribe_writes();
        let hold = StartupHold::acquire(surface).await;
        let callosum = carrier.callosum(client.as_ref());
        carrier
            .recheck_with_keys(surface, &callosum, Recheck::Startup, ready(None))
            .await?;
        carrier.startup_read_pending.store(true, Ordering::Relaxed);
        let surface = Arc::clone(surface);
        Ok(async move {
            let rechecked_at = now_ms();
            // A successful read turns this into a `Startup` re-evaluation. A failed one must
            // not send every report again: the pass above has just queued them all.
            surface
                .fleet_carrier
                .recheck(&surface, client.as_ref(), Recheck::Retry)
                .await;
            drop(hold);
            Self::run(surface, client, retry_interval, writes, rechecked_at).await;
        })
    }

    /// Wait until the first KeyBook attempt after the start has ended. Returns at once when
    /// it already has, and after a failed attempt too.
    pub(crate) async fn first_attempt_ended(&self) {
        // The sender lives in `self`, so the wait cannot fail.
        let _ = self
            .first_attempt_pending
            .subscribe()
            .wait_for(|pending| !pending)
            .await;
    }

    pub(crate) fn callosum(&self, client: Option<&OutboundClient>) -> Callosum {
        Callosum {
            client: client.cloned(),
            #[cfg(test)]
            stub: self.stub.get().cloned(),
        }
    }

    /// Reserve the ingress order before spawning onto the async executor. A
    /// mutex taken inside spawned tasks would order polls, not frame arrival.
    pub(crate) fn ticket(&self) -> Ticket {
        let (done, receiver) = oneshot::channel();
        let mut tail = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        Ticket {
            previous: tail.replace(receiver),
            done,
        }
    }

    pub(super) async fn deliver(
        &self,
        surface: &Arc<ReadSurface>,
        client: Option<&OutboundClient>,
        bytes: &[u8],
    ) -> Value {
        let _serial = self.serial.lock().await;
        let store = surface.store();
        let Some(guard) = surface.fleet_record_guard() else {
            return transient(match note_early_arrival(store, bytes, now_ms()) {
                Ok(()) => "machine_id_unavailable",
                Err(_) => "store_error",
            });
        };
        let sink = Sink {
            callosum: self.callosum(client),
            surface,
        };
        match guard
            .deliver(
                store,
                bytes,
                now_ms,
                keybook::read(&sink.callosum, guard, store),
                &sink,
            )
            .await
        {
            Ok(answer) => {
                if let Some(reason) = answer.reason.as_deref() {
                    // Early refusals are not reportable: the container has not
                    // been authenticated. A forged conflicting digest could
                    // otherwise shadow the genuine result for this id and machine.
                    // The guard itself reports qualifying held answers only.
                    //
                    // A record for another computer isn't a fault. Connected Devices
                    // delivers those at each start for the Secrets page's copies.
                    if answer.state == ResultState::Refused && reason != "wrong_computer" {
                        warn_delivery(reason);
                    }
                }
                json!({})
            }
            Err(_) => transient("store_error"),
        }
    }

    /// Once the daemon is serving routes, callers hold `serial` so signing
    /// cannot get ahead of adoption's report handoff. Recheck waits for the
    /// KeyBook reads, but only queues the outbound result reports.
    pub(crate) async fn recheck(
        &self,
        surface: &Arc<ReadSurface>,
        client: Option<&OutboundClient>,
        trigger: Recheck,
    ) -> bool {
        let Some(guard) = surface.fleet_record_guard() else {
            return true;
        };
        // Even when every held record is already accepted, the read updates
        // removal history and resolves key state brought back by a vault restore.
        let callosum = self.callosum(client);
        self.recheck_with_keys(
            surface,
            &callosum,
            trigger,
            keybook::read(&callosum, guard, surface.store()),
        )
        .await
        .is_ok()
    }

    pub(crate) async fn change_desktop_key(
        &self,
        surface: &Arc<ReadSurface>,
        client: Option<&OutboundClient>,
        change: DesktopKeyChange<'_>,
    ) -> Value {
        let _serial = self.serial.lock().await;
        let store = surface.store();
        if matches!(change, DesktopKeyChange::Remove) {
            match store.fleet_desktop_key() {
                Ok(None) => return json!({"state":"none"}),
                Ok(Some(_)) => {}
                Err(_) => return transient("store_error"),
            }
        }
        let callosum = self.callosum(client);
        let Some(snapshot) = keybook::read_snapshot(&callosum).await else {
            return transient("keybook_unavailable");
        };
        let registered = matches!(change, DesktopKeyChange::Register(_));
        let Ok((proved, keys)) =
            snapshot.change_desktop_key(store, surface.fleet_record_guard(), change, now_ms)
        else {
            return transient("store_error");
        };
        let _ = self
            .recheck_with_keys(surface, &callosum, Recheck::LocalChange, ready(Some(keys)))
            .await;
        if !proved {
            return json!({"error":{"code":"key_not_proven","class":"permanent"}});
        }
        json!({"state": if registered { "registered" } else { "none" }})
    }

    async fn recheck_with_keys(
        &self,
        surface: &Arc<ReadSurface>,
        callosum: &Callosum,
        trigger: Recheck,
        keys: impl std::future::Future<Output = Option<FleetKeyBook>>,
    ) -> Result<(), credentials_core::StoreOpError> {
        let Some(guard) = surface.fleet_record_guard() else {
            return Ok(());
        };
        if trigger == Recheck::Adopted {
            self.adoption_pending.store(true, Ordering::Relaxed);
            self.wake.notify_one();
        }
        let sink = Sink {
            callosum: callosum.clone(),
            surface,
        };
        let keys = keys.await;
        let have_keys = keys.is_some();
        let trigger = if self.adoption_pending() {
            Recheck::Adopted
        } else if have_keys && self.startup_read_pending.load(Ordering::Relaxed) {
            Recheck::Startup
        } else {
            trigger
        };
        if let Err(error) = guard
            .recheck(surface.store(), now_ms, trigger, ready(keys), &sink)
            .await
        {
            tracing::warn!(target: "ck_claustrum::callosum_fleet::lifecycle", "fleet record re-evaluation failed");
            return Err(error);
        }
        self.adoption_pending.store(false, Ordering::Relaxed);
        if have_keys {
            self.startup_read_pending.store(false, Ordering::Relaxed);
        }
        Ok(())
    }

    pub(crate) fn adoption_pending(&self) -> bool {
        self.adoption_pending.load(Ordering::Relaxed)
    }

    pub(crate) async fn run_revokes(
        surface: Arc<ReadSurface>,
        client: Option<OutboundClient>,
        retry_interval: Duration,
    ) {
        let Some(guard) = surface.fleet_record_guard() else {
            return;
        };
        let carrier = &surface.fleet_carrier;
        let callosum = carrier.callosum(client.as_ref());
        let mut status_at = None;
        let mut status_after = None;
        loop {
            let retry = match carrier
                .send_revokes(surface.store(), guard.machine_id(), &callosum)
                .await
            {
                Ok(retry) => retry,
                Err(_) => {
                    tracing::warn!(target: "ck_claustrum::callosum_fleet::lifecycle", "fleet revoke queue could not be processed");
                    true
                }
            };
            if status_at.is_none_or(|at| Instant::now() >= at) {
                let waiting = crate::federation::shown_grant_states::poll(
                    &callosum,
                    surface.store().clone(),
                    &mut status_after,
                    now_ms,
                )
                .await;
                status_at = waiting.then(|| Instant::now() + MIN_SHOWN_REVOKE_STATUS_INTERVAL);
            }
            #[cfg(test)]
            carrier.revoke_pass_completed.notify_one();
            tokio::select! {
                _ = carrier.revoke_wake.notified() => { status_at = None; },
                _ = surface.store().local_fleet_revoke_ready() => {},
                _ = tokio::time::sleep(retry_interval), if retry => {},
                _ = sleep_until(status_at.unwrap_or_else(Instant::now)), if status_at.is_some() => {},
            }
        }
    }

    async fn send_revokes(
        &self,
        store: &Arc<EncryptedStore>,
        machine: &str,
        callosum: &Callosum,
    ) -> Result<bool, StoreOpError> {
        let stored = store.clone();
        let preparing_machine = machine.to_owned();
        revoke_store_work(move || stored.prepare_local_fleet_revokes(&preparing_machine)).await?;
        let mut after = String::new();
        let mut retry = false;
        loop {
            // Check the current fleet under the same lock as its route-driven changes.
            // Callosum acknowledges the queue write without waiting for a signature.
            let _serial = self.serial.lock().await;
            let stored = store.clone();
            let machine = machine.to_owned();
            let Some(intent) =
                revoke_store_work(move || stored.next_local_fleet_revoke(&machine, &after)).await?
            else {
                return Ok(retry);
            };
            if let Some(result) = callosum.submit_revoke(&intent).await {
                let stored = store.clone();
                let id = intent.record_id.clone();
                revoke_store_work(move || stored.finish_local_fleet_revoke(&id, result)).await?;
            } else {
                retry = true;
            }
            after = intent.record_id;
        }
    }

    pub(crate) async fn run(
        surface: Arc<ReadSurface>,
        client: Option<OutboundClient>,
        retry_interval: Duration,
        mut writes: watch::Receiver<()>,
        mut last_rechecked: u64,
    ) {
        let Some(guard) = surface.fleet_record_guard() else {
            return;
        };
        let carrier = &surface.fleet_carrier;
        let mut retry_at = None;
        let mut recheck_failed = false;
        let mut answers_waiting = false;
        let mut resync_at = None;
        let mut leftovers_wait = true;
        loop {
            // Once for each start, but only when the fleet's records are here. Their arrival is
            // a store write, which wakes this loop.
            if leftovers_wait {
                match guard.end_leftover_secret_permissions(surface.store(), now_ms) {
                    Ok(done) => leftovers_wait = !done,
                    Err(_) => recheck_failed = true,
                }
            }
            // A wake after a deadline must not make that deadline disappear
            // from the schedule before evaluation notices the elapsed time.
            let work = guard.recheck_work(surface.store(), last_rechecked);
            let needs_retry = recheck_failed
                || answers_waiting
                || carrier.startup_read_pending.load(Ordering::Relaxed)
                || carrier.adoption_pending()
                || work.as_ref().map_or(true, |work| work.retry);
            // After the secrets switch, approved permissions wait for a caught-up notice newer
            // than the switch. Connected Devices sends one by itself only when it connects, so
            // without this request they would wait until one of the two restarts.
            let awaiting_catch_up = work.as_ref().is_ok_and(|work| work.awaiting_catch_up);
            let resync = if awaiting_catch_up {
                *resync_at.get_or_insert_with(Instant::now)
            } else {
                resync_at = None;
                Instant::now()
            };
            let deadline = work.ok().and_then(|work| work.next_deadline_ms);
            let retry = if needs_retry {
                *retry_at.get_or_insert_with(|| Instant::now() + retry_interval)
            } else {
                retry_at = None;
                Instant::now()
            };
            let trigger = tokio::select! {
                _ = carrier.wake.notified() => continue,
                _ = sleep_until(resync), if awaiting_catch_up => {
                    // A lost reply or an absent Connected Devices is covered by the next request.
                    carrier.callosum(client.as_ref()).call(RESYNC, json!({})).await;
                    resync_at = Some(Instant::now() + RESYNC_INTERVAL);
                    continue;
                }
                _ = sleep_until(retry), if needs_retry => {
                    retry_at = None;
                    Recheck::Retry
                }
                _ = reached(deadline, now_ms) => Recheck::LocalChange,
                changed = writes.changed() => {
                    if changed.is_err() { return }
                    Recheck::LocalChange
                }
            };
            let _serial = carrier.serial.lock().await;
            last_rechecked = now_ms();
            // A committed card answer changes the store, which wakes this loop.
            answers_waiting = carrier.settle_card_answers(&surface, client.as_ref()).await;
            recheck_failed = !carrier.recheck(&surface, client.as_ref(), trigger).await;
        }
    }

    /// Give the guard the exact container of each record-backed card answer, then check
    /// each waiting local answer against a fresh key book read. Returns whether some answer
    /// still waits because the key book or the store could not be read. Callers hold `serial`.
    pub(crate) async fn settle_card_answers(
        &self,
        surface: &Arc<ReadSurface>,
        client: Option<&OutboundClient>,
    ) -> bool {
        let Some(guard) = surface.fleet_record_guard() else {
            return false;
        };
        let store = surface.store();
        let now = i64::try_from(now_ms()).unwrap_or(i64::MAX);
        let (Ok(containers), Ok(waiting)) = (
            store.fleet_card_answer_containers(now),
            store.fleet_card_answers_unverified(now),
        ) else {
            tracing::warn!(target: "ck_claustrum::callosum_fleet::lifecycle", "fleet card answers could not be read");
            return true;
        };
        if containers.is_empty() && !waiting {
            return false;
        }
        let callosum = self.callosum(client);
        let sink = Sink {
            callosum: callosum.clone(),
            surface,
        };
        let mut retry = false;
        for container in containers {
            let delivered = guard
                .deliver(
                    store,
                    &container,
                    now_ms,
                    keybook::read(&callosum, guard, store),
                    &sink,
                )
                .await;
            // Only a delivery the guard finished can show that it refused the container.
            if delivered.is_err() || store.finish_fleet_card_answer_delivery(&container).is_err() {
                tracing::warn!(target: "ck_claustrum::callosum_fleet::lifecycle", "fleet card answer delivery failed");
                retry = true;
            }
        }
        if !waiting {
            return retry;
        }
        // An unreadable key book is not a refusal: the answer waits until its deadline.
        let Some(keys) = keybook::read(&callosum, guard, store).await else {
            return true;
        };
        if store
            .settle_fleet_card_answers_with_clock(&keys, now, || {
                i64::try_from(now_ms()).unwrap_or(i64::MAX)
            })
            .is_err()
        {
            tracing::warn!(target: "ck_claustrum::callosum_fleet::lifecycle", "fleet card answers could not be verified");
            return true;
        }
        retry
    }
}

pub(super) fn transient(code: &str) -> Value {
    json!({"error":{"code":code,"class":"transient"}})
}

pub(super) fn warn_delivery(reason: &str) {
    tracing::warn!(target: "ck_claustrum::callosum_fleet::lifecycle", reason, "fleet record delivery refused");
}

struct Sink<'a> {
    callosum: Callosum,
    surface: &'a Arc<ReadSurface>,
}

impl ReportSink for Sink<'_> {
    fn enqueue(&self, report: FleetReport) {
        let surface = Arc::clone(self.surface);
        let callosum = self.callosum.clone();
        tokio::spawn(async move {
            let delivered = callosum
                .call(REPORT, report_params(&report))
                .await
                .is_some_and(|reply| report_accepted(&reply));
            if let Some(guard) = surface.fleet_record_guard() {
                let _ = guard.report_completed(&report.key, report.seq, delivered);
            }
            if !delivered {
                surface.fleet_carrier.wake.notify_one();
            }
        });
    }
}

fn report_params(report: &FleetReport) -> Value {
    let mut params = serde_json::Map::from_iter([
        ("record_id".into(), json!(report.key.id)),
        ("record_digest".into(), json!(report.key.digest)),
        ("seq".into(), json!(report.seq)),
        ("state".into(), json!(report.answer.state)),
    ]);
    if let Some(reason) = &report.answer.reason {
        params.insert("reason".into(), json!(reason));
    }
    if let Some(superseded_by) = &report.answer.superseded_by {
        params.insert("superseded_by".into(), json!(superseded_by));
    }
    Value::Object(params)
}

fn report_accepted(reply: &Value) -> bool {
    reply.get("queued").and_then(Value::as_bool) == Some(true)
        && reply.get("error").is_none()
        && reply.get("code").is_none()
}
