use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use credentials_core::{
    fleet_record_guard::{
        note_early_arrival, FleetReport, Recheck, ReportSink, ResultState, WatchedKeyRows,
    },
    store::fleet_guard_state::{BookEpoch, GuardBook, HoldAcknowledgment},
    store::fleet_records::{DesktopKeyChange, LocalRevokeSubmission, PendingLocalRevoke},
    EncryptedStore, StoreOpError,
};
use serde_json::{json, Value};
use tokio::{
    sync::{oneshot, watch, Notify, OwnedMutexGuard},
    time::{sleep, sleep_until, timeout, Instant},
};

use crate::{
    federation::outbound::{Subscription, SubscriptionEvent},
    federation::{management_surface, OutboundClient, OutboundError, RouteCall},
    wall_deadline::reached,
    ReadSurface,
};

use super::{keybook, now_ms, CALL_BUDGET};

pub(crate) const RETRY_INTERVAL: Duration = Duration::from_secs(60);
pub(super) const REPORT: &str = "callosum.fleet_result_report";
pub(super) const REVOKE_SIGN: &str = "callosum.fleet_revoke_sign";
pub(super) const RESYNC: &str = "callosum.fleet_resync";
const STARTUP_WAIT_LIMIT: Duration = Duration::from_secs(5);
/// Shared permissions pause until the watch brings a book, and Connected Devices often starts
/// or restarts a moment after the vault. The wait doubles up to the usual retry interval.
const WATCH_REOPEN_WAIT: Duration = Duration::from_secs(1);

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
    bookkeeping: Notify,
    resync_changed: Notify,
    observing_book: AtomicBool,
    last_delivery: Mutex<Option<Instant>>,
    pub(crate) revoke_wake: Arc<Notify>,
    adoption_pending: AtomicBool,
    /// Set at startup until a readable watch book drives a successful recheck.
    startup_read_pending: AtomicBool,
    /// True until the first bounded roster read has ended, successfully or not.
    first_attempt_pending: watch::Sender<bool>,
    watched_keys: Mutex<Option<Arc<WatchedKeyRows>>>,
    #[cfg(test)]
    pub(crate) stub: std::sync::OnceLock<Stub>,
    #[cfg(test)]
    watch_stub:
        std::sync::OnceLock<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<SubscriptionEvent>>>,
    #[cfg(test)]
    pub(super) revoke_pass_completed: Notify,
    #[cfg(test)]
    pub(super) book_processed: Notify,
    #[cfg(test)]
    pub(super) book_retrying: Notify,
    #[cfg(test)]
    pub(super) watch_ended: Notify,
    #[cfg(test)]
    pub(super) resync_reply_processed: Notify,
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
    async fn subscribe_keys(&self) -> Result<Subscription, OutboundError> {
        self.client
            .as_ref()
            .ok_or_else(|| OutboundError::Unavailable("no outbound client".into()))?
            .subscribe(
                "callosum",
                RouteCall {
                    target: management_surface("callosum"),
                    prelude: None,
                    request: json!({"method": keybook::WATCH, "params": {}}),
                },
                STARTUP_WAIT_LIMIT,
            )
            .await
    }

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

#[derive(Clone, Debug, Eq, PartialEq)]
struct Resync {
    request: String,
    hold: Option<HoldAcknowledgment>,
}

impl Resync {
    fn ready(
        store: &EncryptedStore,
        previous: Option<&Self>,
        retry_delayed: bool,
    ) -> Result<Option<Self>, StoreOpError> {
        if let Some(hold) = store.fleet_guard_hold_ack()? {
            if let Some(previous) = previous.filter(|p| p.hold.as_ref() == Some(&hold)) {
                return Ok(Some(previous.clone()));
            }
            use ring::rand::{SecureRandom, SystemRandom};
            let mut id = [0; 16];
            SystemRandom::new()
                .fill(&mut id)
                .map_err(|_| StoreOpError::Store("cannot name fleet hold acknowledgment".into()))?;
            return Ok(Some(Self {
                request: id.iter().map(|byte| format!("{byte:02x}")).collect(),
                hold: Some(hold),
            }));
        }
        if retry_delayed {
            return Ok(None);
        }
        Ok(store.fleet_guard_catch_up_request()?.map(|request| Self {
            request,
            hold: None,
        }))
    }

    fn is_current(&self, store: &EncryptedStore) -> Result<bool, StoreOpError> {
        match &self.hold {
            Some(hold) => Ok(store.fleet_guard_hold_ack()?.as_ref() == Some(hold)),
            None => store.fleet_guard_request_is_current(&self.request),
        }
    }

    fn params(&self) -> Value {
        match &self.hold {
            Some(hold) => json!({"request": self.request, "hold": hold.hold}),
            None => json!({"request": self.request}),
        }
    }
}

fn result_refusal_code(value: &Value) -> Option<&str> {
    value["error"]["code"].as_str().or(value["code"].as_str())
}

async fn carrier_resync(surface: &ReadSurface, callosum: &Callosum, retry_interval: Duration) {
    let carrier = &surface.fleet_carrier;
    let store = surface.store();
    let mut writes = store.subscribe_writes();
    let mut previous = None;
    let mut last_attempt = None;
    let mut acknowledged = false;
    let mut reply = None;
    let mut refused_at = None;
    loop {
        // A book can become durable while the watch is still processing its frame.
        // Let the watch finish it (and take any already-queued replacement) first.
        if carrier.observing_book.load(Ordering::Acquire) {
            carrier.resync_changed.notified().await;
            continue;
        }
        // A protocol refusal ends the old question immediately, but retries must not spin.
        // A different wait can still send as soon as its book is ready.
        let mut deadline = refused_at
            .filter(|(epoch, _)| store.fleet_guard_question_epoch() == Some(*epoch))
            .map(|(_, at)| carrier.last_delivery_or_later(at) + retry_interval)
            .filter(|at| *at > Instant::now());
        let candidate = Resync::ready(store, previous.as_ref(), deadline.is_some());
        if let Ok(Some(current)) = &candidate {
            if previous.as_ref() != Some(current) {
                reply = None;
                previous = Some(current.clone());
                last_attempt = None;
                acknowledged = false;
            }
            if reply.is_none() && !acknowledged {
                let retry_at = last_attempt.map(|sent: Instant| {
                    if current.hold.is_some() {
                        sent + retry_interval
                    } else {
                        carrier.last_delivery_or_later(sent) + retry_interval
                    }
                });
                if retry_at.is_none_or(|at| at <= Instant::now()) {
                    last_attempt = Some(Instant::now());
                    // Finish any outstanding publication before revalidating. Neither the
                    // writer nor the delivery lock is held when the outbound call is polled.
                    let published =
                        current.hold.is_none() || store.retry_fleet_guard_mark().is_ok();
                    if published && current.is_current(store).unwrap_or(false) {
                        reply = Some(Box::pin(callosum.request(RESYNC, current.params())));
                    } else {
                        deadline = Some(Instant::now() + retry_interval);
                    }
                } else {
                    deadline = retry_at;
                }
            }
        } else {
            // Cancel a superseded send, but keep its request ID if an unreadable book only
            // suspends the same wait. A new watch or hold gets a fresh ID.
            reply = None;
            if candidate.is_err() {
                deadline = Some(Instant::now() + retry_interval);
            }
        }

        tokio::select! {
            biased;
            _ = carrier.resync_changed.notified() => {},
            changed = writes.changed() => {
                if changed.is_err() { return }
            },
            _ = async { sleep_until(deadline.unwrap()).await }, if deadline.is_some() => {},
            result = async { reply.as_mut().unwrap().await }, if reply.is_some() => {
                reply = None;
                if let Some(sent) = &previous {
                    let code = match &result {
                        Ok(value) => result_refusal_code(value),
                        Err(OutboundError::ModuleRefused { code, .. }) => Some(code.as_str()),
                        Err(_) => None,
                    };
                    // This call always includes a request ID, and adds a hold ID only
                    // to acknowledge a hold. Rejecting that format differs from not being ready.
                    if code == Some("fed_bad_request") && sent.hold.is_none() {
                        if let Some(epoch) = store.fleet_guard_refuse_request(&sent.request) {
                            refused_at = Some((epoch, Instant::now()));
                        }
                    } else if sent.is_current(store).unwrap_or(false) {
                        if code == Some("fed_bad_request") {
                            store.note_fleet_guard_resync_support(false);
                        } else if code.is_none() && result.is_ok_and(|value| {
                            value.is_object() && value.get("error").is_none()
                        }) {
                            store.note_fleet_guard_resync_support(true);
                            // Transport success is never itself a caught-up notice.
                            acknowledged = sent.hold.is_some();
                        }
                    }
                }
                #[cfg(test)]
                carrier.resync_reply_processed.notify_one();
            },
        }
    }
}

enum WatchEnd {
    Lost,
    Refused,
    Unsupported,
}

impl WatchEnd {
    fn refused(code: Option<&str>) -> Self {
        // Connected Devices answers a method that it doesn't know with `fed_bad_request`. The
        // watch sends no parameters that it could object to instead.
        if matches!(code, Some("unknown_method" | "fed_bad_request")) {
            Self::Unsupported
        } else {
            Self::Refused
        }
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

/// Held from before the first served request until the first roster attempt has ended.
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
    fn last_delivery_or_later(&self, at: Instant) -> Instant {
        self.last_delivery
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map_or(at, |delivered| at.max(delivered))
    }

    /// Re-evaluate the fleet records with the local store alone, then return the
    /// carrier's task. `None` means that the store failed.
    ///
    /// The first roster read can need replies that only the daemon's main loop hands over, so it
    /// happens in the returned task, which must be spawned and never awaited before that
    /// loop runs. Until the first read attempt has ended, the task keeps `serial`: record
    /// signing, deliveries and fleet changes then see its result, as they would if the
    /// daemon had waited for it.
    pub(crate) async fn start(
        surface: &Arc<ReadSurface>,
        client: Option<OutboundClient>,
        retry_interval: Duration,
    ) -> Option<impl std::future::Future<Output = ()> + Send + 'static> {
        let carrier = &surface.fleet_carrier;
        let _ = surface.store().start_fleet_guard();
        let writes = surface.subscribe_writes();
        let hold = StartupHold::acquire(surface).await;
        let callosum = carrier.callosum(client.as_ref());
        let checked = carrier
            .recheck_with_keys(surface, &callosum, Recheck::Startup)
            .await;
        if matches!(checked, Err(error) if !error.is_fleet_guard_mark_unpublished()) {
            return None;
        }
        carrier.startup_read_pending.store(true, Ordering::Relaxed);
        let surface = Arc::clone(surface);
        Some(async move {
            let rechecked_at = now_ms();
            let _ = timeout(
                STARTUP_WAIT_LIMIT,
                keybook::reconcile_bookkeeping(&callosum, surface.store()),
            )
            .await;
            drop(hold);
            tokio::select! {
                biased;
                _ = Self::run_watch(&surface, &callosum, retry_interval) => {},
                _ = carrier_resync(&surface, &callosum, retry_interval) => {},
                _ = Self::run(Arc::clone(&surface), client, retry_interval, writes, rechecked_at) => {},
            }
        })
    }

    /// Wait until the first roster attempt after the start has ended. Returns at once when
    /// it already has, and after a failed attempt too.
    pub(crate) async fn first_attempt_ended(&self) -> bool {
        let mut pending = self.first_attempt_pending.subscribe();
        let ended = timeout(STARTUP_WAIT_LIMIT, pending.wait_for(|pending| !pending)).await;
        ended.is_ok_and(|result| result.is_ok())
    }

    /// Wait without a store or carrier lock. The caller must repeat admission after a book.
    pub(crate) async fn wait_for_first_book(store: &EncryptedStore) -> bool {
        let mut writes = store.subscribe_writes();
        timeout(STARTUP_WAIT_LIMIT, async {
            while store.fleet_guard_waiting_for_first_book() {
                writes.changed().await?;
            }
            Ok::<_, watch::error::RecvError>(())
        })
        .await
        .is_ok_and(|result| result.is_ok())
    }

    /// A phone approval uses stored approval keys, which the first bookkeeping read may
    /// retire. A timeout does not allow the approval to proceed with the stale keys.
    pub(crate) async fn after_startup_phone_read(
        &self,
        method: &str,
        serve: impl std::future::Future<Output = crate::secret_phone::PhoneAnswer>,
    ) -> crate::secret_phone::PhoneAnswer {
        if method == "secret.approve" && !self.first_attempt_ended().await {
            crate::secret_phone::PhoneAnswer::Reply(transient("keybook_unavailable"))
        } else {
            serve.await
        }
    }

    fn rows(&self) -> Option<Arc<WatchedKeyRows>> {
        self.watched_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn replace_rows(&self, rows: Option<WatchedKeyRows>) {
        *self.watched_keys.lock().unwrap_or_else(|e| e.into_inner()) = rows.map(Arc::new);
    }

    #[cfg(test)]
    pub(crate) fn set_test_book(&self, surface: &ReadSurface, book: &Value) {
        let machine = surface.fleet_record_guard().unwrap().machine_id();
        let store = surface.store();
        store.start_fleet_guard().unwrap();
        store
            .submit_fleet_guard_book(&GuardBook::decode(book, machine).unwrap(), || {
                store.retry_fleet_guard_mark()
            })
            .unwrap();
        let rows = WatchedKeyRows::decode(book, machine).unwrap();
        rows.record_left_out(store).unwrap();
        self.replace_rows(Some(rows));
    }

    #[cfg(test)]
    pub(crate) fn test_watch(&self) -> tokio::sync::mpsc::Sender<SubscriptionEvent> {
        let (send, receive) = tokio::sync::mpsc::channel(16);
        assert!(self
            .watch_stub
            .set(tokio::sync::Mutex::new(receive))
            .is_ok());
        send
    }

    fn watched<'a>(
        surface: &ReadSurface,
        rows: &'a Option<Arc<WatchedKeyRows>>,
    ) -> Option<(BookEpoch, &'a WatchedKeyRows)> {
        surface
            .store()
            .fleet_guard_book_epoch()
            .zip(rows.as_deref())
    }

    async fn run_watch(surface: &Arc<ReadSurface>, callosum: &Callosum, retry_interval: Duration) {
        let carrier = &surface.fleet_carrier;
        let first_wait = WATCH_REOPEN_WAIT.min(retry_interval);
        let mut wait = first_wait;
        loop {
            let ended = carrier.watch_once(surface, callosum, retry_interval).await;
            let store = surface.store();
            match ended {
                WatchEnd::Lost => store.fleet_guard_watch_ended(false),
                WatchEnd::Refused => store.fleet_guard_watch_ended(true),
                WatchEnd::Unsupported => store.fleet_guard_watch_unsupported(),
            }
            carrier.resync_changed.notify_one();
            {
                let _serial = carrier.serial.lock().await;
                if carrier.rows().is_some() {
                    wait = first_wait;
                }
                carrier.replace_rows(None);
            }
            #[cfg(test)]
            carrier.watch_ended.notify_one();
            sleep(wait).await;
            wait = wait.saturating_mul(2).min(retry_interval);
            carrier.bookkeeping.notify_one();
        }
    }

    async fn watch_once(
        &self,
        surface: &Arc<ReadSurface>,
        callosum: &Callosum,
        retry_interval: Duration,
    ) -> WatchEnd {
        #[cfg(test)]
        if let Some(stub) = self.watch_stub.get() {
            let mut receiver = stub.lock().await;
            while let Some(event) = receiver.recv().await {
                match event {
                    SubscriptionEvent::Data(book) => {
                        self.observe_book(surface, callosum, &book, retry_interval)
                            .await
                    }
                    SubscriptionEvent::End => return WatchEnd::Lost,
                    SubscriptionEvent::Error { code, .. } => {
                        return WatchEnd::refused(Some(&code));
                    }
                    SubscriptionEvent::Response(value) => {
                        return WatchEnd::refused(result_refusal_code(&value));
                    }
                }
            }
            return WatchEnd::Lost;
        }
        let mut stream = match callosum.subscribe_keys().await {
            Ok(stream) => stream,
            Err(OutboundError::Unavailable(_)) => return WatchEnd::Lost,
            // Opening the route does not yet test whether its watch operation exists.
            Err(_) => return WatchEnd::Refused,
        };
        loop {
            match stream.next_event().await {
                Ok(SubscriptionEvent::Data(book)) => {
                    self.observe_book(surface, callosum, &book, retry_interval)
                        .await
                }
                Ok(SubscriptionEvent::End) | Err(OutboundError::Unavailable(_)) => {
                    return WatchEnd::Lost;
                }
                Ok(SubscriptionEvent::Error { code, .. }) => {
                    return WatchEnd::refused(Some(&code));
                }
                Ok(SubscriptionEvent::Response(value)) => {
                    return WatchEnd::refused(result_refusal_code(&value));
                }
                Err(_) => return WatchEnd::Refused,
            }
        }
    }

    async fn observe_book(
        &self,
        surface: &Arc<ReadSurface>,
        callosum: &Callosum,
        value: &Value,
        retry_interval: Duration,
    ) {
        self.observing_book.store(true, Ordering::Release);
        self.resync_changed.notify_one();
        self.install_book(surface, callosum, value, retry_interval)
            .await;
        self.observing_book.store(false, Ordering::Release);
        self.resync_changed.notify_one();
        #[cfg(test)]
        self.book_processed.notify_one();
    }

    async fn install_book(
        &self,
        surface: &Arc<ReadSurface>,
        callosum: &Callosum,
        value: &Value,
        retry_interval: Duration,
    ) {
        let Some(guard) = surface.fleet_record_guard() else {
            return;
        };
        let store = surface.store();
        {
            let _serial = self.serial.lock().await;
            self.replace_rows(None);
            store.fleet_guard_book_unreadable();
            self.resync_changed.notify_one();
        }
        let Some(book) = GuardBook::decode(value, guard.machine_id()) else {
            return;
        };
        let Some(rows) = WatchedKeyRows::decode(value, guard.machine_id()) else {
            return;
        };
        // Do not advance to another frame while a transition still needs its write or mark.
        let mut published = false;
        let _serial = loop {
            if !published {
                let store = Arc::clone(store);
                let book = book.clone();
                published = crate::blocking_task(move || {
                    store.start_fleet_guard().is_ok()
                        && match store
                            .retry_fleet_guard_transition(|| store.retry_fleet_guard_mark())
                        {
                            Ok(Some(_)) => true,
                            Ok(None) => store
                                .submit_fleet_guard_book(&book, || store.retry_fleet_guard_mark())
                                .is_ok(),
                            Err(_) => false,
                        }
                })
                .await
                .unwrap_or(false);
            }
            let serial = self.serial.lock().await;
            if published && rows.record_left_out(store).is_ok() {
                break serial;
            }
            drop(serial);
            #[cfg(test)]
            self.book_retrying.notify_one();
            sleep(retry_interval).await;
        };
        self.replace_rows(Some(rows));
        let _ = self
            .recheck_with_keys(surface, callosum, Recheck::Retry)
            .await;
        self.settle_card_answers(surface, callosum.client.as_ref())
            .await;
        self.bookkeeping.notify_one();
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
        let rows = self.rows();
        match guard
            .deliver_watched(store, bytes, now_ms, Self::watched(surface, &rows), &sink)
            .await
        {
            Ok(answer) => {
                *self.last_delivery.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(Instant::now());
                self.resync_changed.notify_one();
                if answer.reason.as_deref() == Some("record_unsettled") {
                    return transient("record_unsettled");
                }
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
    /// cannot get ahead of adoption's report handoff. Roster reads update bookkeeping;
    /// only the current watch book supplies record keys. Result reports are queued.
    pub(crate) async fn recheck(
        &self,
        surface: &Arc<ReadSurface>,
        client: Option<&OutboundClient>,
        trigger: Recheck,
    ) -> bool {
        if surface.fleet_record_guard().is_none() {
            return true;
        }
        // Even when every held record is already accepted, the read updates
        // removal history and resolves key state brought back by a vault restore.
        let callosum = self.callosum(client);
        keybook::reconcile_bookkeeping(&callosum, surface.store()).await;
        self.recheck_with_keys(surface, &callosum, trigger)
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
        let Ok(proved) = snapshot.change_desktop_key_bookkeeping(store, change, now_ms) else {
            return transient("store_error");
        };
        let _ = self
            .recheck_with_keys(surface, &callosum, Recheck::LocalChange)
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
    ) -> Result<(), StoreOpError> {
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
        let rows = self.rows();
        let keys = Self::watched(surface, &rows);
        let have_keys = keys.is_some();
        let trigger = if self.adoption_pending() {
            Recheck::Adopted
        } else if have_keys && self.startup_read_pending.load(Ordering::Relaxed) {
            Recheck::Startup
        } else {
            trigger
        };
        if let Err(error) = guard
            .recheck_watched(surface.store(), now_ms, trigger, keys, &sink)
            .await
        {
            if !error.is_fleet_guard_mark_unpublished() {
                tracing::warn!(target: "ck_claustrum::callosum_fleet::lifecycle", "fleet record re-evaluation failed");
            }
            return Err(error);
        }
        self.adoption_pending.store(false, Ordering::Relaxed);
        if have_keys {
            self.startup_read_pending.store(false, Ordering::Relaxed);
        }
        if let Some((epoch, _)) = keys {
            surface.store().fleet_guard_rechecked(epoch)?;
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
            #[cfg(test)]
            carrier.revoke_pass_completed.notify_one();
            tokio::select! {
                _ = carrier.revoke_wake.notified() => {},
                _ = surface.store().local_fleet_revoke_ready() => {},
                _ = tokio::time::sleep(retry_interval), if retry => {},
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
            after = intent.record_id.clone();
            if let Some(result) = callosum.submit_revoke(&intent).await {
                let stored = store.clone();
                revoke_store_work(move || stored.finish_local_fleet_revoke(&intent, result))
                    .await?;
            } else {
                retry = true;
            }
        }
    }

    pub(crate) async fn run(
        surface: Arc<ReadSurface>,
        client: Option<OutboundClient>,
        retry_interval: Duration,
        mut writes: watch::Receiver<()>,
        mut last_rechecked: u64,
    ) {
        let guard = surface.fleet_record_guard();
        let carrier = &surface.fleet_carrier;
        let mut retry_at = None;
        let mut recheck_failed = false;
        let mut answers_waiting = false;
        let mut leftovers_wait = true;
        loop {
            // Once for each start, but only when the fleet's records are here. Their arrival is
            // a store write, which wakes this loop.
            if let Some(guard) = guard.filter(|_| leftovers_wait) {
                match guard.end_leftover_secret_permissions(surface.store(), now_ms) {
                    Ok(done) => leftovers_wait = !done,
                    Err(_) => recheck_failed = true,
                }
            }
            // A wake after a deadline must not make that deadline disappear
            // from the schedule before evaluation notices the elapsed time.
            let work = guard.map(|guard| guard.recheck_work(surface.store(), last_rechecked));
            let needs_retry = recheck_failed
                || answers_waiting
                || surface.store().fleet_guard_mark_pending()
                || surface.store().fleet_guard_startup_pending()
                || guard.is_some_and(|_| {
                    carrier.startup_read_pending.load(Ordering::Relaxed)
                        || carrier.adoption_pending()
                })
                || work
                    .as_ref()
                    .is_some_and(|work| work.as_ref().map_or(true, |work| work.retry));
            let deadline = work
                .and_then(Result::ok)
                .and_then(|work| work.next_deadline_ms);
            let retry = if needs_retry {
                *retry_at.get_or_insert_with(|| Instant::now() + retry_interval)
            } else {
                retry_at = None;
                Instant::now()
            };
            let trigger = tokio::select! {
                _ = carrier.wake.notified() => continue,
                _ = carrier.bookkeeping.notified() => Recheck::LocalChange,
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
            if matches!(trigger, Recheck::Retry) {
                let store = surface.store();
                if store.fleet_guard_startup_pending() {
                    let _ = store.start_fleet_guard();
                } else {
                    let _ = store.retry_fleet_guard_mark();
                }
            }
            if guard.is_none() {
                continue;
            }
            let callosum = carrier.callosum(client.as_ref());
            keybook::reconcile_bookkeeping(&callosum, surface.store()).await;
            let _serial = carrier.serial.lock().await;
            last_rechecked = now_ms();
            // A committed card answer changes the store, which wakes this loop.
            answers_waiting = carrier.settle_card_answers(&surface, client.as_ref()).await;
            recheck_failed = carrier
                .recheck_with_keys(&surface, &callosum, trigger)
                .await
                .is_err();
        }
    }

    /// Give the guard the exact container of each record-backed card answer, then check
    /// each waiting local answer against the current watch book. Returns whether an answer
    /// still needs retry, including when the roster has not counted its key. Callers hold `serial`.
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
        let rows = self.rows();
        let keys = Self::watched(surface, &rows);
        let mut retry = false;
        for container in containers {
            let delivered = guard
                .deliver_watched(store, &container, now_ms, keys, &sink)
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
        let Some((_, rows)) = keys else {
            return true;
        };
        let Ok(keys) = rows.verification_keys(store) else {
            return true;
        };
        match store.settle_watched_card_answers_with_clock(&keys, now, || {
            i64::try_from(now_ms()).unwrap_or(i64::MAX)
        }) {
            Ok(needs_bookkeeping) => retry || needs_bookkeeping,
            Err(_) => {
                tracing::warn!(target: "ck_claustrum::callosum_fleet::lifecycle", "fleet card answers could not be verified");
                true
            }
        }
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

#[cfg(test)]
#[path = "hold_ack_tests.rs"]
mod hold_ack_tests;
