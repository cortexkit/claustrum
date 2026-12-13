use std::{
    future::pending,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use credentials_core::{
    fleet_record_guard::{FleetKeyBook, FleetReport, Recheck, ReportSink, ResultState},
    store::fleet_records::DesktopKeyChange,
};
use serde_json::{json, Value};
use tokio::{
    sync::{oneshot, Notify},
    time::{sleep_until, Instant},
};

use crate::{
    federation::{management_surface, OutboundClient, RouteCall},
    ReadSurface,
};

use super::{keybook, now_ms, CALL_BUDGET};

pub(crate) const RETRY_INTERVAL: Duration = Duration::from_secs(60);
pub(super) const REPORT: &str = "callosum.fleet_result_report";

#[derive(Default)]
pub(crate) struct Carrier {
    tail: Mutex<Option<oneshot::Receiver<()>>>,
    pub(crate) serial: tokio::sync::Mutex<()>,
    wake: Notify,
    adoption_pending: AtomicBool,
    #[cfg(test)]
    pub(super) stub: std::sync::OnceLock<Stub>,
}

#[cfg(test)]
type Stub = Arc<
    dyn Fn(RouteCall) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Value>> + Send>>
        + Send
        + Sync,
>;

#[derive(Clone)]
pub(super) struct Callosum {
    client: Option<OutboundClient>,
    #[cfg(test)]
    stub: Option<Stub>,
}

impl Callosum {
    pub(super) async fn call(&self, method: &str, params: Value) -> Option<Value> {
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
            .as_ref()?
            .call("callosum", call, CALL_BUDGET)
            .await
            .ok()
    }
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

impl Carrier {
    fn callosum(&self, client: Option<&OutboundClient>) -> Callosum {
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
        let Some(guard) = surface.fleet_record_guard() else {
            return transient("machine_id_unavailable");
        };
        let store = surface.store();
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
                    if answer.state == ResultState::Refused {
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
    }

    pub(super) async fn change_desktop_key(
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
        self.recheck_with_keys(
            surface,
            &callosum,
            Recheck::LocalChange,
            std::future::ready(Some(keys)),
        )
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
    ) -> bool {
        let Some(guard) = surface.fleet_record_guard() else {
            return true;
        };
        if trigger == Recheck::Adopted {
            self.adoption_pending.store(true, Ordering::Relaxed);
            self.wake.notify_one();
        }
        let trigger = if self.adoption_pending() {
            Recheck::Adopted
        } else {
            trigger
        };
        let sink = Sink {
            callosum: callosum.clone(),
            surface,
        };
        let keys = keys.await;
        if guard
            .recheck(
                surface.store(),
                now_ms,
                trigger,
                std::future::ready(keys),
                &sink,
            )
            .await
            .is_err()
        {
            tracing::warn!("fleet record re-evaluation failed");
            return false;
        }
        self.adoption_pending.store(false, Ordering::Relaxed);
        true
    }

    pub(crate) fn adoption_pending(&self) -> bool {
        self.adoption_pending.load(Ordering::Relaxed)
    }

    pub(crate) async fn run(
        surface: Arc<ReadSurface>,
        client: Option<OutboundClient>,
        retry_interval: Duration,
        mut writes: tokio::sync::watch::Receiver<()>,
        mut last_rechecked: u64,
    ) {
        let Some(guard) = surface.fleet_record_guard() else {
            return;
        };
        let carrier = &surface.fleet_carrier;
        let mut retry_at = None;
        let mut recheck_failed = false;
        loop {
            let now = now_ms();
            // A wake after a deadline must not make that deadline disappear
            // from the schedule before evaluation notices the elapsed time.
            let work = guard.recheck_work(surface.store(), last_rechecked);
            let needs_retry = recheck_failed
                || carrier.adoption_pending()
                || work.as_ref().map_or(true, |work| work.retry);
            let deadline = work
                .ok()
                .and_then(|work| work.next_deadline_ms)
                .and_then(|ms| {
                    Instant::now().checked_add(Duration::from_millis(ms.saturating_sub(now)))
                });
            let retry = if needs_retry {
                *retry_at.get_or_insert_with(|| Instant::now() + retry_interval)
            } else {
                retry_at = None;
                Instant::now()
            };
            let trigger = tokio::select! {
                _ = carrier.wake.notified() => continue,
                _ = sleep_until(retry), if needs_retry => {
                    retry_at = None;
                    Recheck::Retry
                }
                _ = wait_deadline(deadline) => Recheck::LocalChange,
                changed = writes.changed() => {
                    if changed.is_err() { return }
                    Recheck::LocalChange
                }
            };
            let _serial = carrier.serial.lock().await;
            last_rechecked = now_ms();
            recheck_failed = !carrier.recheck(&surface, client.as_ref(), trigger).await;
        }
    }
}

async fn wait_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(at) => sleep_until(at).await,
        None => pending().await,
    }
}

pub(super) fn transient(code: &str) -> Value {
    json!({"error":{"code":code,"class":"transient"}})
}

pub(super) fn warn_delivery(reason: &str) {
    tracing::warn!(reason, "fleet record delivery refused");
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
