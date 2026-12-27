//! Follow Connected Devices independently of the login-sharing setting.

use std::sync::Arc;

use credentials_core::store::{EncryptedStore, ReplacementEvent, ReplacementState, StoreOpError};
use serde_json::{json, Value};
use tokio::{sync::oneshot, task::JoinHandle, time::Instant};

use super::{
    management_surface,
    outbound::{Subscription, SubscriptionEvent},
    sharing::{bounded_first_notice, retry_delay},
    OutboundClient, RouteCall, ADMIN_OP_BUDGET,
};
use crate::supervisor_catalog::declares;

const MODULE: &str = "callosum";

fn decode_notice(body: Value) -> Result<Option<ReplacementEvent>, ()> {
    let replacement = body.get("replacement").ok_or(())?;
    if replacement.is_null() {
        return Ok(None);
    }
    let id = replacement["id"].as_str().ok_or(())?;
    let at_ms = replacement["at_ms"].as_i64().ok_or(())?;
    let state = match replacement["state"].as_str() {
        Some("replaced") => ReplacementState::Replaced,
        Some("kept") => ReplacementState::Kept,
        _ => return Err(()),
    };
    ReplacementEvent::new(id.to_owned(), at_ms, state)
        .map(Some)
        .ok_or(())
}

#[derive(Default)]
struct Feed {
    subscription: Option<Subscription>,
    failures: u32,
}

impl Feed {
    async fn subscribe(client: &OutboundClient) -> Option<Subscription> {
        let catalog = client
            .control_request(&json!({"op":"catalog.list"}), ADMIN_OP_BUDGET)
            .await
            .ok()?;
        if !declares(&catalog, MODULE, &["replacement/v1"]) {
            return None;
        }
        client
            .subscribe(
                MODULE,
                RouteCall {
                    target: management_surface(MODULE),
                    prelude: None,
                    request: json!({"method":"callosum.replacement_watch", "params":{}}),
                },
                ADMIN_OP_BUDGET,
            )
            .await
            .ok()
    }

    async fn receive(&mut self, client: &OutboundClient) -> Result<Option<ReplacementEvent>, ()> {
        let event = if let Some(subscription) = self.subscription.as_mut() {
            subscription.next_event().await
        } else {
            let mut subscription = Self::subscribe(client).await.ok_or(())?;
            let event = match bounded_first_notice(&mut subscription).await {
                Ok(event) => event,
                Err(_) => {
                    // A route that accepted the write may be dead without a route-close frame.
                    client.invalidate_subscription(MODULE, &subscription);
                    return Err(());
                }
            };
            self.subscription = Some(subscription);
            event
        };
        match event {
            Ok(SubscriptionEvent::Data(body)) => decode_notice(body),
            _ => Err(()),
        }
    }

    async fn next(&mut self, client: &OutboundClient) -> Option<ReplacementEvent> {
        loop {
            match self.receive(client).await {
                Ok(notice) => {
                    self.failures = 0;
                    return notice;
                }
                Err(()) => {
                    self.subscription = None;
                    self.failures = self.failures.saturating_add(1);
                    let at = Instant::now() + retry_delay(self.failures);
                    #[cfg(test)]
                    tests::report_backoff(tests::Backoff::Feed(at));
                    tokio::time::sleep_until(at).await;
                }
            }
        }
    }
}

enum StoreWork {
    Apply(ReplacementEvent),
    Queue(ReplacementEvent),
    Retry,
}

impl StoreWork {
    fn run(self, store: &EncryptedStore) -> Result<(), StoreOpError> {
        match self {
            Self::Apply(event) => store.apply_replacement(Some(&event)).map(|_| ()),
            Self::Queue(event) => store.queue_replacement(&event),
            Self::Retry => store.retry_replacement().map(|_| ()),
        }
    }
}

type StoreJob = JoinHandle<Result<(), StoreOpError>>;

fn store_retry_at(failures: u32) -> Instant {
    let at = Instant::now() + retry_delay(failures);
    #[cfg(test)]
    tests::report_backoff(tests::Backoff::Store(at));
    at
}

pub(crate) async fn run(
    store: Arc<EncryptedStore>,
    client: OutboundClient,
    stop: oneshot::Receiver<()>,
) {
    run_with(client, stop, move |work| work.run(&store)).await;
}

async fn run_with(
    client: OutboundClient,
    mut stop: oneshot::Receiver<()>,
    store: impl Fn(StoreWork) -> Result<(), StoreOpError> + Send + Sync + 'static,
) {
    let mut active = None;
    tokio::select! {
        biased;
        _ = &mut stop => {},
        _ = follow(&client, Arc::new(store), &mut active) => {},
    }
    // Dropping the feed cancels its subscription immediately. Work already handed
    // to the blocking pool must finish, but no new work can start during shutdown.
    if let Some(job) = active {
        let _ = job.await;
    }
}

async fn follow<S>(client: &OutboundClient, store: Arc<S>, active: &mut Option<StoreJob>)
where
    S: Fn(StoreWork) -> Result<(), StoreOpError> + Send + Sync + 'static,
{
    let mut feed = Feed::default();
    let mut retry_at = None;
    let mut failures = 0u32;
    loop {
        let notice = {
            let next = feed.next(client);
            tokio::pin!(next);
            loop {
                let Some(at) = retry_at else {
                    break next.await;
                };
                // Keep the transport future alive across store retries, including
                // when it is still looking for a live subscription.
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(at) => {
                        match store_job(&store, active, StoreWork::Retry).await {
                            Ok(()) => {
                                retry_at = None;
                                failures = 0;
                            }
                            Err(StoreOpError::Fenced { .. }) => return,
                            Err(_) => {
                                failures = failures.saturating_add(1);
                                retry_at = Some(store_retry_at(failures));
                            }
                        }
                    }
                    notice = &mut next => break notice,
                }
            }
        };
        if let Some(event) = notice {
            if retry_at.is_some() {
                // Accept later notices in order without moving the retry deadline.
                if store_job(&store, active, StoreWork::Queue(event))
                    .await
                    .is_err()
                {
                    return;
                }
            } else {
                match store_job(&store, active, StoreWork::Apply(event)).await {
                    Ok(()) => {}
                    Err(StoreOpError::Fenced { .. }) => return,
                    Err(_) => {
                        failures = 1;
                        retry_at = Some(store_retry_at(failures));
                    }
                }
            }
        }
    }
}

async fn store_job<S>(
    store: &Arc<S>,
    active: &mut Option<StoreJob>,
    work: StoreWork,
) -> Result<(), StoreOpError>
where
    S: Fn(StoreWork) -> Result<(), StoreOpError> + Send + Sync + 'static,
{
    let store = Arc::clone(store);
    let job = active.insert(tokio::task::spawn_blocking(move || store(work)));
    let result = job.await.unwrap_or_else(|_| {
        Err(StoreOpError::Store(
            "replacement watch store job stopped".into(),
        ))
    });
    *active = None;
    result
}

#[cfg(test)]
#[path = "replacement_watch_tests.rs"]
mod tests;
