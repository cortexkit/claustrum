//! Production JetStream transport for the vault's shared hub buckets.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_nats::connection::State;
use async_nats::jetstream::kv::{self, CreateErrorKind, UpdateErrorKind};
use async_trait::async_trait;
use cortexkit_bus_client::{
    BucketItem, BucketWatch, BusClientOptions, ConnectionState, Error, HubClient,
    HubUnavailableReason,
};
use cortexkit_bus_trait::BusError;
use subc_client_rs::{ConsumerOptions, SubcConsumer};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::federation::hub::{
    Backoff, Hub, HubEntry, HubError, HubEvent, HubIdentity, HubOperation, HubWatch,
    InstalledHubIdentity,
};

const MIN_HUB_OUTAGE_FOR_DEGRADED: Duration = Duration::from_secs(60);
const MIN_HUB_MOVE_FOR_DEGRADED: Duration = Duration::from_secs(15 * 60);
const SYNC_BUCKET_INFO_SUBJECT: &str = "$JS.hub.API.STREAM.INFO.KV_vault-synced-items";
const SYNC_BUCKET_PERMISSION_REFUSAL: &str =
    "Permissions Violation for Publish to \"$JS.hub.API.STREAM.INFO.KV_vault-synced-items\"";

#[derive(Clone, Copy)]
pub enum HubHealthStatus {
    NotSetUp,
    Moving,
    Unreachable(Option<HubUnavailableReason>),
}

#[derive(Default)]
pub(crate) struct HubHealth(Mutex<HubHealthState>);

#[derive(Default)]
struct HubHealthState {
    client: Option<Arc<HubClient>>,
    observation: HubObservation,
}

#[derive(Default)]
enum HubObservation {
    #[default]
    Clear,
    NotSetUp,
    Moving {
        since: Instant,
    },
    Outage {
        since: Instant,
        reason: Option<HubUnavailableReason>,
    },
}

impl HubHealthState {
    fn observe(&mut self, now: Instant, connection: Result<State, Error>) {
        let reason = match connection {
            Ok(State::Connected) | Err(Error::HubNotGranted) => {
                self.observation = HubObservation::Clear;
                return;
            }
            Err(Error::HubUnavailable(HubUnavailableReason::NotSetUp)) => {
                // Both initial connects and established clients report the typed reason
                // here. No configured hub means no outage, even after losing a connection.
                self.observation = HubObservation::NotSetUp;
                return;
            }
            Err(Error::HubUnavailable(HubUnavailableReason::Moving)) => {
                if !matches!(self.observation, HubObservation::Moving { .. }) {
                    self.observation = HubObservation::Moving { since: now };
                }
                return;
            }
            Err(Error::HubUnavailable(reason)) => Some(reason),
            _ => None,
        };
        let since = match self.observation {
            HubObservation::Outage { since, .. } => since,
            _ => now,
        };
        self.observation = HubObservation::Outage { since, reason };
    }
}

impl HubHealth {
    fn lock(&self) -> std::sync::MutexGuard<'_, HubHealthState> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn sample(&self, now: Instant) -> Option<HubHealthStatus> {
        let mut state = self.lock();
        if let Some(client) = &state.client {
            // Watch for outages even when reconnecting uses the same credential.
            let connection = client.client().map(|nats| nats.connection_state());
            state.observe(now, connection);
        }
        match state.observation {
            HubObservation::NotSetUp => Some(HubHealthStatus::NotSetUp),
            HubObservation::Moving { since } => {
                if now.saturating_duration_since(since) >= MIN_HUB_MOVE_FOR_DEGRADED {
                    Some(HubHealthStatus::Unreachable(Some(
                        HubUnavailableReason::Moving,
                    )))
                } else {
                    Some(HubHealthStatus::Moving)
                }
            }
            HubObservation::Outage { since, reason }
                if now.saturating_duration_since(since) >= MIN_HUB_OUTAGE_FOR_DEGRADED =>
            {
                Some(HubHealthStatus::Unreachable(reason))
            }
            _ => None,
        }
    }
}

pub(crate) async fn connect_with_retry<F>(
    health: Arc<HubHealth>,
    mut connect: impl FnMut() -> F,
) -> Option<Arc<dyn Hub>>
where
    F: Future<Output = Result<NatsHub, Error>>,
{
    // A new computer gets its hub a minute or two after the vault starts. The usual
    // pause of up to ten minutes would keep the vault from it long after setup is done.
    const MAX_PAUSE_SECONDS: u64 = 30;
    let mut backoff = Backoff::default();
    let mut reported_unavailable = false;
    loop {
        match connect().await {
            Ok(hub) => {
                let mut state = health.lock();
                state.client = Some(Arc::clone(&hub.client));
                state.observation = HubObservation::Clear;
                return Some(Arc::new(hub));
            }
            Err(Error::HubNotGranted) => {
                health
                    .lock()
                    .observe(Instant::now(), Err(Error::HubNotGranted));
                tracing::warn!(target: "federation", "hub sharing disabled: missing ck-bus hub grant for claustrum");
                return None;
            }
            Err(error) => {
                health.lock().observe(Instant::now(), Err(error));
                if !reported_unavailable {
                    reported_unavailable = true;
                    tracing::info!(target: "federation", "hub unavailable; retrying in the background");
                }
                tokio::time::sleep(backoff.next_delay_capped(MAX_PAUSE_SECONDS)).await;
            }
        }
    }
}

pub(crate) async fn connect() -> Result<NatsHub, Error> {
    let subc = SubcConsumer::connect_default(ConsumerOptions::default())
        .await
        .map_err(|_| Error::Reply("cannot connect to the supervisor for a hub credential"))?;
    let mut options = BusClientOptions::new("claustrum")?;
    // Let the vault observe each failed connect for its bus_unreachable health rule.
    options.startup_grace = std::time::Duration::ZERO;
    let client = HubClient::connect(Arc::new(subc), options).await?;
    let box_id = hub_box_id(&client)?;
    let identity = InstalledHubIdentity::new(client.connection_changes(), hub_identity(&client));
    Ok(NatsHub {
        client: Arc::new(client),
        box_id,
        identity: Mutex::new(identity),
        watch_failures: Mutex::default(),
    })
}

fn hub_box_id(client: &HubClient) -> Result<String, Error> {
    // The box id comes only from the hub credential issued by the computer's bus
    // module (ck-bus); a module must never derive it. A valid hub credential always
    // carries one, so `None` means there is no usable hub credential yet: retry
    // like an unavailable hub.
    client
        .box_id()
        .map(|box_id| box_id.as_str().to_owned())
        .ok_or(Error::Reply("hub credential is missing the box id"))
}

fn hub_identity(client: &HubClient) -> Option<HubIdentity> {
    let hub = client.hub()?;
    Some(HubIdentity {
        id: hub.id().to_owned(),
        generation: hub.generation(),
    })
}

pub(crate) struct NatsHub {
    client: Arc<HubClient>,
    box_id: String,
    identity: Mutex<InstalledHubIdentity>,
    /// The last failure text per bucket watch, so a retried failure logs once.
    watch_failures: Mutex<HashMap<String, String>>,
}

impl NatsHub {
    async fn bucket(&self, bucket: &str) -> Result<kv::Store, HubError> {
        // A context is bound to one NATS client, not to the credential manager.
        // Reopen it for every operation so we follow credential replacement.
        self.client
            .jetstream()
            .map_err(|_| HubError::Unavailable)?
            .get_key_value(bucket)
            .await
            .map_err(|error| map_nats_error_message(&error.to_string()))
    }
}

fn map_client_error(error: Error) -> HubError {
    match error {
        Error::Bus(BusError::Denied { subject, .. }) if subject == SYNC_BUCKET_INFO_SUBJECT => {
            HubError::PermissionDenied {
                subject: SYNC_BUCKET_INFO_SUBJECT,
            }
        }
        _ => HubError::Unavailable,
    }
}

fn map_nats_error_message(message: &str) -> HubError {
    // Only for the calls that go to async-nats directly: it reports this refusal as
    // display text alone. Match the full server text for this one subject so every
    // other refusal stays unavailable.
    if message.contains(SYNC_BUCKET_PERMISSION_REFUSAL) {
        HubError::PermissionDenied {
            subject: SYNC_BUCKET_INFO_SUBJECT,
        }
    } else {
        HubError::Unavailable
    }
}

#[async_trait]
impl Hub for NatsHub {
    fn box_id(&self) -> &str {
        &self.box_id
    }

    fn identity(&self) -> Option<HubIdentity> {
        self.identity
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(|| hub_identity(&self.client))
    }

    fn connection_state(&self) -> Option<watch::Receiver<ConnectionState>> {
        Some(self.client.connection_state())
    }

    fn connection_changes(&self) -> watch::Receiver<u64> {
        self.client.connection_changes()
    }

    async fn watch_bucket(&self, bucket: &str) -> Result<Box<dyn HubWatch>, HubError> {
        let result = self.client.watch_bucket(bucket).await;
        // Callers retry a failed watch quietly, so this is the one place its cause
        // is visible. Log each new cause once, and say when the watch opens again.
        let mut failures = self
            .watch_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match result {
            Ok(watch) => {
                if failures.remove(bucket).is_some() {
                    tracing::info!(target: "federation", bucket, "hub bucket watch opened");
                }
                Ok(Box::new(NatsWatch(Some(watch))))
            }
            Err(error) => {
                let text = error.to_string();
                if failures.get(bucket) != Some(&text) {
                    tracing::warn!(target: "federation", bucket, error = %text, "hub bucket watch failed; retrying");
                    failures.insert(bucket.to_owned(), text);
                }
                Err(map_client_error(error))
            }
        }
    }

    async fn entry(&self, bucket: &str, key: &str) -> Result<Option<HubEntry>, HubError> {
        // KV get hides tombstones; entry retains their revisions for compare-and-swap updates.
        self.bucket(bucket)
            .await?
            .entry(key)
            .await
            .map(|entry| entry.map(map_entry))
            .map_err(|_| HubError::Unavailable)
    }

    async fn create(&self, bucket: &str, key: &str, value: Vec<u8>) -> Result<u64, HubError> {
        self.bucket(bucket)
            .await?
            .create(key, value.into())
            .await
            .map_err(|error| map_create_error(error.kind()))
    }

    async fn update(
        &self,
        bucket: &str,
        key: &str,
        value: Vec<u8>,
        revision: u64,
    ) -> Result<u64, HubError> {
        self.bucket(bucket)
            .await?
            .update(key, value.into(), revision)
            .await
            .map_err(|error| map_update_error(error.kind()))
    }
}

struct NatsWatch(Option<BucketWatch>);

#[async_trait]
impl HubWatch for NatsWatch {
    async fn next(&mut self) -> Option<Result<HubEvent, HubError>> {
        let event = map_watch_item(self.0.as_mut()?.next().await);
        if event.is_err() {
            self.0 = None;
        }
        Some(event)
    }
}

fn map_watch_item(item: Result<BucketItem, Error>) -> Result<HubEvent, HubError> {
    match item {
        Ok(BucketItem::Put {
            key,
            revision,
            value,
        }) => Ok(HubEvent::Entry(HubEntry {
            key,
            value: value.to_vec(),
            revision,
            operation: HubOperation::Put,
        })),
        // bus-client reports both delete and purge as this tombstone.
        Ok(BucketItem::Delete { key, revision }) => Ok(HubEvent::Entry(HubEntry {
            key,
            value: Vec::new(),
            revision,
            operation: HubOperation::Delete,
        })),
        Ok(BucketItem::CaughtUp) => Ok(HubEvent::CaughtUp),
        Ok(_) => Err(HubError::Unavailable),
        Err(Error::BucketReset { bucket }) => Ok(HubEvent::BucketReset { bucket }),
        Err(error) => Err(map_client_error(error)),
    }
}

fn map_entry(entry: kv::Entry) -> HubEntry {
    HubEntry {
        key: entry.key,
        value: entry.value.to_vec(),
        revision: entry.revision,
        operation: match entry.operation {
            kv::Operation::Put => HubOperation::Put,
            kv::Operation::Delete => HubOperation::Delete,
            kv::Operation::Purge => HubOperation::Purge,
        },
    }
}

fn map_create_error(kind: CreateErrorKind) -> HubError {
    match kind {
        CreateErrorKind::AlreadyExists => HubError::Conflict,
        _ => HubError::Unavailable,
    }
}

fn map_update_error(kind: UpdateErrorKind) -> HubError {
    match kind {
        UpdateErrorKind::WrongLastRevision => HubError::Conflict,
        _ => HubError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{health_report_with_usage, HealthStatus, ModuleControlResponse, ReadSurface};
    use credentials_core::audit::{AuditCtx, AuditOp};

    #[test]
    fn hub_health_is_ok_at_59_seconds_degraded_at_60_and_clears_on_reconnect() {
        let (surface, store, _, _root) = crate::tests::tmp_surface_with_store(72);
        store
            .remove_audited("apikey:dead", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        surface.refresh_health();
        let hub = HubHealth::default();
        let start = Instant::now();
        let healthy = health_report_with_usage(&surface);
        assert!(matches!(
            healthy,
            ModuleControlResponse::HealthCheck {
                status: HealthStatus::Ok,
                detail: None,
                ..
            }
        ));
        let healthy_bytes = serde_json::to_vec(&healthy).unwrap();
        let refresh = |now| surface.refresh_health_with_hub(hub.sample(now));
        let wire_bytes = || serde_json::to_vec(&health_report_with_usage(&surface)).unwrap();

        refresh(start + Duration::from_secs(120));
        assert_eq!(
            wire_bytes(),
            healthy_bytes,
            "a never-started hub is healthy"
        );

        let outage = start + Duration::from_secs(120);
        hub.lock().observe(outage, Ok(State::Disconnected));
        let before_limit = outage + Duration::from_secs(59);
        hub.lock().observe(before_limit, Ok(State::Pending));
        refresh(before_limit);
        assert_eq!(wire_bytes(), healthy_bytes);

        let at_limit = outage + Duration::from_secs(60);
        refresh(at_limit - Duration::from_nanos(1));
        assert_eq!(wire_bytes(), healthy_bytes);
        hub.lock().observe(at_limit, Ok(State::Disconnected));
        refresh(at_limit);
        let ModuleControlResponse::HealthCheck { status, detail, .. } =
            health_report_with_usage(&surface)
        else {
            panic!("expected a health response");
        };
        assert_eq!(status, HealthStatus::Degraded);
        assert_eq!(detail.as_deref(), Some("bus_unreachable (hub)"));
        let report = crate::health_check::probe_report(&surface);
        assert_eq!(report.causes().unwrap().first().code, "bus_unreachable");

        hub.lock().observe(at_limit, Ok(State::Connected));
        assert_ne!(
            wire_bytes(),
            healthy_bytes,
            "the probe reads the cached snapshot"
        );
        refresh(at_limit);
        assert_eq!(wire_bytes(), healthy_bytes);
        assert!(crate::health_check::probe_report(&surface)
            .causes()
            .is_none());
    }

    fn refresh_report(surface: &ReadSurface, hub: &HubHealth) -> serde_json::Value {
        surface.refresh_health_with_hub(hub.sample(Instant::now()));
        serde_json::to_value(health_report_with_usage(surface)).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn hub_not_set_up_from_start_stays_healthy() {
        use crate::tests::federation_fixture_support::wait_for_signal;

        let (surface, store, _, _root) = crate::tests::tmp_surface_with_store(74);
        store
            .remove_audited("apikey:dead", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        let hub = Arc::new(HubHealth::default());
        let mut expected = refresh_report(&surface, &hub);
        assert_eq!(expected["status"], "ok");
        expected["metrics"]["hub"] = serde_json::json!("not_set_up");

        let (attempted, mut attempts) = tokio::sync::mpsc::unbounded_channel();
        let retry = tokio::spawn(connect_with_retry(Arc::clone(&hub), move || {
            attempted.send(()).unwrap();
            std::future::ready(Err(Error::HubUnavailable(HubUnavailableReason::NotSetUp)))
        }));
        wait_for_signal(attempts.recv()).await.unwrap();
        for seconds in [60, 3600] {
            tokio::time::advance(Duration::from_secs(seconds)).await;
            wait_for_signal(attempts.recv()).await.unwrap();
            let report = refresh_report(&surface, &hub);
            assert_eq!(report["status"], "ok");
            assert_eq!(report, expected);
        }
        retry.abort();
        assert!(matches!(wait_for_signal(retry).await, Err(error) if error.is_cancelled()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_hub_is_asked_for_at_least_every_30_seconds() {
        let (attempted, mut attempts) = tokio::sync::mpsc::unbounded_channel();
        let _retry = crate::AbortOnDrop(tokio::spawn(async move {
            connect_with_retry(Arc::new(HubHealth::default()), move || {
                attempted.send(Instant::now()).unwrap();
                std::future::ready(Err(Error::HubUnavailable(HubUnavailableReason::NotSetUp)))
            })
            .await;
        }));
        let mut last = attempts.recv().await.unwrap();
        let mut longest = Duration::ZERO;
        for _ in 0..12 {
            let next = attempts.recv().await.unwrap();
            longest = longest.max(next - last);
            last = next;
        }
        assert_eq!(longest, Duration::from_secs(30));
    }

    #[tokio::test(start_paused = true)]
    async fn removing_a_reachable_hub_stays_healthy_and_clears_on_reconnect() {
        let (surface, store, _, _root) = crate::tests::tmp_surface_with_store(75);
        store
            .remove_audited("apikey:dead", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        let hub = HubHealth::default();
        hub.lock().observe(Instant::now(), Ok(State::Connected));
        let connected = refresh_report(&surface, &hub);
        assert_eq!(connected["status"], "ok");

        hub.lock().observe(
            Instant::now(),
            Err(Error::HubUnavailable(HubUnavailableReason::NotSetUp)),
        );
        let mut expected = connected.clone();
        expected["metrics"]["hub"] = serde_json::json!("not_set_up");
        assert_eq!(refresh_report(&surface, &hub), expected);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(refresh_report(&surface, &hub), expected);

        hub.lock().observe(Instant::now(), Ok(State::Connected));
        assert_eq!(refresh_report(&surface, &hub), connected);
    }

    #[tokio::test(start_paused = true)]
    async fn unreachable_after_not_set_up_requires_a_fresh_60_second_streak() {
        let (surface, store, _, _root) = crate::tests::tmp_surface_with_store(76);
        store
            .remove_audited("apikey:dead", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        let hub = HubHealth::default();
        let healthy = refresh_report(&surface, &hub);
        assert_eq!(healthy["status"], "ok");
        // A NotSetUp report must discard a streak that was already in progress.
        hub.lock().observe(Instant::now(), Ok(State::Disconnected));
        hub.lock().observe(
            Instant::now(),
            Err(Error::HubUnavailable(HubUnavailableReason::NotSetUp)),
        );
        tokio::time::advance(Duration::from_secs(120)).await;
        hub.lock().observe(
            Instant::now(),
            Err(Error::HubUnavailable(HubUnavailableReason::Unreachable)),
        );
        assert_eq!(refresh_report(&surface, &hub), healthy);
        tokio::time::advance(Duration::from_secs(59)).await;
        assert_eq!(refresh_report(&surface, &hub), healthy);
        tokio::time::advance(Duration::from_secs(1)).await;
        let degraded = refresh_report(&surface, &hub);
        assert_eq!(degraded["status"], "degraded");
        assert_eq!(degraded["detail"], "bus_unreachable (hub: unreachable)");
        assert_eq!(degraded["metrics"], healthy["metrics"]);
    }

    #[tokio::test(start_paused = true)]
    async fn hub_move_is_ok_at_14m59s_degraded_at_15m_and_clears_on_missing_grant() {
        use crate::tests::federation_fixture_support::wait_for_signal;
        use tokio::sync::{mpsc, oneshot};

        let (reauth_surface, _, _, _reauth_root) = crate::tests::tmp_surface_with_store(73);
        let (surface, store, _, _root) = crate::tests::tmp_surface_with_store(79);
        store
            .remove_audited("apikey:dead", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        let hub = Arc::new(HubHealth::default());
        let original = refresh_report(&reauth_surface, &hub);
        let healthy = refresh_report(&surface, &hub);
        let (attempted, mut attempts) = mpsc::unbounded_channel();
        let (refuse_grant, grant_refusal) = oneshot::channel();
        let mut first = true;
        let mut grant_refusal = Some(grant_refusal);
        let retry = tokio::spawn(connect_with_retry(Arc::clone(&hub), move || {
            let wait_for_grant =
                (!std::mem::take(&mut first)).then(|| grant_refusal.take().unwrap());
            attempted.send(()).unwrap();
            async move {
                if let Some(wait_for_grant) = wait_for_grant {
                    wait_for_grant.await.unwrap();
                    Err(Error::HubNotGranted)
                } else {
                    Err(Error::HubUnavailable(HubUnavailableReason::Moving))
                }
            }
        }));
        wait_for_signal(attempts.recv()).await.unwrap();
        tokio::time::advance(Duration::from_secs(14 * 60 + 59)).await;
        wait_for_signal(attempts.recv()).await.unwrap();
        hub.lock().observe(
            Instant::now(),
            Err(Error::HubUnavailable(HubUnavailableReason::Moving)),
        );
        let moving = refresh_report(&surface, &hub);
        let mut expected = healthy.clone();
        expected["metrics"]["hub"] = serde_json::json!("moving");
        assert_eq!(moving["status"], "ok");
        assert_eq!(moving, expected);

        tokio::time::advance(Duration::from_secs(1)).await;
        let degraded = refresh_report(&surface, &hub);
        assert_eq!(degraded["status"], "degraded");
        assert_eq!(degraded["metrics"], healthy["metrics"]);
        assert_eq!(
            degraded["detail"].as_str().unwrap(),
            "bus_unreachable (hub: moving)"
        );
        let with_reauth = refresh_report(&reauth_surface, &hub);
        assert_eq!(with_reauth["detail"], degraded["detail"]);
        assert_eq!(
            with_reauth["summary"].as_str().unwrap(),
            "1 login needs signing in again: apikey:dead. \
             Signing in again usually fixes it: run \
             `ck auth login --provider <provider> --id <id> --replace`"
        );

        reauth_surface.force_stale_refresher_for_test();
        let failing = serde_json::to_value(health_report_with_usage(&reauth_surface)).unwrap();
        assert_eq!(failing["status"], "failing");
        assert!(failing["detail"]
            .as_str()
            .unwrap()
            .ends_with("; bus_unreachable (hub: moving)"));

        refuse_grant.send(()).unwrap();
        assert!(wait_for_signal(retry).await.unwrap().is_none());
        assert_eq!(refresh_report(&reauth_surface, &hub), original);
        assert_eq!(refresh_report(&surface, &hub), healthy);
    }

    #[tokio::test(start_paused = true)]
    async fn unreachable_after_moving_requires_a_fresh_60_second_streak() {
        let (surface, store, _, _root) = crate::tests::tmp_surface_with_store(77);
        store
            .remove_audited("apikey:dead", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        let hub = HubHealth::default();
        let healthy = refresh_report(&surface, &hub);
        hub.lock().observe(
            Instant::now(),
            Err(Error::HubUnavailable(HubUnavailableReason::Moving)),
        );
        tokio::time::advance(Duration::from_secs(15 * 60)).await;
        assert_eq!(refresh_report(&surface, &hub)["status"], "degraded");

        hub.lock().observe(
            Instant::now(),
            Err(Error::HubUnavailable(HubUnavailableReason::Unreachable)),
        );
        assert_eq!(refresh_report(&surface, &hub), healthy);
        tokio::time::advance(Duration::from_secs(59)).await;
        assert_eq!(refresh_report(&surface, &hub), healthy);
        tokio::time::advance(Duration::from_secs(1)).await;
        let degraded = refresh_report(&surface, &hub);
        assert_eq!(degraded["status"], "degraded");
        assert_eq!(degraded["detail"], "bus_unreachable (hub: unreachable)");
    }

    #[tokio::test(start_paused = true)]
    async fn connecting_during_a_move_clears_its_metric_and_timer() {
        let (surface, store, _, _root) = crate::tests::tmp_surface_with_store(78);
        store
            .remove_audited("apikey:dead", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        let hub = HubHealth::default();
        let connected = refresh_report(&surface, &hub);
        let moving = || Err(Error::HubUnavailable(HubUnavailableReason::Moving));
        hub.lock().observe(Instant::now(), moving());
        tokio::time::advance(Duration::from_secs(14 * 60 + 59)).await;
        assert_eq!(refresh_report(&surface, &hub)["metrics"]["hub"], "moving");

        hub.lock().observe(Instant::now(), Ok(State::Connected));
        assert_eq!(refresh_report(&surface, &hub), connected);
        hub.lock().observe(Instant::now(), moving());
        tokio::time::advance(Duration::from_secs(1)).await;
        let report = refresh_report(&surface, &hub);
        assert_eq!(report["status"], "ok");
        assert_eq!(report["metrics"]["hub"], "moving");
    }

    #[test]
    fn synced_bucket_permission_matching_requires_the_exact_refusal_and_subject() {
        let expected = HubError::PermissionDenied {
            subject: SYNC_BUCKET_INFO_SUBJECT,
        };
        assert_eq!(
            map_nats_error_message(SYNC_BUCKET_PERMISSION_REFUSAL),
            expected
        );
        let denied = |subject: &str| {
            map_client_error(Error::Bus(BusError::Denied {
                subject: subject.into(),
                reason: "Permissions Violation".into(),
            }))
        };
        assert_eq!(denied(SYNC_BUCKET_INFO_SUBJECT), expected);
        assert_eq!(
            denied("$JS.hub.API.STREAM.INFO.KV_other"),
            HubError::Unavailable
        );
        for message in [
            "Permissions Violation for Publish to \"$JS.hub.API.STREAM.INFO.KV_other\"",
            "Permissions Violation for Subscribe to \"$JS.hub.API.STREAM.INFO.KV_vault-synced-items\"",
            "permissions violation for Publish to \"$JS.hub.API.STREAM.INFO.KV_vault-synced-items\"",
            "hub unavailable",
        ] {
            assert_eq!(map_nats_error_message(message), HubError::Unavailable);
        }
        assert_eq!(
            map_client_error(Error::Reply("unrelated refusal")),
            HubError::Unavailable
        );
    }

    #[test]
    fn watch_maps_put_tombstone_caught_up_reset_and_transient_error() {
        let event = map_watch_item(Ok(BucketItem::Put {
            key: "key".into(),
            revision: 17,
            value: b"sealed".as_slice().into(),
        }))
        .unwrap();
        assert_eq!(
            event,
            HubEvent::Entry(HubEntry {
                key: "key".into(),
                revision: 17,
                value: b"sealed".to_vec(),
                operation: HubOperation::Put,
            })
        );
        assert!(!format!("{event:?}").contains("value"));
        assert_eq!(
            map_watch_item(Ok(BucketItem::Delete {
                key: "key".into(),
                revision: 19
            })),
            Ok(HubEvent::Entry(HubEntry {
                key: "key".into(),
                revision: 19,
                value: Vec::new(),
                operation: HubOperation::Delete,
            }))
        );
        assert_eq!(
            map_watch_item(Ok(BucketItem::CaughtUp)),
            Ok(HubEvent::CaughtUp)
        );
        assert_eq!(
            map_watch_item(Err(Error::BucketReset {
                bucket: "bucket".into()
            })),
            Ok(HubEvent::BucketReset {
                bucket: "bucket".into()
            })
        );
        assert_eq!(
            map_watch_item(Err(Error::HubUnavailable(
                HubUnavailableReason::Unreachable
            ))),
            Err(HubError::Unavailable)
        );
    }

    #[test]
    fn point_read_keeps_delete_and_purge_revisions() {
        for (operation, expected) in [
            (kv::Operation::Delete, HubOperation::Delete),
            (kv::Operation::Purge, HubOperation::Purge),
        ] {
            let entry = map_entry(kv::Entry {
                bucket: "bucket".into(),
                key: "key".into(),
                value: Default::default(),
                revision: 42,
                delta: 0,
                created: std::time::UNIX_EPOCH.into(),
                operation,
                seen_current: true,
            });
            assert_eq!(
                entry,
                HubEntry {
                    key: "key".into(),
                    value: Vec::new(),
                    revision: 42,
                    operation: expected,
                }
            );
        }
    }

    #[test]
    fn kv_only_maps_cas_failures_to_conflict() {
        for kind in [
            CreateErrorKind::InvalidKey,
            CreateErrorKind::Publish,
            CreateErrorKind::Ack,
            CreateErrorKind::Other,
        ] {
            assert_eq!(map_create_error(kind), HubError::Unavailable);
        }
        for kind in [
            UpdateErrorKind::InvalidKey,
            UpdateErrorKind::TimedOut,
            UpdateErrorKind::Other,
        ] {
            assert_eq!(map_update_error(kind), HubError::Unavailable);
        }
        assert_eq!(
            map_create_error(CreateErrorKind::AlreadyExists),
            HubError::Conflict
        );
        assert_eq!(
            map_update_error(UpdateErrorKind::WrongLastRevision),
            HubError::Conflict
        );
    }
}
