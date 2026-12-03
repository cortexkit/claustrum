//! Production JetStream transport for the vault's shared hub buckets.

use std::{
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
use subc_client_rs::{ConsumerOptions, SubcConsumer};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::federation::hub::{
    Backoff, Hub, HubEntry, HubError, HubEvent, HubIdentity, HubOperation, HubWatch,
    InstalledHubIdentity,
};

const MIN_HUB_OUTAGE_FOR_DEGRADED: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub struct HubUnreachable {
    pub(crate) reason: Option<HubUnavailableReason>,
}

#[derive(Default)]
pub(crate) struct HubHealth(Mutex<HubHealthState>);

#[derive(Default)]
struct HubHealthState {
    client: Option<Arc<HubClient>>,
    outage: Option<(Instant, HubUnreachable)>,
}

impl HubHealthState {
    fn observe(&mut self, now: Instant, connection: Result<State, Error>) {
        let reason = match connection {
            Ok(State::Connected) | Err(Error::HubNotGranted) => {
                self.outage = None;
                return;
            }
            Err(Error::HubUnavailable(reason)) => Some(reason),
            _ => None,
        };
        let (_, failure) = self.outage.get_or_insert((now, HubUnreachable { reason }));
        failure.reason = reason;
    }
}

impl HubHealth {
    fn lock(&self) -> std::sync::MutexGuard<'_, HubHealthState> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn sample(&self, now: Instant) -> Option<HubUnreachable> {
        let mut state = self.lock();
        if let Some(client) = &state.client {
            // Watch for outages even when reconnecting uses the same credential.
            let connection = client.client().map(|nats| nats.connection_state());
            state.observe(now, connection);
        }
        state.outage.and_then(|(since, failure)| {
            (now.saturating_duration_since(since) >= MIN_HUB_OUTAGE_FOR_DEGRADED).then_some(failure)
        })
    }
}

pub(crate) async fn connect_with_retry<F>(
    health: Arc<HubHealth>,
    mut connect: impl FnMut() -> F,
) -> Option<Arc<dyn Hub>>
where
    F: Future<Output = Result<NatsHub, Error>>,
{
    let mut backoff = Backoff::default();
    let mut reported_unavailable = false;
    loop {
        match connect().await {
            Ok(hub) => {
                let mut state = health.lock();
                state.client = Some(Arc::clone(&hub.client));
                state.outage = None;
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
                tokio::time::sleep(backoff.next_delay()).await;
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
            .map_err(|_| HubError::Unavailable)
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
        let watch = self
            .client
            .watch_bucket(bucket)
            .await
            .map_err(|_| HubError::Unavailable)?;
        Ok(Box::new(NatsWatch(Some(watch))))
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
        Err(Error::BucketReset { bucket }) => Ok(HubEvent::BucketReset { bucket }),
        _ => Err(HubError::Unavailable),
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
    use crate::{health_report_with_usage, HealthStatus, ModuleControlResponse};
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

        hub.lock().observe(at_limit, Ok(State::Connected));
        assert_ne!(
            wire_bytes(),
            healthy_bytes,
            "the probe reads the cached snapshot"
        );
        refresh(at_limit);
        assert_eq!(wire_bytes(), healthy_bytes);
    }

    #[tokio::test(start_paused = true)]
    async fn initial_hub_failures_report_the_typed_reason_but_missing_grant_does_not() {
        use crate::tests::federation_fixture_support::wait_for_signal;
        use tokio::sync::{mpsc, oneshot};

        let (surface, _, _, _root) = crate::tests::tmp_surface_with_store(73);
        let original = serde_json::to_value(health_report_with_usage(&surface)).unwrap();
        let hub = Arc::new(HubHealth::default());
        let (attempted, mut attempts) = mpsc::unbounded_channel();
        let (refuse_grant, grant_refusal) = oneshot::channel();
        let mut first = true;
        let mut grant_refusal = Some(grant_refusal);
        let start = Instant::now();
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
        let before_limit = start + Duration::from_secs(59);
        assert!(hub.sample(before_limit).is_none());
        let at_limit = start + Duration::from_secs(60);
        surface.refresh_health_with_hub(hub.sample(at_limit));

        let degraded = serde_json::to_value(health_report_with_usage(&surface)).unwrap();
        assert_eq!(degraded["status"], "degraded");
        assert_eq!(degraded["metrics"], original["metrics"]);
        assert_eq!(
            degraded["detail"].as_str().unwrap(),
            "bus_unreachable (hub: moving)"
        );
        assert_eq!(
            degraded["summary"].as_str().unwrap(),
            "1 login needs signing in again: apikey:dead. \
             Signing in again usually fixes it: run \
             `ck auth login --provider <provider> --id <id> --replace`"
        );

        surface.force_stale_refresher_for_test();
        let failing = serde_json::to_value(health_report_with_usage(&surface)).unwrap();
        assert_eq!(failing["status"], "failing");
        assert!(failing["detail"]
            .as_str()
            .unwrap()
            .ends_with("; bus_unreachable (hub: moving)"));

        tokio::time::advance(Duration::from_secs(60)).await;
        wait_for_signal(attempts.recv()).await.unwrap();
        refuse_grant.send(()).unwrap();
        assert!(wait_for_signal(retry).await.unwrap().is_none());
        surface.refresh_health_with_hub(hub.sample(at_limit + Duration::from_secs(60)));
        assert_eq!(
            serde_json::to_value(health_report_with_usage(&surface)).unwrap(),
            original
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
