//! Durable local and reviewed grant removals on the authenticated local bus.

use std::{future::Future, path::Path, sync::Arc, time::Duration};

use cortexkit_bus_client::{BusClient, BusClientOptions, EventDelivery, EventItem, EventReader};
use cortexkit_bus_naming::EventSubject;
use credentials_core::{
    store::grant_revoke::{GrantRevokeApplication, GrantRevokeRejection, RevokeConfirmation},
    EncryptedStore,
};
use serde_json::Value;
use subc_client_rs::{ConsumerOptions, SubcConsumer};
use tokio::{
    sync::{oneshot, watch},
    time::{sleep, timeout},
};

#[path = "grant_revoke_request.rs"]
mod request;
use request::Request;

pub(super) const DURABLE: &str = "m_claustrum_revokes";
pub(super) const CONFIRM_EVENT: &str = "grant_revoke_applied";
pub(super) const CINGULATE: &str = "cingulate";
pub(super) const VERSION: u32 = 1;

const RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);
// Let EventReader's 30-second pull expire, but revisit pending when the durable is idle.
const IO_WINDOW: Duration = Duration::from_secs(35);
const WITHOUT_BUS: &str = "grant-revoke-without-bus/v1";

#[derive(Debug, PartialEq, Eq)]
enum CatalogStatus {
    BusListed,
    BusAbsent { approvals_compatible: bool },
}

fn catalog_status(reply: &Value) -> Option<CatalogStatus> {
    use crate::supervisor_catalog::{module_id, modules, provides};

    let mut approvals_compatible = true;
    for entry in modules(reply)? {
        match module_id(entry).filter(|id| !id.is_empty())? {
            // Even a stopped or disabled installation can have unprocessed requests.
            "ckbus" => return Some(CatalogStatus::BusListed),
            CINGULATE => {
                approvals_compatible &= provides(entry).is_some_and(|caps| {
                    caps.iter().all(Value::is_string)
                        && caps.iter().any(|cap| cap.as_str() == Some(WITHOUT_BUS))
                });
            }
            _ => {}
        }
    }
    // Older supervisors omit catalog_complete. An absent member means unknown,
    // not that the modules visible during startup or reload are the whole catalog.
    if reply.get("catalog_complete").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    Some(CatalogStatus::BusAbsent {
        approvals_compatible,
    })
}

pub(super) async fn connect_local(path: &Path) -> Result<BusClient, ()> {
    let subc = SubcConsumer::connect(path, ConsumerOptions::default())
        .await
        .map_err(|_| ())?;
    let mut options = BusClientOptions::new(credentials_core::MODULE_ID).map_err(|_| ())?;
    // The reader supervises connection retries; don't hide failures behind startup grace.
    options.startup_grace = Duration::ZERO;
    BusClient::connect(Arc::new(subc), options)
        .await
        .map_err(|_| ())
}

pub(super) trait Connection {
    type Reader: Reader;

    /// The canonical box account from the authenticated connection, if there is one.
    fn account(&self) -> Option<&str>;
    fn changes(&self) -> watch::Receiver<u64>;
    async fn attach(&self, durable: &str) -> Result<Self::Reader, ()>;
    async fn publish(&self, confirmation: RevokeConfirmation) -> Result<String, ()>;
}

pub(super) trait Reader {
    type Ack: Acknowledge;

    async fn is_drained(&mut self) -> Result<bool, ()>;
    async fn next(&mut self) -> Result<Delivery<Self::Ack>, ()>;
}

pub(super) enum Delivery<A> {
    Event {
        subject: EventSubject,
        body: Vec<u8>,
        ack: A,
    },
    Malformed,
}

pub(super) trait Acknowledge {
    async fn ack(self) -> Result<(), ()>;
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Invalid {
    Malformed,
    WrongAuthority,
    MismatchedPair,
    ReusedId,
    StoreIntegrity,
    FleetUnsupported,
}

impl Invalid {
    fn category(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::WrongAuthority => "wrong_authority",
            Self::MismatchedPair => "mismatched_pair",
            Self::ReusedId => "reused_id",
            Self::StoreIntegrity => "store_integrity",
            Self::FleetUnsupported => "fleet_unsupported",
        }
    }
}

impl From<GrantRevokeRejection> for Invalid {
    fn from(rejection: GrantRevokeRejection) -> Self {
        match rejection {
            GrantRevokeRejection::Malformed => Self::Malformed,
            GrantRevokeRejection::MismatchedPair => Self::MismatchedPair,
            GrantRevokeRejection::ReusedId => Self::ReusedId,
            GrantRevokeRejection::StoreIntegrity => Self::StoreIntegrity,
            GrantRevokeRejection::FleetUnsupported => Self::FleetUnsupported,
        }
    }
}

#[derive(Default)]
pub(super) struct InvalidCounts(std::sync::Mutex<std::collections::BTreeMap<Invalid, u64>>);

impl InvalidCounts {
    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "the scripted-bus integration test reads the counters"
    )]
    pub(super) fn count(&self, invalid: Invalid) -> u64 {
        self.0.lock().unwrap().get(&invalid).copied().unwrap_or(0)
    }

    fn record(&self, invalid: Invalid, revoke_id: Option<&str>) {
        *self.0.lock().unwrap().entry(invalid).or_default() += 1;
        tracing::warn!(
            target: "ck_claustrum::grant_revoke_consumer",
            category = invalid.category(),
            ?revoke_id,
            "durable grant revoke rejected"
        );
    }
}

pub(super) struct Consumer {
    store: Arc<EncryptedStore>,
    invalid: Arc<InvalidCounts>,
}

impl Consumer {
    pub(super) fn new(store: Arc<EncryptedStore>, invalid: Arc<InvalidCounts>) -> Self {
        // Close before handing the worker to the executor, even if connect never succeeds.
        store.grant_revoke_barrier().arm();
        Self { store, invalid }
    }

    pub(super) async fn run<C: Connection>(
        self,
        catalog: impl AsyncFnMut() -> Result<Value, ()>,
        connect: impl AsyncFnMut() -> Result<C, ()>,
        machine: impl Fn() -> Option<String>,
        stop: oneshot::Receiver<()>,
    ) {
        let (finished, cancelled) = oneshot::channel();
        tokio::join!(self.finalize(cancelled), async {
            self.run_reader(catalog, connect, machine, stop).await;
            let _ = finished.send(());
        });
    }

    async fn finalize(&self, mut stop: oneshot::Receiver<()>) {
        loop {
            let store = self.store.clone();
            let _ =
                tokio::task::spawn_blocking(move || store.finalize_pending_grant_revokes()).await;
            tokio::select! {
                biased;
                _ = &mut stop => return,
                _ = self.store.grant_revoke_finalization_ready() => {},
                _ = sleep(MAX_RETRY_DELAY) => {},
            }
        }
    }

    async fn run_reader<C: Connection>(
        &self,
        mut catalog: impl AsyncFnMut() -> Result<Value, ()>,
        mut connect: impl AsyncFnMut() -> Result<C, ()>,
        machine: impl Fn() -> Option<String>,
        mut stop: oneshot::Receiver<()>,
    ) {
        let mut delay = RETRY_DELAY;
        loop {
            let connected = tokio::select! {
                biased;
                _ = &mut stop => return,
                result = timeout(IO_WINDOW, async {
                    if let Some(CatalogStatus::BusAbsent { approvals_compatible }) =
                        catalog().await.ok().as_ref().and_then(catalog_status)
                    {
                        if approvals_compatible {
                            self.store.grant_revoke_barrier().open_without_bus();
                        }
                        return Err(());
                    }
                    // A catalog failure is not proof of absence. An ordinary authenticated
                    // connection and drain can still establish readiness.
                    connect().await
                }) => result,
            };
            if let Ok(Ok(client)) = connected {
                let mut changes = client.changes();
                loop {
                    let mut io = SessionIo {
                        stop: &mut stop,
                        changes: &mut changes,
                    };
                    if let Err(End::Stopped) =
                        self.serve(&client, &machine, &mut io, &mut delay).await
                    {
                        return;
                    }
                    let replaced = tokio::select! {
                        biased;
                        _ = &mut stop => return,
                        _ = ready_replacement(&mut changes) => true,
                        _ = sleep(delay) => false,
                    };
                    delay = (delay * 2).min(MAX_RETRY_DELAY);
                    if !replaced {
                        break;
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = &mut stop => return,
                    _ = sleep(delay) => {},
                }
                delay = (delay * 2).min(MAX_RETRY_DELAY);
            }
        }
    }

    async fn serve<C: Connection>(
        &self,
        client: &C,
        machine: &impl Fn() -> Option<String>,
        io: &mut SessionIo<'_>,
        delay: &mut Duration,
    ) -> Result<(), End> {
        let barrier = self.store.grant_revoke_barrier();
        let account = client.account().ok_or(End::Reconnect)?;
        let binding = barrier.bind(account).ok_or(End::Reconnect)?;
        let mut reader = loop {
            match io.required(client.attach(DURABLE)).await {
                Err(End::Replaced) => continue,
                result => break result?,
            }
        };
        loop {
            let attempt = async {
                if barrier.is_closed() && io.required(reader.is_drained()).await? {
                    barrier.drained(&binding);
                }
                // An idle pull isn't proof of drain. Recheck pending even if there is no
                // next delivery, for example after the publisher remediates an old one.
                if let Some(delivery) = io.window(reader.next()).await? {
                    if let Some((ack, confirmation)) =
                        self.apply(account, delivery, machine).await?
                    {
                        let expected = confirmation.publish_id.clone();
                        let received = io.required(client.publish(confirmation)).await?;
                        if received != expected {
                            return Err(End::Reconnect);
                        }
                        io.required(ack.ack()).await?;
                    }
                }
                Ok(())
            }
            .await;
            match attempt {
                Ok(()) => *delay = RETRY_DELAY,
                // Resume the same reader: EventReader rebinds its own pulls. Any interrupted
                // confirmation remains in the store and can be replayed on redelivery.
                Err(End::Replaced) => continue,
                Err(end) => return Err(end),
            }
        }
    }

    async fn apply<A: Acknowledge>(
        &self,
        account: &str,
        delivery: Delivery<A>,
        machine: &impl Fn() -> Option<String>,
    ) -> Result<Option<(A, RevokeConfirmation)>, End> {
        let Delivery::Event { subject, body, ack } = delivery else {
            self.invalid.record(Invalid::Malformed, None);
            return Ok(None);
        };
        if subject.module != CINGULATE
            || subject.event != "grant_revoke"
            || subject.version != VERSION
            || subject.reader.as_deref() != Some(credentials_core::MODULE_ID)
        {
            self.invalid.record(
                Invalid::WrongAuthority,
                request::diagnostic_id(&body).as_deref(),
            );
            return Ok(None);
        }
        let Some(request) = Request::parse(&body) else {
            self.invalid
                .record(Invalid::Malformed, request::diagnostic_id(&body).as_deref());
            return Ok(None);
        };
        let account = account.to_owned();
        let store = self.store.clone();
        let machine = machine();
        let (revoke_id, result) = tokio::task::spawn_blocking(move || {
            let result =
                store.apply_grant_revoke(&request.for_account(&account), machine.as_deref());
            (request.revoke_id, result)
        })
        .await
        .map_err(|_| End::Reconnect)?;

        match result.map_err(|_| End::Reconnect)? {
            // The vault serves no denials and never confirms `check_required`; if it ever
            // does, an event with `check: "device"` may reuse that ID and must be applied
            // instead of replaying the refusal.
            GrantRevokeApplication::Confirmed(confirmation) => Ok(Some((ack, confirmation))),
            GrantRevokeApplication::Rejected(invalid) => {
                self.invalid.record(invalid.into(), Some(&revoke_id));
                Ok(None)
            }
            GrantRevokeApplication::AwaitingMachine | GrantRevokeApplication::AwaitingProof => {
                // Release the handle without ACK. The broker redelivers at its normal
                // cadence, including when every ack-pending slot is already occupied.
                Ok(None)
            }
        }
    }
}

enum End {
    Stopped,
    Replaced,
    Reconnect,
}

struct SessionIo<'a> {
    stop: &'a mut oneshot::Receiver<()>,
    changes: &'a mut watch::Receiver<u64>,
}

impl SessionIo<'_> {
    async fn window<T>(
        &mut self,
        work: impl Future<Output = Result<T, ()>>,
    ) -> Result<Option<T>, End> {
        tokio::select! {
            biased;
            _ = &mut *self.stop => Err(End::Stopped),
            changed = self.changes.changed() => match changed {
                Ok(()) => Err(End::Replaced),
                Err(_) => Err(End::Reconnect),
            },
            result = timeout(IO_WINDOW, work) => match result {
                Ok(Ok(value)) => Ok(Some(value)),
                Ok(Err(())) => Err(End::Reconnect),
                Err(_) => Ok(None),
            },
        }
    }

    async fn required<T>(&mut self, work: impl Future<Output = Result<T, ()>>) -> Result<T, End> {
        self.window(work).await?.ok_or(End::Reconnect)
    }
}

async fn ready_replacement(changes: &mut watch::Receiver<u64>) {
    // A closed channel cannot supply a ready connection. Keep the retry timer in that case.
    if changes.changed().await.is_err() {
        std::future::pending().await
    }
}

impl Connection for BusClient {
    type Reader = EventReader;

    fn account(&self) -> Option<&str> {
        self.box_id().map(|_| self.acct())
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.connection_changes()
    }

    async fn attach(&self, durable: &str) -> Result<Self::Reader, ()> {
        self.event_reader(durable).await.map_err(|_| ())
    }

    async fn publish(&self, confirmation: RevokeConfirmation) -> Result<String, ()> {
        let _receipt = self
            .publish_event(
                CONFIRM_EVENT,
                VERSION,
                Some(CINGULATE),
                &confirmation.publish_id,
                confirmation.bytes,
            )
            .await
            .map_err(|_| ())?;
        // The publish future is correlated by the bus client, not by an id field in
        // PublishReceipt. Both a new and a duplicate receipt confirm this call's id.
        Ok(confirmation.publish_id)
    }
}

impl Reader for EventReader {
    type Ack = EventDelivery;

    async fn is_drained(&mut self) -> Result<bool, ()> {
        Ok(self.pending().await.map_err(|_| ())?.is_drained())
    }

    async fn next(&mut self) -> Result<Delivery<Self::Ack>, ()> {
        match EventReader::next(self).await.map_err(|_| ())? {
            EventItem::Delivery(ack) => Ok(Delivery::Event {
                subject: ack.subject.clone(),
                body: ack.body.to_vec(),
                ack,
            }),
            // A malformed delivery remains outstanding at the broker; never terminate it.
            _ => Ok(Delivery::Malformed),
        }
    }
}

impl Acknowledge for EventDelivery {
    async fn ack(self) -> Result<(), ()> {
        EventDelivery::ack(&self).await.map_err(|_| ())
    }
}

#[cfg(test)]
mod catalog_tests {
    use super::*;
    use serde_json::json;

    macro_rules! catalog_case {
        ($name:ident, $rows:tt, $expected:expr) => {
            #[test]
            fn $name() {
                assert_eq!(catalog_status(&json!({"catalog_complete": true, "modules": $rows})), $expected);
            }
        };
    }

    const OPEN: Option<CatalogStatus> = Some(CatalogStatus::BusAbsent {
        approvals_compatible: true,
    });
    const CLOSED: Option<CatalogStatus> = Some(CatalogStatus::BusAbsent {
        approvals_compatible: false,
    });
    const LISTED: Option<CatalogStatus> = Some(CatalogStatus::BusListed);

    catalog_case!(catalog_neither_module_opens, [], OPEN);
    catalog_case!(catalog_no_bus_compatible_approvals_opens, [
        {"module_id":"cingulate", "capabilities":{"provides":["grant-revoke-without-bus/v1"]}}
    ], OPEN);
    catalog_case!(catalog_no_bus_old_approvals_stays_closed, [
        {"module_id":"cingulate", "state":"running", "capabilities":{"provides":["permissions/v1"]}}
    ], CLOSED);
    catalog_case!(catalog_no_bus_stopped_approvals_without_capabilities_stays_closed, [
        {"module_id":"cingulate", "state":"stopped"}
    ], CLOSED);
    catalog_case!(catalog_no_bus_malformed_capabilities_stays_closed, [
        {"module_id":"cingulate", "capabilities":{"provides":["grant-revoke-without-bus/v1", null]}}
    ], CLOSED);
    catalog_case!(catalog_ckbus_stopped_blocks_bypass, [
        {"module_id":"ckbus", "state":"stopped"}
    ], LISTED);
    catalog_case!(catalog_ckbus_disabled_blocks_bypass, [
        {"module_id":"ckbus", "state":"disabled"}
    ], LISTED);
    catalog_case!(catalog_ckbus_restarting_blocks_bypass, [
        {"module_id":"ckbus", "state":"restarting"}
    ], LISTED);
    catalog_case!(catalog_ckbus_failed_blocks_bypass, [
        {"module_id":"ckbus", "state":"failed"}
    ], LISTED);
    catalog_case!(catalog_ckbus_starting_blocks_bypass, [
        {"module_id":"ckbus", "state":"starting"}
    ], LISTED);
    catalog_case!(catalog_ckbus_not_ready_blocks_bypass, [
        {"module_id":"ckbus", "state":"running", "ready":false}
    ], LISTED);
    catalog_case!(catalog_ckbus_running_blocks_bypass_even_with_compatible_approvals, [
        {"module_id":"cingulate", "capabilities":{"provides":["grant-revoke-without-bus/v1"]}},
        {"module_id":"ckbus", "state":"running"}
    ], LISTED);
    catalog_case!(catalog_ckbus_unknown_state_blocks_bypass, [
        {"module_id":"ckbus", "state":42}
    ], LISTED);
    catalog_case!(catalog_missing_module_id_cannot_prove_absence, [{}], None);

    #[test]
    fn catalog_missing_modules_array_cannot_prove_absence() {
        assert_eq!(catalog_status(&json!({"catalog_complete":true})), None);
    }

    #[test]
    fn catalog_missing_completeness_cannot_prove_absence() {
        assert_eq!(catalog_status(&json!({"modules":[]})), None);
    }

    #[test]
    fn catalog_false_completeness_cannot_prove_absence() {
        assert_eq!(
            catalog_status(&json!({"catalog_complete":false,"modules":[]})),
            None
        );
    }

    #[test]
    fn catalog_string_completeness_cannot_prove_absence() {
        assert_eq!(
            catalog_status(&json!({"catalog_complete":"true","modules":[]})),
            None
        );
    }
}
