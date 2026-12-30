//! Callosum's per-computer vault switch owns only switch-sourced member grants.
//! A failed lookup is not an empty inventory: no grant changes until a full snapshot
//! has decoded, and each snapshot's grant changes commit with their audits together.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use credentials_core::federation::{
    is_lower_hex_16_bytes, is_lower_hex_sha256, valid_pairing_id, VaultSharingMember,
};
use credentials_core::fleet::{FleetError, FleetRemoval};
use credentials_core::store::{EncryptedStore, LearnSelfMemberOutcome, StoreOpError};
use serde::Deserialize;
use serde_json::{json, Value};

use super::ingress::{decode_removed_from_account, decode_self_member, Lookup};
use super::outbound::{
    management_surface, OutboundClient, OutboundError, RouteCall, ADMIN_OP_BUDGET,
};
use super::outbound::{Subscription, SubscriptionEvent};

// Ignore additional Callosum metadata so a newer reply can still revoke a
// computer's grants when its vault-sharing switch turns off.
#[derive(Deserialize)]
struct Snapshot {
    devices: Vec<Device>,
    #[serde(rename = "self")]
    identity: Identity,
    #[serde(default)]
    tombstones: Vec<Tombstone>,
    #[serde(default)]
    returned: Vec<Tombstone>,
}

#[derive(Deserialize)]
struct Tombstone {
    fingerprint: String,
    removal_id: String,
}

#[derive(Deserialize)]
struct Identity {
    static_public_key_hex: String,
}

#[derive(Deserialize)]
struct Device {
    class: Class,
    fingerprint: String,
    pairing_id: String,
    shares: Vec<Share>,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Class {
    Computer,
    Phone,
    Sim,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
struct Share {
    share: String,
    enabled: bool,
}

/// An account removal, independent of the device roster and local pairing state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharingTombstone {
    pub member_id: String,
    pub removal_id: String,
}

/// A validated full snapshot, never a partial list salvaged from malformed data.
#[derive(Debug)]
pub struct VaultSharingSnapshot {
    /// This computer's own fingerprint.
    pub own_fingerprint: String,
    pub members: Vec<VaultSharingMember>,
    pub enabled: bool,
    pub devices: Vec<(String, String)>,
    pub computers: Vec<(String, String)>,
    /// Fingerprints of devices whose class this build does not recognise. Such a
    /// device is unmapped: it is neither a computer nor proof that one went away.
    pub unrecognised: Vec<String>,
    pub tombstones: Vec<SharingTombstone>,
    /// Removals that are over: the account let the computer in anew and it is paired here
    /// again. Nothing else ends a removal, not even a roster that lists the computer without
    /// a tombstone, because an older copy of Connected Devices' store can do that.
    pub returned: Vec<SharingTombstone>,
}

pub(crate) type PairingSnapshots = tokio::sync::watch::Sender<Option<Arc<VaultSharingSnapshot>>>;

#[derive(Clone, Copy)]
struct PairingPublisher<'a> {
    snapshots: Option<&'a PairingSnapshots>,
    transfer: Option<&'a crate::recovery_transfer::PeerEvidence>,
}

impl PairingPublisher<'_> {
    fn observed(self, body: &Value) {
        if let Some(transfer) = self.transfer {
            let snapshot = (body.get("code").is_none() && body.get("error").is_none())
                .then(|| decode_snapshot(body))
                .flatten();
            let removed = snapshot
                .as_ref()
                .and_then(|_| decode_removed_from_account(body));
            transfer.pairing_body_observed(snapshot, removed, Some(body));
        }
    }

    fn clear(self) {
        if let Some(transfer) = self.transfer {
            transfer.pairing_observed(None, None);
        }
        if let Some(snapshots) = self.snapshots {
            snapshots.send_replace(None);
        }
    }
}

struct TransferPairingWatch<'a>(Option<&'a crate::recovery_transfer::PeerEvidence>);

impl Drop for TransferPairingWatch<'_> {
    fn drop(&mut self) {
        if let Some(transfer) = self.0 {
            transfer.pairing_observed(None, None);
        }
    }
}

pub fn decode_snapshot(body: &Value) -> Option<VaultSharingSnapshot> {
    check_snapshot(body).ok()
}

/// Decode a paired-device roster, or name the first check it failed. The reason is a
/// fixed code, never a value from the body, so it can go into a log line.
fn check_snapshot(body: &Value) -> Result<VaultSharingSnapshot, &'static str> {
    let snapshot: Snapshot = serde_json::from_value(body.clone()).map_err(|_| "shape")?;
    if !is_lower_hex_sha256(&snapshot.identity.static_public_key_hex) {
        return Err("identity_key");
    }
    let Lookup::Found(own_member) = decode_self_member(body) else {
        return Err("identity_key");
    };
    let own_fingerprint = own_member
        .strip_prefix("fed-computer:")
        .ok_or("identity_key")?
        .to_owned();
    let mut fingerprints = BTreeSet::new();
    let mut members = Vec::new();
    let mut enabled = false;
    let mut devices = Vec::new();
    let mut computers = Vec::new();
    let mut unrecognised = Vec::new();
    for device in snapshot.devices {
        // One pairing-id rule for the whole roster, the store's own: a roster the
        // store would refuse is never published to anyone as evidence of pairing.
        if !is_lower_hex_16_bytes(&device.fingerprint) {
            return Err("device_fingerprint");
        }
        if !valid_pairing_id(&device.pairing_id) {
            return Err("device_pairing_id");
        }
        if !fingerprints.insert(device.fingerprint.clone()) {
            return Err("duplicate_device");
        }
        let mut shares = BTreeSet::new();
        for share in device.shares {
            if share.share.is_empty() {
                return Err("share_name");
            }
            if !shares.insert(share.share.clone()) {
                return Err("duplicate_share");
            }
            if share.share == "vault" && share.enabled {
                enabled = true;
                if device.class == Class::Computer {
                    members.push(VaultSharingMember {
                        member_id: format!("fed-computer:{}", device.fingerprint),
                        pairing_id: device.pairing_id.clone(),
                    });
                }
            }
        }
        if device.class == Class::Computer {
            computers.push((device.fingerprint.clone(), device.pairing_id.clone()));
        }
        if device.class == Class::Unknown {
            unrecognised.push(device.fingerprint.clone());
        }
        devices.push((device.fingerprint, device.pairing_id));
    }
    let tombstones = check_removals(
        snapshot.tombstones,
        [
            "tombstone_fingerprint",
            "tombstone_removal_id",
            "duplicate_tombstone",
        ],
    )?;
    let mut returned = check_removals(
        snapshot.returned,
        [
            "returned_fingerprint",
            "returned_removal_id",
            "duplicate_returned",
        ],
    )?;
    // A computer that is removed now isn't back, whatever else the roster says.
    returned.retain(|item| {
        tombstones
            .iter()
            .all(|tombstone| tombstone.member_id != item.member_id)
    });
    Ok(VaultSharingSnapshot {
        own_fingerprint,
        members,
        enabled,
        devices,
        computers,
        unrecognised,
        tombstones,
        returned,
    })
}

/// One list of removals, sorted by computer. `reasons` names a bad fingerprint, an empty id
/// and a repeated computer.
fn check_removals(
    list: Vec<Tombstone>,
    reasons: [&'static str; 3],
) -> Result<Vec<SharingTombstone>, &'static str> {
    let mut removals = BTreeMap::new();
    for item in list {
        if !is_lower_hex_16_bytes(&item.fingerprint) {
            return Err(reasons[0]);
        }
        if item.removal_id.is_empty() {
            return Err(reasons[1]);
        }
        let member_id = format!("fed-computer:{}", item.fingerprint);
        if removals.insert(member_id, item.removal_id).is_some() {
            return Err(reasons[2]);
        }
    }
    let removal = |(member_id, removal_id)| SharingTombstone {
        member_id,
        removal_id,
    };
    Ok(removals.into_iter().map(removal).collect())
}

fn request(method: &str) -> RouteCall {
    RouteCall {
        target: management_surface("callosum"),
        prelude: None,
        request: json!({"method": method, "params": {}}),
    }
}

pub(crate) async fn learn_self_member(
    store: &Arc<EncryptedStore>,
    body: &Value,
    warned_mismatch: &mut bool,
) -> Result<(), String> {
    let Lookup::Found(member) = decode_self_member(body) else {
        return Ok(());
    };
    let store = Arc::clone(store);
    let outcome =
        tokio::task::spawn_blocking(move || store.learn_federation_self_member_if_unset(&member))
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string())?;
    if outcome == LearnSelfMemberOutcome::Mismatch && !*warned_mismatch {
        *warned_mismatch = true;
        tracing::warn!(target: "federation", "Callosum self member differs from the vault setting; keeping the stored member");
    }
    Ok(())
}

/// Validate the whole roster, commit its grant changes, and only then publish it.
/// Consumers therefore never act on a roster the store refused or on grants that
/// never committed; after a failure they keep the previous snapshot.
async fn apply(
    store: Arc<EncryptedStore>,
    body: Value,
    removals: &Arc<PendingRemovals>,
    hub_pairings: Option<&PairingSnapshots>,
) -> Result<(), String> {
    let snapshot = Arc::new(check_snapshot(&body).map_err(|reason| {
        if reason == "shape" {
            let keys: Vec<_> = body
                .as_object()
                .into_iter()
                .flat_map(|obj| obj.keys())
                .collect();
            format!("invalid paired-device snapshot: shape (top-level keys: {keys:?})")
        } else {
            format!("invalid paired-device snapshot: {reason}")
        }
    })?);
    let removals = Arc::clone(removals);
    let reconciled = Arc::clone(&snapshot);
    let removed_from_account = decode_removed_from_account(&body);
    tokio::task::spawn_blocking(move || {
        // A failure of the sharing changes below must not delay recording removal or return.
        // Removal closes shared use here; return still waits for the fleet's records.
        if let Some(removed) = removed_from_account {
            store.record_removal_from_account(removed)?;
        }
        // The account id is local bookkeeping, not part of the roster we publish.
        if let Some(account) = body
            .pointer("/self/confirmed_account_id")
            .and_then(Value::as_str)
        {
            store
                .record_confirmed_account(account)
                .map_err(|error| StoreOpError::Store(error.code().into()))?;
        }
        removals.record(&store, reconciled.tombstones.clone());
        if reconciled.enabled {
            super::transfer::ensure_transfer_key(&store, "vault")?;
        }
        store.reconcile_vault_sharing_audited(&reconciled.members)?;
        // Last, so that a failure can't delay the changes above. It fails the snapshot, and
        // the retry reads the roster again.
        removals
            .end(&store, &reconciled.returned)
            .map_err(|error| StoreOpError::Store(error.code().into()))
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    if let Some(pairings) = hub_pairings {
        pairings.send_replace(Some(snapshot));
    }
    Ok(())
}

const MAX_SHARING_RETRY_SECONDS: u64 = 60;

/// Delay after consecutive failed attempts: 1, 2, 4, 8, 16, 32, then at most 60 seconds.
pub(super) fn retry_delay(failures: u32) -> Duration {
    Duration::from_secs(
        1u64.checked_shl(failures.saturating_sub(1))
            .unwrap_or(u64::MAX)
            .min(MAX_SHARING_RETRY_SECONDS),
    )
}

#[derive(Default)]
struct RetryState {
    failures: u32,
    last_error: Option<String>,
}

impl RetryState {
    fn failed(&mut self, error: &str) -> (Duration, bool) {
        self.failures = self.failures.saturating_add(1);
        let warn = self.last_error.as_deref() != Some(error);
        if warn {
            self.last_error = Some(error.to_string());
        }
        (retry_delay(self.failures), warn)
    }

    fn ended(&mut self) -> Duration {
        self.failures = self.failures.saturating_add(1);
        retry_delay(self.failures)
    }

    fn applied(&mut self) -> bool {
        self.failures = 0;
        self.last_error.take().is_some()
    }
}

type RemovalPair = (String, String);
type RemovalCaptures = BTreeMap<RemovalPair, Option<String>>;

#[derive(Default)]
struct PendingRemovals {
    // Serialize capture, write and dequeue so a fresh snapshot and a retry
    // cannot attribute the same pending pair to different fleets.
    items: tokio::sync::Mutex<RemovalCaptures>,
    observed: tokio::sync::Notify,
}

impl PendingRemovals {
    fn record(&self, store: &EncryptedStore, tombstones: Vec<SharingTombstone>) {
        if tombstones.is_empty() {
            return;
        }
        let pairs: Vec<_> = tombstones
            .into_iter()
            .map(|item| (item.member_id, item.removal_id))
            .collect();
        let mut items = self.items.blocking_lock();
        for pair in &pairs {
            items.entry(pair.clone()).or_default();
        }
        if Self::record_batch(store, &mut items, &pairs).is_err() {
            self.observed.notify_one();
        }
    }

    /// End the removals of computers that are back, also those that still wait to be written.
    fn end(&self, store: &EncryptedStore, returned: &[SharingTombstone]) -> Result<(), FleetError> {
        if returned.is_empty() {
            return Ok(());
        }
        let removal = |member_id: &str, removal_id: &str| FleetRemoval {
            member_id: member_id.into(),
            removal_id: removal_id.into(),
        };
        let returned: Vec<_> = returned
            .iter()
            .map(|item| removal(&item.member_id, &item.removal_id))
            .collect();
        let mut items = self.items.blocking_lock();
        items.retain(|(member_id, removal_id), _| {
            let waiting = removal(member_id, removal_id);
            !returned.iter().any(|item| item.covers(&waiting))
        });
        store.fleet_end_removals(&returned)?;
        Ok(())
    }

    fn retry(&self, store: &EncryptedStore) -> Result<(), FleetError> {
        let mut items = self.items.blocking_lock();
        let pairs: Vec<_> = items.keys().cloned().collect();
        Self::record_batch(store, &mut items, &pairs)
    }

    fn record_batch(
        store: &EncryptedStore,
        items: &mut RemovalCaptures,
        pairs: &[RemovalPair],
    ) -> Result<(), FleetError> {
        if pairs.is_empty() {
            return Ok(());
        }
        // A pair keeps the fleet it was first captured under. One read of the
        // current fleet serves every pair queued without one; if that read
        // fails, nothing is captured and the whole batch stays queued.
        let mut current = None;
        let mut captured = Vec::with_capacity(pairs.len());
        for pair in pairs {
            let fleet = match items.get(pair) {
                Some(Some(fleet)) => fleet.clone(),
                _ => match &current {
                    Some(id) => String::clone(id),
                    None => {
                        let id = store.fleet_current_id()?;
                        current = Some(id.clone());
                        id
                    }
                },
            };
            captured.push(fleet);
        }
        for (pair, fleet) in pairs.iter().zip(&captured) {
            items.insert(pair.clone(), Some(fleet.clone()));
        }
        let removals: Vec<_> = pairs
            .iter()
            .map(|(member_id, removal_id)| FleetRemoval {
                member_id: member_id.clone(),
                removal_id: removal_id.clone(),
            })
            .collect();
        let batch: Vec<_> = captured.iter().map(String::as_str).zip(&removals).collect();
        store.fleet_record_removals_captured(&batch, super::transfer::wall_now_ms())?;
        for pair in pairs {
            items.remove(pair);
        }
        Ok(())
    }

    async fn run(self: &Arc<Self>, store: Arc<EncryptedStore>) {
        let mut failures = 1u32;
        loop {
            if self.items.lock().await.is_empty() {
                failures = 1;
                self.observed.notified().await;
                continue;
            }
            if failures == 1 {
                tracing::warn!(target: "federation", "fleet removals not recorded; retrying");
            }
            tokio::time::sleep(retry_delay(failures)).await;
            let store = Arc::clone(&store);
            let pending = Arc::clone(self);
            let result = tokio::task::spawn_blocking(move || pending.retry(&store)).await;
            if let Ok(Ok(())) = result {
                failures = 1;
            } else {
                failures = failures.saturating_add(1);
            }
        }
    }
}

/// Run until cancelled by the daemon's task guard. Every reopen starts with a full
/// read; the watch's initial snapshot closes the read/subscribe race.
pub async fn run(store: Arc<EncryptedStore>, client: OutboundClient) {
    run_with_pairing_snapshots(store, client, None).await;
}

/// The paused-clock times immediately before and after the retry sleep.
#[cfg(any(test, feature = "test-support"))]
pub enum RetryTimingForTest {
    Sleeping(tokio::time::Instant),
    Woke(tokio::time::Instant),
}

#[cfg(any(test, feature = "test-support"))]
tokio::task_local! {
    static RETRY_TIMING: tokio::sync::mpsc::UnboundedSender<RetryTimingForTest>;
}

#[cfg(any(test, feature = "test-support"))]
pub async fn run_with_retry_timing_for_test(
    store: Arc<EncryptedStore>,
    client: OutboundClient,
    timing: tokio::sync::mpsc::UnboundedSender<RetryTimingForTest>,
) {
    RETRY_TIMING.scope(timing, run(store, client)).await;
}

#[cfg(any(test, feature = "test-support"))]
fn report_retry_timing(event: fn(tokio::time::Instant) -> RetryTimingForTest) {
    let _ = RETRY_TIMING.try_with(|timing| timing.send(event(tokio::time::Instant::now())));
}

pub(crate) async fn run_with_pairing_snapshots(
    store: Arc<EncryptedStore>,
    client: OutboundClient,
    hub_pairings: Option<PairingSnapshots>,
) {
    run_observing(store, client, hub_pairings, None).await;
}

pub(crate) async fn run_observing(
    store: Arc<EncryptedStore>,
    client: OutboundClient,
    hub_pairings: Option<PairingSnapshots>,
    transfer: Option<Arc<crate::recovery_transfer::PeerEvidence>>,
) {
    let removals = Arc::new(PendingRemovals::default());
    // Keep the removal queue alive across reconnects and login-sharing changes.
    tokio::select! {
        _ = removals.run(Arc::clone(&store)) => {},
        _ = reconcile(store, client, PairingPublisher {
            snapshots: hub_pairings.as_ref(),
            transfer: transfer.as_deref(),
        }, &removals) => {},
    }
}

async fn reconcile(
    store: Arc<EncryptedStore>,
    client: OutboundClient,
    publisher: PairingPublisher<'_>,
    removals: &Arc<PendingRemovals>,
) {
    let mut retries = RetryState::default();
    let mut warned_mismatch = false;
    let mut writes = store.subscribe_writes();
    let mut enables = store.login_sharing_enables();
    let has_group = || {
        store
            .fleet_current_id()
            .is_ok_and(|fleet| !fleet.is_empty())
    };
    let mut named = has_group();
    'watching: loop {
        let outcome = {
            let attempt = watch(
                Arc::clone(&store),
                &client,
                &mut retries,
                removals,
                publisher,
                &mut warned_mismatch,
            );
            tokio::pin!(attempt);
            loop {
                tokio::select! {
                    result = &mut attempt => break result,
                    changed = writes.changed() => {
                        if changed.is_err() { return; }
                        if !named && has_group() {
                            // The unnamed vault keeps no account. Read the roster again once
                            // it has a group, even if Connected Devices sends no new frame.
                            named = true;
                            publisher.clear();
                            continue 'watching;
                        }
                        // Write notices coalesce, so an off-then-on pair can look
                        // like no change at all. Every turn-on is counted instead,
                        // and any change that ends at on rereads the roster.
                        let current = store.login_sharing_enables();
                        if current != enables {
                            enables = current;
                            if store.login_sharing().unwrap_or(false) {
                                publisher.clear();
                                continue 'watching;
                            }
                        }
                    }
                }
            }
        };
        publisher.clear();
        // Only an applied watch notice resets the backoff, so a Callosum that serves
        // the read but refuses or drops the watch is retried ever more slowly.
        let delay = match outcome {
            Err(error) => {
                let (delay, warn) = retries.failed(&error);
                if warn {
                    tracing::warn!(target: "federation", %error, "vault sharing unchanged until Callosum supplies a valid snapshot");
                }
                delay
            }
            Ok(()) => retries.ended(),
        };
        #[cfg(any(test, feature = "test-support"))]
        report_retry_timing(RetryTimingForTest::Sleeping);
        tokio::time::sleep(delay).await;
        #[cfg(any(test, feature = "test-support"))]
        report_retry_timing(RetryTimingForTest::Woke);
    }
}

/// Read the full roster, then hold the watch. The initial read alone is not proof
/// that the watch works, so only a notice applied from the watch counts as success.
async fn watch(
    store: Arc<EncryptedStore>,
    client: &OutboundClient,
    retries: &mut RetryState,
    removals: &Arc<PendingRemovals>,
    publisher: PairingPublisher<'_>,
    warned_mismatch: &mut bool,
) -> Result<(), String> {
    let _transfer_watch = TransferPairingWatch(publisher.transfer);
    let snapshot = client
        .call(
            "callosum",
            request("callosum.paired_devices_read"),
            ADMIN_OP_BUDGET,
        )
        .await
        .map_err(|error| match error {
            OutboundError::ModuleRefused { code, .. } => {
                format!("paired-device read refused: {code}")
            }
            _ => error.message().to_string(),
        })?;
    publisher.observed(&snapshot);
    learn_self_member(&store, &snapshot, warned_mismatch).await?;
    apply(Arc::clone(&store), snapshot, removals, publisher.snapshots).await?;
    let mut subscription = client
        .subscribe(
            "callosum",
            request("callosum.paired_devices_watch"),
            ADMIN_OP_BUDGET,
        )
        .await
        .map_err(|e| e.message().to_string())?;
    let mut first = true;
    loop {
        let snapshot = match next_notice(&mut subscription, first, "paired-device").await? {
            Some(snapshot) => snapshot,
            None => return Ok(()),
        };
        first = false;
        publisher.observed(&snapshot);
        learn_self_member(&store, &snapshot, warned_mismatch).await?;
        apply(Arc::clone(&store), snapshot, removals, publisher.snapshots).await?;
        if let Some(transfer) = publisher.transfer {
            transfer.pairing_committed();
        }
        if retries.applied() {
            tracing::info!(target: "federation", "vault sharing snapshot reconciliation recovered");
        }
    }
}

/// The next data notice of a Callosum watch, `None` at a clean end. A refusal or
/// a reply in place of the stream is a failure that names its code. The first
/// notice is bounded: a service that accepts the watch but never starts it would
/// otherwise hold the feed for ever.
pub(super) async fn next_notice(
    subscription: &mut Subscription,
    first: bool,
    feed: &str,
) -> Result<Option<Value>, String> {
    let event = if first {
        bounded_first_notice(subscription)
            .await
            .map_err(|_| format!("no first {feed} notice within the setup budget"))?
    } else {
        subscription.next_event().await
    };
    match event.map_err(|e| e.message().to_string())? {
        SubscriptionEvent::Data(body) => Ok(Some(body)),
        SubscriptionEvent::End => Ok(None),
        SubscriptionEvent::Error { code, .. } => Err(format!("{feed} watch refused: {code}")),
        SubscriptionEvent::Response(_) => {
            Err(format!("{feed} watch answered instead of streaming"))
        }
    }
}

pub(super) async fn bounded_first_notice(
    subscription: &mut Subscription,
) -> Result<Result<SubscriptionEvent, OutboundError>, tokio::time::error::Elapsed> {
    tokio::time::timeout(ADMIN_OP_BUDGET, subscription.next_event()).await
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tests::federation_fixture_support::{
        wait_for_signal, wait_until, Reply, SharedCallosumStandIn, TARGET_MODULE,
    };
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::test_support::open_ready_sqlite;
    use credentials_core::{key::MasterKey, test_support::TestTempDir};
    use rusqlite::{Connection, OptionalExtension};

    pub(crate) const ACCOUNT_BEFORE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    pub(crate) const ACCOUNT_AFTER: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB1";

    pub(crate) fn account_move_case(name: &str) -> Value {
        let file: Value = serde_json::from_slice(include_bytes!(
            "../../../credentials-module/tests/fixtures/callosum/paired-devices-v12/cases.json"
        ))
        .unwrap();
        file["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap_or_else(|| panic!("missing paired-devices case {name}"))
            .clone()
    }

    pub(crate) struct RosterReplay {
        _task: crate::AbortOnDrop,
        stand: SharedCallosumStandIn,
        applied: tokio::sync::watch::Receiver<Option<Arc<VaultSharingSnapshot>>>,
    }

    impl RosterReplay {
        pub(crate) async fn start(
            root: &std::path::Path,
            store: Arc<EncryptedStore>,
            read: Value,
        ) -> Self {
            let stand = SharedCallosumStandIn::start(root).await;
            stand.answer(
                TARGET_MODULE,
                "callosum.paired_devices_read",
                Reply::Ok(read),
            );
            stand.answer(
                TARGET_MODULE,
                "callosum.paired_devices_watch",
                Reply::SilentWatch,
            );
            let client = OutboundClient::for_daemon(
                stand.connection_file(),
                "claustrum",
                Some("account-move"),
            );
            let (published, applied) = tokio::sync::watch::channel(None);
            let _task = crate::AbortOnDrop(tokio::spawn(run_with_pairing_snapshots(
                store,
                client,
                Some(published),
            )));
            let mut replay = Self {
                _task,
                stand,
                applied,
            };
            replay.applied().await;
            replay
        }

        async fn applied(&mut self) {
            // Sharing publishes only after the roster's writes have committed.
            wait_for_signal(self.applied.changed()).await.unwrap();
            assert!(self.applied.borrow_and_update().is_some());
        }

        pub(crate) async fn notice(&mut self, body: Value) {
            wait_until(|| self.stand.saw_method("callosum.paired_devices_watch")).await;
            assert_eq!(self.stand.watch_snapshot(Some(body)).await, 1);
            self.applied().await;
        }
    }

    const FLEET_BEFORE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const FLEET_AFTER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn removal_store(label: &str) -> (TestTempDir, EncryptedStore, Connection) {
        let root = TestTempDir::new(format!("sharing-removals-{label}"));
        let path = root.join("store.db");
        let sqlite = open_ready_sqlite(&StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        EncryptedStore::migrate(&sqlite).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([24; 32])).unwrap();
        store.fleet_name_current(FLEET_BEFORE).unwrap();
        // A fleet with no rows ceases to exist once it is no longer current. Give
        // the original fleet one removal row so it is still held after the
        // simulated adopt, and captured pairs can be recorded under it.
        store
            .fleet_record_removals(
                &[FleetRemoval {
                    member_id: "fed-computer:00000000000000000000000000000000".into(),
                    removal_id: "already-removed".into(),
                }],
                0,
            )
            .unwrap();
        (root, store, Connection::open(path).unwrap())
    }

    fn simulate_adopt(conn: &Connection) {
        assert_eq!(
            conn.execute(
                "UPDATE settings SET value = ?1 WHERE name = 'fleet.current'",
                [FLEET_AFTER],
            )
            .unwrap(),
            1
        );
    }

    fn recorded_fleet(conn: &Connection, removal_id: &str) -> Option<String> {
        conn.query_row(
            "SELECT fleet FROM fleet_removals WHERE removal_id = ?1",
            [removal_id],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
    }

    fn fail_removal_writes(conn: &Connection) {
        conn.execute_batch(
            "CREATE TRIGGER fail_removal BEFORE INSERT ON fleet_removals
             BEGIN SELECT RAISE(ABORT, 'removal write failed'); END;",
        )
        .unwrap();
    }

    fn old_tombstone() -> SharingTombstone {
        SharingTombstone {
            member_id: "fed-computer:11111111111111111111111111111111".into(),
            removal_id: "before-adopt".into(),
        }
    }

    #[tokio::test]
    async fn account_move_ckbus_read_refusal_preserves_the_account_and_sharing() {
        let (_root, store, _) = removal_store("ckbus-read");
        let store = Arc::new(store);
        let pending = Arc::new(PendingRemovals::default());
        let (published, current) = tokio::sync::watch::channel(None);
        let mut initial = account_move_case("confirmed_account_signed_out")["reply"].clone();
        // A live grant distinguishes refusing the foreign roster from applying an empty one.
        initial["devices"][0]["shares"] = json!([{"share":"vault", "enabled":true}]);
        apply(Arc::clone(&store), initial, &pending, Some(&published))
            .await
            .unwrap();
        let snapshot = current.borrow().clone().unwrap();
        let grants = store.list_member_grants().unwrap();
        assert!(!grants.is_empty());

        let result = apply(
            Arc::clone(&store),
            account_move_case("account_move_ckbus_read")["reply"].clone(),
            &pending,
            Some(&published),
        )
        .await;
        assert!(result
            .unwrap_err()
            .contains("invalid paired-device snapshot: shape"));
        assert_eq!(
            store.fleet_list_for_callosum().unwrap().1.as_deref(),
            Some(ACCOUNT_BEFORE)
        );
        assert_eq!(store.list_member_grants().unwrap(), grants);
        assert!(Arc::ptr_eq(current.borrow().as_ref().unwrap(), &snapshot));
    }

    #[test]
    fn pending_removals_reuses_fleet_when_snapshot_repeats_a_pair_after_adopt() {
        let (_root, store, conn) = removal_store("snapshot");
        let pending = PendingRemovals::default();
        fail_removal_writes(&conn);
        pending.record(&store, vec![old_tombstone()]);
        assert_eq!(recorded_fleet(&conn, "before-adopt"), None);

        simulate_adopt(&conn);
        conn.execute_batch(
            "DROP TRIGGER fail_removal;
             CREATE TRIGGER fail_removal BEFORE INSERT ON fleet_removals
             WHEN NEW.removal_id = 'after-adopt'
             BEGIN SELECT RAISE(ABORT, 'removal write failed'); END;",
        )
        .unwrap();
        let snapshot = vec![
            old_tombstone(),
            SharingTombstone {
                member_id: "fed-computer:22222222222222222222222222222222".into(),
                removal_id: "after-adopt".into(),
            },
        ];
        pending.record(&store, snapshot.clone());
        // The second pair's failure rolls back the first pair even across fleets.
        assert_eq!(recorded_fleet(&conn, "before-adopt"), None);
        assert_eq!(recorded_fleet(&conn, "after-adopt"), None);

        conn.execute_batch("DROP TRIGGER fail_removal").unwrap();
        pending.record(&store, snapshot);
        assert_eq!(
            recorded_fleet(&conn, "before-adopt").as_deref(),
            Some(FLEET_BEFORE)
        );
        assert_eq!(
            recorded_fleet(&conn, "after-adopt").as_deref(),
            Some(FLEET_AFTER)
        );
        assert!(pending.items.blocking_lock().is_empty());
    }

    #[test]
    fn returned_ends_waiting_and_recorded_removals_up_to_the_named_one() {
        let (_root, store, conn) = removal_store("returned");
        let pending = PendingRemovals::default();
        let member = "fed-computer:11111111111111111111111111111111";
        let item = |member_id: &str, removal_id: &str| SharingTombstone {
            member_id: member_id.into(),
            removal_id: removal_id.into(),
        };
        pending.record(&store, vec![item(member, "100:1:1")]);
        fail_removal_writes(&conn);
        // An older one waits as well. Nothing but the queue itself knows it.
        pending.record(&store, vec![item(member, "150:1:1")]);
        pending.record(&store, vec![item(member, "200:2:1")]);
        let other = "fed-computer:22222222222222222222222222222222";
        pending.record(&store, vec![item(other, "50:1:1")]);
        assert_eq!(pending.items.blocking_lock().len(), 3);

        pending.end(&store, &[item(member, "200:2:1")]).unwrap();
        assert_eq!(recorded_fleet(&conn, "100:1:1"), None);
        conn.execute_batch("DROP TRIGGER fail_removal").unwrap();
        pending.retry(&store).unwrap();
        // The removal that waited doesn't come back with the retry, also not as a repeat.
        pending.record(&store, vec![item(member, "200:2:1")]);
        assert_eq!(recorded_fleet(&conn, "200:2:1"), None);
        assert_eq!(recorded_fleet(&conn, "150:1:1"), None);
        assert_eq!(
            recorded_fleet(&conn, "50:1:1").as_deref(),
            Some(FLEET_BEFORE),
            "another computer's removal stays"
        );
    }

    #[test]
    fn a_removal_ends_only_with_the_notice_that_names_the_return() {
        let paired: Value = serde_json::from_slice(include_bytes!(
            "../../../credentials-module/tests/fixtures/callosum/paired-devices-v9/cases.json"
        ))
        .unwrap();
        let cases = paired["cases"].as_array().unwrap();
        let watch = cases.iter().find(|case| case["name"] == "returned_watch");
        let notices = watch.unwrap()["notices"].as_array().unwrap();
        let (_root, store, conn) = removal_store("returned-watch");
        let pending = PendingRemovals::default();
        let id = |notice: &Value| notice["removal_id"].as_str().unwrap().to_owned();
        let first = id(&notices[1]["tombstones"][0]);
        let second = id(&notices[4]["tombstones"][0]);
        assert_ne!(first, second);
        let recorded: Vec<_> = notices
            .iter()
            .map(|notice| {
                let snapshot = check_snapshot(notice).unwrap();
                pending.record(&store, snapshot.tombstones);
                pending.end(&store, &snapshot.returned).unwrap();
                [&first, &second].map(|id| recorded_fleet(&conn, id).is_some())
            })
            .collect();
        assert_eq!(
            recorded,
            [
                [false, false],
                [true, false],
                // In the account again, but not paired here yet: the removal stays.
                [true, false],
                [false, false],
                [false, true],
            ]
        );
    }

    #[test]
    fn returned_is_read_strictly_and_a_tombstone_wins() {
        let decode = |tombstones: Value, returned: Value| {
            check_snapshot(&json!({
                "self": {"static_public_key_hex": "00".repeat(32)},
                "devices": [],
                "tombstones": tombstones,
                "returned": returned,
            }))
            .map(|snapshot| snapshot.returned)
        };
        let row =
            |digit: &str, id: &str| json!({"fingerprint": digit.repeat(32), "removal_id": id});
        let back = |digit: &str, id: &str| SharingTombstone {
            member_id: format!("fed-computer:{}", digit.repeat(32)),
            removal_id: id.into(),
        };
        assert_eq!(
            decode(
                json!([row("b", "9:1:1")]),
                json!([row("a", "7:1:1"), row("b", "8:1:1")])
            ),
            Ok(vec![back("a", "7:1:1")])
        );
        for (returned, reason) in [
            (json!([row("A", "1:1:1")]), "returned_fingerprint"),
            (json!([row("a", "")]), "returned_removal_id"),
            (
                json!([row("a", "1:1:1"), row("a", "2:1:1")]),
                "duplicate_returned",
            ),
            (json!([{"fingerprint": "a".repeat(32)}]), "shape"),
        ] {
            assert_eq!(decode(json!([]), returned), Err(reason));
        }
    }

    #[test]
    fn pending_removals_retry_keeps_capture_after_a_failed_write() {
        let (_root, store, conn) = removal_store("retry");
        let pending = PendingRemovals::default();
        fail_removal_writes(&conn);
        pending.record(&store, vec![old_tombstone()]);
        simulate_adopt(&conn);

        assert_eq!(pending.retry(&store), Err(FleetError::StoreError));
        assert_eq!(recorded_fleet(&conn, "before-adopt"), None);
        conn.execute_batch("DROP TRIGGER fail_removal").unwrap();
        pending.retry(&store).unwrap();
        assert_eq!(
            recorded_fleet(&conn, "before-adopt").as_deref(),
            Some(FLEET_BEFORE)
        );
        assert!(pending.items.blocking_lock().is_empty());
    }

    #[test]
    fn pending_removals_capture_current_fleet_after_a_failed_read() {
        let (_root, store, conn) = removal_store("read-failure");
        let pending = PendingRemovals::default();
        // SQLite can hold a blob in the settings row, but the fleet reader needs text.
        conn.execute_batch("UPDATE settings SET value = x'00' WHERE name = 'fleet.current'")
            .unwrap();
        assert_eq!(store.fleet_current_id(), Err(FleetError::StoreError));
        let tombstone = old_tombstone();
        pending.record(&store, vec![tombstone.clone()]);
        assert_eq!(
            pending
                .items
                .blocking_lock()
                .get(&(tombstone.member_id, tombstone.removal_id)),
            Some(&None)
        );

        simulate_adopt(&conn);
        pending.retry(&store).unwrap();
        assert_eq!(
            recorded_fleet(&conn, "before-adopt").as_deref(),
            Some(FLEET_AFTER)
        );
        assert!(pending.items.blocking_lock().is_empty());
    }

    #[test]
    fn an_invalid_roster_names_the_check_it_failed() {
        let key = "a".repeat(64);
        let device = |fingerprint: &str| {
            json!({"class": "computer", "fingerprint": fingerprint, "pairing_id": "pair-1",
                   "shares": [{"share": "vault", "enabled": true}]})
        };
        let roster = |key: &str, devices: Value| json!({"self": {"static_public_key_hex": key}, "devices": devices});
        let one = "0123456789abcdef0123456789abcdef";
        for (body, reason) in [
            (json!({"devices": []}), "shape"),
            (roster("", json!([])), "identity_key"),
            (
                roster(&key, json!([device("not-hex")])),
                "device_fingerprint",
            ),
            (
                roster(&key, json!([device(one), device(one)])),
                "duplicate_device",
            ),
        ] {
            assert_eq!(check_snapshot(&body).err(), Some(reason), "{body}");
        }
        assert!(check_snapshot(&roster(&key, json!([device(one)]))).is_ok());
    }

    #[test]
    fn sharing_retry_delay_doubles_until_the_sixty_second_cap() {
        for (failures, seconds) in [
            (0, 1),
            (1, 1),
            (2, 2),
            (3, 4),
            (4, 8),
            (5, 16),
            (6, 32),
            (7, 60),
            (8, 60),
            (u32::MAX, 60),
        ] {
            assert_eq!(retry_delay(failures), Duration::from_secs(seconds));
        }
    }

    #[test]
    fn sharing_retries_warn_only_on_first_or_changed_error_and_recover_once() {
        let mut state = RetryState::default();
        assert!(!state.applied());
        for (error, seconds, warn) in [
            ("offline", 1, true),
            ("offline", 2, false),
            ("different", 4, true),
            ("different", 8, false),
        ] {
            assert_eq!(state.failed(error), (Duration::from_secs(seconds), warn));
        }
        assert!(state.applied());
        assert!(!state.applied());
        assert_eq!(state.failed("different"), (Duration::from_secs(1), true));
        assert_eq!(state.failed("different"), (Duration::from_secs(2), false));
        state.failures = u32::MAX;
        assert_eq!(state.failed("different"), (Duration::from_secs(60), false));
    }
}
