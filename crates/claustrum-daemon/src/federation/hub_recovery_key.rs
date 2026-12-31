//! Publish and collect signed recovery key fingerprints, never recovery keys.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::{Arc, Mutex},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_bus_client::ConnectionState;
use credentials_core::{
    federation::is_lower_hex_16_bytes,
    recovery::{lock_entry::LockPublicHalves, recovery_key_id, RecoveryRowError},
    signing::{key_id_for_public, sign_ed25519},
    store::{EncryptedStore, StoreOpError},
    sync_seal::{FeaturesEntry, RecoveryLockFeature},
};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use tokio::{sync::watch, time::sleep};

use super::{
    hub::{Backoff, Hub, HubEntry, HubError, HubEvent, HubOperation, RECOVERY_KEY},
    hub_binding::HubBindings,
    hub_work::{pem, store_work, SigningKeyCache},
    sharing::VaultSharingSnapshot,
    sync_reader::{features_key, sign_features, verified_features},
    sync_writer::SYNC_BUCKET,
};

const RECOVERY_KEY_DOMAIN: &[u8] = b"ck-vault-hub/recovery-key/v1\0";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    v: u8,
    body: String,
    signature_b64: String,
    key_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Body {
    v: u8,
    box_id: String,
    // A missing member is invalid, not a signed statement that no key is kept.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    recovery_key_id: Option<String>,
}

fn signing_input(body: &str) -> Vec<u8> {
    [RECOVERY_KEY_DOMAIN, body.as_bytes()].concat()
}

fn seal(box_id: &str, id: Option<String>, pem: &str) -> Result<Vec<u8>, StoreOpError> {
    let encode_error = |_| StoreOpError::Encode("hub recovery key fingerprint".into());
    let body = serde_json::to_string(&Body {
        v: 1,
        box_id: box_id.into(),
        recovery_key_id: id,
    })
    .map_err(encode_error)?;
    let sig = sign_ed25519(pem, &signing_input(&body))
        .map_err(|_| StoreOpError::Encode("hub recovery key signing key".into()))?;
    serde_json::to_vec(&Envelope {
        v: 1,
        body,
        signature_b64: sig.signature_b64,
        key_id: sig.key_id,
    })
    .map_err(encode_error)
}

fn verify(
    entry: &HubEntry,
    bindings: Option<&HubBindings>,
) -> Result<Option<String>, &'static str> {
    let key = bindings
        .and_then(|b| b.by_box(&entry.key))
        .and_then(|b| b.fleet_record_ed25519.as_ref())
        .ok_or("no bound fleet record key")?;
    let envelope: Envelope =
        serde_json::from_slice(&entry.value).map_err(|_| "invalid envelope")?;
    if envelope.v != 1 {
        return Err("invalid envelope");
    }
    let body: Body = serde_json::from_str(&envelope.body).map_err(|_| "invalid body")?;
    if body.v != 1
        || body
            .recovery_key_id
            .as_deref()
            .is_some_and(|id| !is_lower_hex_16_bytes(id))
    {
        return Err("invalid body");
    }
    if body.box_id != entry.key || envelope.key_id != key_id_for_public(key) {
        return Err("wrong box or signing key");
    }
    let signature = STANDARD
        .decode(envelope.signature_b64)
        .map_err(|_| "bad signature")?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&signing_input(&envelope.body), &signature)
        .map_err(|_| "bad signature")?;
    Ok(body.recovery_key_id)
}

async fn prepare(
    store: &Arc<EncryptedStore>,
    box_id: &str,
) -> Result<Option<Vec<u8>>, StoreOpError> {
    let (store, box_id) = (Arc::clone(store), box_id.to_owned());
    store_work(move || {
        let Some(key) = SigningKeyCache::default().read(&store)? else {
            return Ok(None);
        };
        let id = store
            .read_confirmed_recovery_key()
            .map_err(|_| StoreOpError::Store("cannot read the confirmed recovery key".into()))?
            .as_ref()
            .map(recovery_key_id);
        seal(&box_id, id, pem(&key.record)?).map(Some)
    })
    .await
}

async fn put_if_changed(
    hub: &dyn Hub,
    (bucket, key): (&str, &str),
    bytes: &[u8],
) -> Result<(), HubError> {
    match hub.entry(bucket, key).await? {
        Some(entry) if entry.operation == HubOperation::Put && entry.value == bytes => (),
        Some(entry) => {
            hub.update(bucket, key, bytes.to_vec(), entry.revision)
                .await?;
        }
        None => {
            hub.create(bucket, key, bytes.to_vec()).await?;
        }
    }
    Ok(())
}

pub(crate) async fn publish(
    store: Arc<EncryptedStore>,
    hub: Arc<dyn Hub>,
    resets: watch::Receiver<()>,
) {
    let box_id = hub.box_id();
    if !is_lower_hex_16_bytes(box_id) {
        return;
    }
    publish_on_writes(
        hub.as_ref(),
        (RECOVERY_KEY, box_id),
        resets,
        store.subscribe_writes(),
        || prepare(&store, box_id),
        |_| {},
    )
    .await;
}

pub(super) async fn publish_features(
    store: Arc<EncryptedStore>,
    hub: Arc<dyn Hub>,
    resets: watch::Receiver<()>,
    on_error: impl Fn(HubError) + Sync,
) {
    let box_id = hub.box_id();
    let key = features_key(box_id);
    publish_on_writes(
        hub.as_ref(),
        (SYNC_BUCKET, &key),
        resets,
        store.subscribe_writes(),
        || prepare_features(&store, box_id),
        on_error,
    )
    .await;
}

async fn prepare_features(
    store: &Arc<EncryptedStore>,
    box_id: &str,
) -> Result<Option<Vec<u8>>, StoreOpError> {
    let (store, box_id) = (Arc::clone(store), box_id.to_owned());
    store_work(move || {
        let Some(key) = SigningKeyCache::default().read(&store)? else {
            return Ok(None);
        };
        let mut body = FeaturesEntry::own(&box_id);
        if !store.sync_transport_enabled()? {
            // An older reader with a cached sync key must see the same capabilities
            // as it would if this vault had not published a features entry.
            body.capabilities.clear();
        }
        let recovery = match store.read_confirmed_recovery_key() {
            Ok(recovery) => recovery,
            Err(RecoveryRowError::Unreadable) => None,
            Err(_) => {
                return Err(StoreOpError::Store(
                    "cannot read the confirmed recovery key".into(),
                ))
            }
        };
        if let Some(recovery) = recovery {
            let halves = LockPublicHalves::derive(&recovery)
                .map_err(|_| StoreOpError::Encode("recovery lock public halves".into()))?;
            body.recovery_lock = Some(RecoveryLockFeature {
                recovery_key_id: recovery_key_id(&recovery),
                halves_sha256: halves.halves_sha256(),
            });
        }
        sign_features(&body, pem(&key.record)?).map(Some)
    })
    .await
}

async fn next_bytes<F: Future<Output = Result<Option<Vec<u8>>, StoreOpError>>>(
    writes: &mut watch::Receiver<()>,
    prepare: impl Fn() -> F,
    current: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let mut backoff = Backoff::default();
    if current.is_some() {
        writes.changed().await.ok()?;
    }
    loop {
        match prepare().await {
            Ok(Some(bytes)) if current != Some(bytes.as_slice()) => return Some(bytes),
            Ok(_) => {
                backoff.reset();
                writes.changed().await.ok()?;
            }
            Err(_) => tokio::select! {
                changed = writes.changed() => changed.ok()?,
                _ = sleep(backoff.next_delay()) => {},
            },
        }
    }
}

async fn publish_on_writes<F: Future<Output = Result<Option<Vec<u8>>, StoreOpError>>>(
    hub: &dyn Hub,
    address: (&str, &str),
    mut resets: watch::Receiver<()>,
    mut writes: watch::Receiver<()>,
    prepare: impl Fn() -> F,
    on_error: impl Fn(HubError) + Sync,
) {
    let mut connections = hub.connection_changes();
    let Some(mut bytes) = next_bytes(&mut writes, &prepare, None).await else {
        return;
    };
    loop {
        // Wait for different local bytes without interrupting hub retries on unrelated writes.
        tokio::select! {
            biased;
            next = next_bytes(&mut writes, &prepare, Some(&bytes)) => match next {
                Some(next) => bytes = next,
                None => return,
            },
            _ = publish_current(hub, address, &bytes, &mut connections, &mut resets, &on_error) => return,
        }
    }
}

async fn publish_current(
    hub: &dyn Hub,
    address: (&str, &str),
    bytes: &[u8],
    connections: &mut watch::Receiver<u64>,
    resets: &mut watch::Receiver<()>,
    on_error: &(impl Fn(HubError) + Sync),
) {
    let mut backoff = Backoff::default();
    loop {
        connections.borrow_and_update();
        resets.borrow_and_update();
        let publish_and_retry = async {
            loop {
                match put_if_changed(hub, address, bytes).await {
                    Ok(()) => {
                        backoff.reset();
                        std::future::pending::<()>().await;
                    }
                    Err(error) => on_error(error),
                }
                // A lost write acknowledgement may still have committed the value.
                sleep(backoff.next_delay()).await;
            }
        };
        tokio::select! {
            biased;
            changed = connections.changed() => if changed.is_err() { return; },
            changed = resets.changed() => if changed.is_err() { return; },
            _ = publish_and_retry => {},
        }
        backoff.reset();
    }
}

#[cfg(test)]
#[path = "hub_recovery_key_tests.rs"]
mod tests;

pub(crate) type RecoveryStatus = (Option<String>, bool, bool);
const UNKNOWN: RecoveryStatus = (None, false, false);

pub(crate) struct FleetRecovery {
    status: watch::Sender<RecoveryStatus>,
    lock: Mutex<LockObservations>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LockPeerSnapshot {
    pub(crate) paired_computers: Option<usize>,
    pub(crate) complete: bool,
    pub(crate) peers: Vec<LockPeer>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LockPeer {
    pub(crate) box_id: String,
    pub(crate) recovery_key_id: Option<String>,
    pub(crate) halves_sha256: Option<String>,
}

type Pairings = watch::Receiver<Option<Arc<VaultSharingSnapshot>>>;
type Bindings = watch::Receiver<Option<HubBindings>>;
type Ids = BTreeMap<String, Option<String>>;
type Features = BTreeMap<String, RecoveryLockFeature>;

#[derive(Default)]
struct LockObservations {
    pairings: Option<Pairings>,
    ids: Option<Observation<Ids>>,
    features: Option<Observation<Features>>,
}

struct Observation<T> {
    epoch: PeerEpoch,
    peers: T,
}

/// The sources as seen when a watch started. A caller can reject an old snapshot
/// even if the collectors have not yet woken up to clear it.
#[derive(Clone)]
struct PeerEpoch {
    bindings: Bindings,
    connections: watch::Receiver<u64>,
    state: Option<watch::Receiver<ConnectionState>>,
}

impl PeerEpoch {
    fn current(&self) -> bool {
        matches!(self.bindings.has_changed(), Ok(false))
            && matches!(self.connections.has_changed(), Ok(false))
            && self.state.as_ref().is_none_or(|state| {
                matches!(state.has_changed(), Ok(false))
                    && matches!(*state.borrow(), ConnectionState::Connected)
            })
    }
}

impl Default for FleetRecovery {
    fn default() -> Self {
        Self {
            status: watch::channel(UNKNOWN).0,
            lock: Mutex::default(),
        }
    }
}

impl FleetRecovery {
    pub(crate) fn status(&self) -> (Option<String>, bool) {
        let (id, conflict, _) = self.status_with_known();
        (id, conflict)
    }

    pub(crate) fn status_with_known(&self) -> RecoveryStatus {
        self.status.borrow().clone()
    }

    fn observations(&self) -> std::sync::MutexGuard<'_, LockObservations> {
        self.lock.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn observe_lock_pairings(&self, pairings: Pairings) {
        self.observations().pairings = Some(pairings);
    }

    pub(crate) fn lock_peers(&self) -> LockPeerSnapshot {
        let current = self.observations();
        let Some(pairings) = current
            .pairings
            .as_ref()
            .filter(|pairings| pairings.has_changed().is_ok())
            .and_then(|pairings| pairings.borrow().clone())
        else {
            return LockPeerSnapshot::default();
        };
        let mut snapshot = LockPeerSnapshot {
            paired_computers: Some(pairings.computers.len()),
            ..LockPeerSnapshot::default()
        };
        let Some(ids) = current.ids.as_ref().filter(|ids| ids.epoch.current()) else {
            return snapshot;
        };
        let Some(bindings) = ids
            .epoch
            .bindings
            .borrow()
            .clone()
            .filter(|b| b.matches_pairings(&pairings))
        else {
            return snapshot;
        };
        let features = current
            .features
            .as_ref()
            .filter(|features| features.epoch.current());
        snapshot.complete = features.is_some();
        snapshot.peers = bindings
            .bindings()
            .map(|binding| {
                let recovery_key_id = ids.peers.get(&binding.box_id).cloned().flatten();
                let halves_sha256 = features
                    .and_then(|features| features.peers.get(&binding.box_id))
                    .filter(|feature| {
                        Some(feature.recovery_key_id.as_str()) == recovery_key_id.as_deref()
                    })
                    .map(|feature| feature.halves_sha256.clone());
                LockPeer {
                    box_id: binding.box_id.clone(),
                    recovery_key_id,
                    halves_sha256,
                }
            })
            .collect();
        // A binding update during the read invalidates the sampled observations too.
        if !ids.epoch.current() || features.is_some_and(|features| !features.epoch.current()) {
            snapshot.complete = false;
            snapshot.peers.clear();
        }
        snapshot
    }

    fn set(&self, status: RecoveryStatus) {
        self.status.send_if_modified(|current| {
            if *current == status {
                return false;
            }
            *current = status;
            true
        });
    }

    #[cfg(test)]
    pub(crate) fn set_for_test(&self, id: Option<&str>, conflict: bool) {
        self.set_status_for_test(id, conflict, false);
    }

    #[cfg(test)]
    pub(crate) fn set_status_for_test(&self, id: Option<&str>, conflict: bool, known: bool) {
        self.set((id.map(str::to_owned), conflict, known));
    }

    #[cfg(test)]
    async fn wait_for(&self, id: Option<&str>, conflict: bool, known: bool) {
        self.status
            .subscribe()
            .wait_for(|(current, differs, complete)| {
                current.as_deref() == id && *differs == conflict && *complete == known
            })
            .await
            .unwrap();
    }
}

#[derive(Default)]
struct Peers {
    verified: Ids,
    warned: BTreeSet<(Option<String>, &'static str)>,
}

impl Peers {
    fn record(&mut self, entry: HubEntry, own_box: &str, bindings: Option<&HubBindings>) {
        if entry.key == own_box {
            return;
        }
        if !is_lower_hex_16_bytes(&entry.key) {
            self.warn(None, "invalid box id");
            return;
        }
        if entry.operation != HubOperation::Put {
            self.verified.remove(&entry.key);
            return;
        }
        match verify(&entry, bindings) {
            Ok(id) => {
                self.verified.insert(entry.key, id);
            }
            Err(reason) => {
                self.verified.remove(&entry.key);
                self.warn(Some(entry.key), reason);
            }
        }
    }

    fn warn(&mut self, box_id: Option<String>, reason: &'static str) {
        let logged_box = box_id.clone();
        if self.warned.insert((box_id, reason)) {
            // Only a validated box id and a fixed reason reach the log.
            tracing::warn!(target: "federation", box_id = logged_box.as_deref(), reason, "unverified hub recovery key fingerprint ignored");
        }
    }

    fn status(&self, bindings: Option<&HubBindings>) -> RecoveryStatus {
        // Each verified row maps to a distinct paired computer. The roster also
        // counts computers for which there is not yet a binding or signed row.
        let known = !self.verified.is_empty()
            && bindings.is_some_and(|b| b.paired_computer_count() == self.verified.len());
        let mut ids = self.verified.values().flatten();
        let first = ids.next();
        if ids.any(|id| Some(id) != first) {
            (None, true, known)
        } else {
            (first.cloned(), false, known)
        }
    }
}

async fn connection_changed(
    state: &mut Option<watch::Receiver<ConnectionState>>,
    reseed: &watch::Sender<()>,
) -> bool {
    let Some(state) = state else {
        return std::future::pending().await;
    };
    if state.changed().await.is_err() {
        return false;
    }
    if matches!(*state.borrow(), ConnectionState::Connected) {
        // A newly opened watch cannot identify a bucket replaced during the outage.
        reseed.send_modify(|()| {});
    }
    true
}

#[cfg(test)]
async fn collect(
    hub: Arc<dyn Hub>,
    bindings: watch::Receiver<Option<HubBindings>>,
    fleet: Arc<FleetRecovery>,
    resets: watch::Sender<()>,
) {
    collect_observing(hub, bindings, fleet, resets, None).await;
}

pub(crate) async fn collect_observing(
    hub: Arc<dyn Hub>,
    mut bindings: watch::Receiver<Option<HubBindings>>,
    fleet: Arc<FleetRecovery>,
    resets: watch::Sender<()>,
    transfer: Option<&crate::recovery_transfer::PeerEvidence>,
) {
    let mut connections = hub.connection_changes();
    let mut state = hub.connection_state();
    let mut peers = Peers::default();
    let mut backoff = Backoff::default();
    'watch: loop {
        // A fresh history is authoritative after reconnect, re-pairing or a key
        // change. Do not report agreement until the full snapshot has arrived.
        peers.verified.clear();
        fleet.set(UNKNOWN);
        fleet.observations().ids = None;
        let joined = bindings.borrow_and_update().clone();
        let connected = state
            .as_ref()
            .is_none_or(|state| matches!(*state.borrow(), ConnectionState::Connected));
        let epoch = PeerEpoch {
            bindings: bindings.clone(),
            connections: connections.clone(),
            state: state.clone(),
        };
        let publication = transfer.map(|evidence| {
            evidence.publication_watch(
                hub.box_id(),
                joined.as_ref(),
                connections.clone(),
                state.clone(),
            )
        });
        let publication_changed = || async {
            if let Some(publication) = &publication {
                publication.changed(joined.as_ref()).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let opened = tokio::select! {
            biased;
            changed = connections.changed() => { if changed.is_err() { return; } continue; }
            changed = connection_changed(&mut state, &resets) => { if !changed { return; } continue; }
            changed = bindings.changed() => { if changed.is_err() { return; } continue; }
            _ = publication_changed() => continue,
            opened = hub.watch_bucket(RECOVERY_KEY), if connected => opened,
        };
        if let Ok(mut stream) = opened {
            let mut caught_up = false;
            let publish = |peers: &Peers| {
                let status = peers.status(joined.as_ref());
                if let Some(publication) = &publication {
                    publication.publish(&peers.verified, status.clone());
                }
                fleet.observations().ids = Some(Observation {
                    epoch: epoch.clone(),
                    peers: peers.verified.clone(),
                });
                fleet.set(status);
            };
            loop {
                tokio::select! {
                    biased;
                    changed = connections.changed() => {
                        if changed.is_err() { fleet.set(UNKNOWN); return; }
                        continue 'watch;
                    }
                    changed = connection_changed(&mut state, &resets) => {
                        if !changed { fleet.set(UNKNOWN); return; }
                        continue 'watch;
                    }
                    changed = bindings.changed() => {
                        if changed.is_err() { fleet.set(UNKNOWN); return; }
                        continue 'watch;
                    }
                    _ = publication_changed() => continue 'watch,
                    event = stream.next() => match event {
                        Some(Ok(HubEvent::Entry(entry))) => {
                            peers.record(entry, hub.box_id(), joined.as_ref());
                            if caught_up {
                                publish(&peers);
                            }
                        }
                        Some(Ok(HubEvent::CaughtUp)) => {
                            caught_up = true;
                            backoff.reset();
                            publish(&peers);
                        }
                        Some(Ok(HubEvent::BucketReset { bucket })) if bucket == RECOVERY_KEY => {
                            caught_up = false;
                            peers.verified.clear();
                            fleet.observations().ids = None;
                            if let Some(publication) = &publication {
                                publication.clear();
                            }
                            fleet.set(UNKNOWN);
                            resets.send_modify(|()| {});
                        }
                        Some(Ok(HubEvent::BucketReset { .. })) => (),
                        _ => break,
                    }
                }
            }
        }
        fleet.set(UNKNOWN);
        fleet.observations().ids = None;
        if let Some(publication) = &publication {
            publication.clear();
        }
        tokio::select! {
            changed = connections.changed() => if changed.is_err() { return; },
            changed = connection_changed(&mut state, &resets) => if !changed { return; },
            changed = bindings.changed() => if changed.is_err() { return; },
            _ = publication_changed() => {},
            _ = sleep(backoff.next_delay()) => {},
        }
    }
}

pub(crate) async fn collect_features(
    hub: Arc<dyn Hub>,
    mut bindings: Bindings,
    fleet: Arc<FleetRecovery>,
) {
    let mut connections = hub.connection_changes();
    let mut state = hub.connection_state();
    loop {
        fleet.observations().features = None;
        let joined = bindings.borrow_and_update().clone();
        connections.borrow_and_update();
        let connected = state
            .as_mut()
            .is_none_or(|state| matches!(*state.borrow_and_update(), ConnectionState::Connected));
        let epoch = PeerEpoch {
            bindings: bindings.clone(),
            connections: connections.clone(),
            state: state.clone(),
        };
        let state_changed = async {
            match state.as_mut() {
                Some(state) => state.changed().await.is_ok(),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            result = connections.changed() => if result.is_err() { return; },
            result = bindings.changed() => if result.is_err() { return; },
            connected = state_changed => if !connected { return; },
            () = watch_features(hub.as_ref(), &fleet, &epoch, joined.as_ref()), if connected && joined.is_some() => {},
        }
    }
}

async fn watch_features(
    hub: &dyn Hub,
    fleet: &FleetRecovery,
    epoch: &PeerEpoch,
    joined: Option<&HubBindings>,
) {
    let mut backoff = Backoff::default();
    loop {
        if let Ok(mut stream) = hub.watch_bucket(SYNC_BUCKET).await {
            let mut peers = Features::new();
            let mut caught_up = false;
            while let Some(Ok(event)) = stream.next().await {
                match event {
                    HubEvent::Entry(entry) => {
                        let Some(box_id) = entry.key.strip_suffix(".features") else {
                            continue;
                        };
                        let Some(binding) = joined.and_then(|joined| joined.by_box(box_id)) else {
                            continue;
                        };
                        if let Some(feature) =
                            verified_features(binding, &entry).and_then(|body| body.recovery_lock)
                        {
                            peers.insert(box_id.to_owned(), feature);
                        } else {
                            peers.remove(box_id);
                        }
                    }
                    // The initial history reads every current features entry, including
                    // absence for a bound peer that did not publish one.
                    HubEvent::CaughtUp => {
                        backoff.reset();
                        caught_up = true;
                    }
                    HubEvent::BucketReset { bucket } if bucket == SYNC_BUCKET => {
                        caught_up = false;
                        peers.clear();
                        fleet.observations().features = None;
                    }
                    HubEvent::BucketReset { .. } => (),
                }
                if caught_up {
                    fleet.observations().features = Some(Observation {
                        epoch: epoch.clone(),
                        peers: peers.clone(),
                    });
                }
            }
        }
        fleet.observations().features = None;
        sleep(backoff.next_delay()).await;
    }
}
