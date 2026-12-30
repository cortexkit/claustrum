//! Publish and collect signed recovery key fingerprints, never recovery keys.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Arc,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_bus_client::ConnectionState;
use credentials_core::{
    federation::is_lower_hex_16_bytes,
    recovery::recovery_key_id,
    signing::{key_id_for_public, sign_ed25519},
    store::{EncryptedStore, StoreOpError},
};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use tokio::{sync::watch, time::sleep};

use super::{
    hub::{Backoff, Hub, HubEntry, HubError, HubEvent, HubOperation, RECOVERY_KEY},
    hub_binding::HubBindings,
    hub_work::{pem, store_work, SigningKeyCache},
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

async fn put_if_changed(hub: &dyn Hub, bytes: &[u8]) -> Result<(), HubError> {
    let key = hub.box_id();
    match hub.entry(RECOVERY_KEY, key).await? {
        Some(entry) if entry.operation == HubOperation::Put && entry.value == bytes => (),
        Some(entry) => {
            hub.update(RECOVERY_KEY, key, bytes.to_vec(), entry.revision)
                .await?;
        }
        None => {
            hub.create(RECOVERY_KEY, key, bytes.to_vec()).await?;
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
    publish_on_writes(hub.as_ref(), resets, store.subscribe_writes(), || {
        prepare(&store, box_id)
    })
    .await;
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
    mut resets: watch::Receiver<()>,
    mut writes: watch::Receiver<()>,
    prepare: impl Fn() -> F,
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
            _ = publish_current(hub, &bytes, &mut connections, &mut resets) => return,
        }
    }
}

async fn publish_current(
    hub: &dyn Hub,
    bytes: &[u8],
    connections: &mut watch::Receiver<u64>,
    resets: &mut watch::Receiver<()>,
) {
    let mut backoff = Backoff::default();
    loop {
        connections.borrow_and_update();
        resets.borrow_and_update();
        let publish_and_retry = async {
            loop {
                if put_if_changed(hub, bytes).await.is_ok() {
                    backoff.reset();
                    std::future::pending::<()>().await;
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

pub(crate) struct FleetRecovery(watch::Sender<RecoveryStatus>);

impl Default for FleetRecovery {
    fn default() -> Self {
        Self(watch::channel(UNKNOWN).0)
    }
}

impl FleetRecovery {
    pub(crate) fn status(&self) -> (Option<String>, bool) {
        let (id, conflict, _) = self.status_with_known();
        (id, conflict)
    }

    pub(crate) fn status_with_known(&self) -> RecoveryStatus {
        self.0.borrow().clone()
    }

    fn set(&self, status: RecoveryStatus) {
        self.0.send_if_modified(|current| {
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
        self.0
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
    verified: BTreeMap<String, Option<String>>,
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
        let joined = bindings.borrow_and_update().clone();
        let connected = state
            .as_ref()
            .is_none_or(|state| matches!(*state.borrow(), ConnectionState::Connected));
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
                                let status = peers.status(joined.as_ref());
                                if let Some(publication) = &publication {
                                    publication.publish(&peers.verified, status.clone());
                                }
                                fleet.set(status);
                            }
                        }
                        Some(Ok(HubEvent::CaughtUp)) => {
                            caught_up = true;
                            backoff.reset();
                            let status = peers.status(joined.as_ref());
                            if let Some(publication) = &publication {
                                publication.publish(&peers.verified, status.clone());
                            }
                            fleet.set(status);
                        }
                        Some(Ok(HubEvent::BucketReset { bucket })) if bucket == RECOVERY_KEY => {
                            caught_up = false;
                            peers.verified.clear();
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
