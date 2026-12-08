//! Publish and collect signed recovery key fingerprints, never recovery keys.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Arc,
};

use base64::{engine::general_purpose::STANDARD, Engine};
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
    hub_manifest_reporter::{pem, store_work, SigningKeyCache},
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
    recovery_key_id: String,
}

fn signing_input(body: &str) -> Vec<u8> {
    [RECOVERY_KEY_DOMAIN, body.as_bytes()].concat()
}

fn seal(box_id: &str, id: String, pem: &str) -> Result<Vec<u8>, StoreOpError> {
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

fn verify(entry: &HubEntry, bindings: Option<&HubBindings>) -> Result<String, &'static str> {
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
    if body.v != 1 || !is_lower_hex_16_bytes(&body.recovery_key_id) {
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
        let Some(id) = store
            .read_confirmed_recovery_key()
            .map_err(|_| StoreOpError::Store("cannot read the confirmed recovery key".into()))?
            .as_ref()
            .map(recovery_key_id)
        else {
            return Ok(None);
        };
        let Some(key) = SigningKeyCache::default().read(&store)? else {
            return Ok(None);
        };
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

pub(crate) struct FleetRecovery(watch::Sender<(Option<String>, bool)>);

impl Default for FleetRecovery {
    fn default() -> Self {
        Self(watch::channel((None, false)).0)
    }
}

impl FleetRecovery {
    pub(crate) fn status(&self) -> (Option<String>, bool) {
        self.0.borrow().clone()
    }

    fn set(&self, status: (Option<String>, bool)) {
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
        self.set((id.map(str::to_owned), conflict));
    }

    #[cfg(test)]
    pub(super) async fn wait_for(&self, id: Option<&str>, conflict: bool) {
        self.0
            .subscribe()
            .wait_for(|(current, differs)| current.as_deref() == id && *differs == conflict)
            .await
            .unwrap();
    }
}

#[derive(Default)]
struct Peers {
    verified: BTreeMap<String, String>,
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

    fn status(&self) -> (Option<String>, bool) {
        let mut ids = self.verified.values();
        let first = ids.next();
        if ids.any(|id| Some(id) != first) {
            (None, true)
        } else {
            (first.cloned(), false)
        }
    }
}

pub(crate) async fn collect(
    hub: Arc<dyn Hub>,
    mut bindings: watch::Receiver<Option<HubBindings>>,
    fleet: Arc<FleetRecovery>,
    resets: watch::Sender<()>,
) {
    let mut connections = hub.connection_changes();
    let mut peers = Peers::default();
    let mut backoff = Backoff::default();
    'watch: loop {
        // A fresh history is authoritative after reconnect, re-pairing or a key
        // change. Do not report agreement until the full snapshot has arrived.
        peers.verified.clear();
        fleet.set((None, false));
        let joined = bindings.borrow_and_update().clone();
        let opened = tokio::select! {
            biased;
            changed = connections.changed() => { if changed.is_err() { return; } continue; }
            changed = bindings.changed() => { if changed.is_err() { return; } continue; }
            opened = hub.watch_bucket(RECOVERY_KEY) => opened,
        };
        if let Ok(mut stream) = opened {
            let mut caught_up = false;
            loop {
                tokio::select! {
                    biased;
                    changed = connections.changed() => {
                        if changed.is_err() { fleet.set((None, false)); return; }
                        continue 'watch;
                    }
                    changed = bindings.changed() => {
                        if changed.is_err() { fleet.set((None, false)); return; }
                        continue 'watch;
                    }
                    event = stream.next() => match event {
                        Some(Ok(HubEvent::Entry(entry))) => {
                            peers.record(entry, hub.box_id(), joined.as_ref());
                            if caught_up {
                                fleet.set(peers.status());
                            }
                        }
                        Some(Ok(HubEvent::CaughtUp)) => {
                            caught_up = true;
                            backoff.reset();
                            fleet.set(peers.status());
                        }
                        Some(Ok(HubEvent::BucketReset { bucket })) if bucket == RECOVERY_KEY => {
                            caught_up = false;
                            peers.verified.clear();
                            fleet.set((None, false));
                            resets.send_modify(|()| {});
                        }
                        Some(Ok(HubEvent::BucketReset { .. })) => (),
                        _ => break,
                    }
                }
            }
        }
        fleet.set((None, false));
        tokio::select! {
            changed = connections.changed() => if changed.is_err() { return; },
            changed = bindings.changed() => if changed.is_err() { return; },
            _ = sleep(backoff.next_delay()) => {},
        }
    }
}
