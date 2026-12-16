//! Reconcile verified sync peers against the latest hub entries and vault state.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

use cortexkit_bus_client::ConnectionState;
use credentials_core::{
    federation::is_lower_hex_16_bytes,
    store::{
        EncryptedStore, StoreOpError, SyncApplyOutcome, SyncTransportCondition, SyncWrite,
        SyncWriteTarget,
    },
};
use tokio::sync::watch;

use super::{
    hub::{Backoff, Hub, HubEntry, HubError, HubEvent, HubOperation},
    hub_binding::{HubBinding, HubBindings},
    hub_manifest_reporter::{pem, store_work, SigningKey, SigningKeyCache},
    sharing::VaultSharingSnapshot,
    sync_reader::{fleet_stream_key, sign_key, VerifiedPeer},
};

pub(in crate::federation) const SYNC_BUCKET: &str = "vault-synced-items";
const MAX_SYNC_HUB_VALUE_BYTES: usize = 262_144;

pub(super) fn fits_hub_value(len: usize) -> bool {
    len <= MAX_SYNC_HUB_VALUE_BYTES
}

type Bindings = watch::Receiver<Option<HubBindings>>;
type Pairings = watch::Receiver<Option<Arc<VaultSharingSnapshot>>>;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StreamId(String, String);

impl VerifiedPeer {
    fn stream(&self) -> StreamId {
        StreamId(self.fingerprint.clone(), self.stream_key.clone())
    }

    fn target(&self) -> SyncWriteTarget<'_> {
        SyncWriteTarget {
            fingerprint: &self.fingerprint,
            stream_key: &self.stream_key,
            box_id: &self.box_id,
            key: &self.public,
        }
    }
}

struct Candidate {
    binding: HubBinding,
    listed: bool,
}

fn candidates(
    bindings: Option<&HubBindings>,
    snapshot: Option<&VaultSharingSnapshot>,
) -> Vec<Candidate> {
    let (Some(bindings), Some(snapshot)) = (bindings, snapshot) else {
        return Vec::new();
    };
    bindings
        .bindings()
        .filter_map(|binding| {
            let fingerprint = binding.member_id.strip_prefix("fed-computer:")?;
            // The two watches can arrive in either order. Do not send even an
            // end marker based on a binding from a different pairing snapshot.
            if !snapshot
                .computers
                .iter()
                .any(|(fp, pairing)| fp == fingerprint && pairing == &binding.pairing_id)
            {
                return None;
            }
            let listed = snapshot.members.iter().any(|member| {
                member.member_id == binding.member_id && member.pairing_id == binding.pairing_id
            });
            Some(Candidate {
                binding: binding.clone(),
                listed,
            })
        })
        .collect()
}

#[derive(Clone)]
struct Views {
    bindings: Bindings,
    pairings: Pairings,
}

impl Views {
    fn sample(&mut self) -> Vec<Candidate> {
        candidates(
            self.bindings.borrow_and_update().as_ref(),
            self.pairings.borrow_and_update().as_deref(),
        )
    }

    fn current(&self) -> bool {
        matches!(self.bindings.has_changed(), Ok(false))
            && matches!(self.pairings.has_changed(), Ok(false))
    }
}

struct Identity {
    signer: Arc<SigningKey>,
    key_entry: Vec<u8>,
    hybrid_id: String,
}

struct Delivery {
    peer: VerifiedPeer,
    write: SyncWrite,
}

struct RoundPeer {
    binding: HubBinding,
    peer: VerifiedPeer,
    active: bool,
    incoming: Option<HubEntry>,
}

#[derive(Default)]
struct Progress {
    key_entry: Vec<u8>,
    advertised: BTreeMap<StreamId, (VerifiedPeer, bool)>,
    seen: BTreeMap<StreamId, (VerifiedPeer, u64)>,
    trusted: BTreeSet<StreamId>,
    delivery: Option<Arc<Delivery>>,
    reset_pending: bool,
}

impl Progress {
    fn reconnected(&mut self) {
        self.advertised.clear();
        self.seen.clear();
        self.trusted.clear();
    }

    // A reset invalidates the startup comparison against the old hub. Keep
    // item lists paused until the lifecycle check compares the recreated
    // bucket's entries with the persisted generations and clears this flag.
    fn allow_lists_after_lifecycle_check(&self) -> bool {
        !self.reset_pending
    }
}

struct Worker {
    store: Arc<EncryptedStore>,
    hub: Arc<dyn Hub>,
    views: Views,
    keys: Arc<Mutex<SigningKeyCache>>,
    progress: Progress,
}

pub(crate) async fn run(
    store: Arc<EncryptedStore>,
    hub: Arc<dyn Hub>,
    bindings: Bindings,
    pairings: Pairings,
) {
    if !is_lower_hex_16_bytes(hub.box_id()) {
        return;
    }
    Worker {
        store,
        hub,
        views: Views { bindings, pairings },
        keys: Arc::default(),
        progress: Progress::default(),
    }
    .run()
    .await;
}

enum Wake {
    Again,
    Reconnect,
    Stop,
}

async fn connected(state: &mut Option<watch::Receiver<ConnectionState>>) -> bool {
    let Some(state) = state else {
        return std::future::pending().await;
    };
    while state.changed().await.is_ok() {
        if matches!(*state.borrow_and_update(), ConnectionState::Connected) {
            return true;
        }
    }
    false
}

impl Worker {
    async fn run(mut self) {
        let prefix = format!(".{}", self.hub.box_id());
        let mut writes = self.store.subscribe_writes();
        let mut connections = self.hub.connection_changes();
        let mut state = self.hub.connection_state();
        let mut backoff = Backoff::default();
        loop {
            self.progress.reconnected();
            let Ok(mut bucket) = self.hub.watch_bucket(SYNC_BUCKET).await else {
                tokio::select! {
                    result = connections.changed() => if result.is_err() { return },
                    _ = tokio::time::sleep(backoff.next_delay()) => {},
                }
                continue;
            };
            let mut dirty = true;
            let mut retry = None;
            loop {
                if dirty {
                    dirty = false;
                    match self.reconcile().await {
                        Ok(again) => {
                            backoff.reset();
                            retry = None;
                            dirty = again;
                        }
                        Err(()) => retry = Some(tokio::time::Instant::now() + backoff.next_delay()),
                    }
                }
                let wake = tokio::select! {
                    biased;
                    result = connections.changed() => if result.is_ok() { Wake::Reconnect } else { Wake::Stop },
                    result = connected(&mut state) => {
                        if !result { state = None; }
                        if result { Wake::Reconnect } else { Wake::Again }
                    }
                    result = self.views.bindings.changed() => if result.is_ok() { dirty = true; Wake::Again } else { Wake::Stop },
                    result = self.views.pairings.changed() => if result.is_ok() { dirty = true; Wake::Again } else { Wake::Stop },
                    result = writes.changed() => {
                        if retry.is_none() { dirty = true; }
                        if result.is_ok() { Wake::Again } else { Wake::Stop }
                    },
                    event = bucket.next() => match event {
                        Some(Ok(HubEvent::Entry(entry))) => {
                            if entry.key.ends_with(".key") || entry.key.ends_with(&prefix) { dirty = true; }
                            Wake::Again
                        }
                        Some(Ok(HubEvent::BucketReset { bucket })) if bucket == SYNC_BUCKET => {
                            self.progress.reset_pending = true;
                            self.progress.reconnected();
                            dirty = true;
                            Wake::Again
                        }
                        Some(Ok(_)) => Wake::Again,
                        _ => Wake::Reconnect,
                    },
                    _ = async { tokio::time::sleep_until(retry.expect("retry is scheduled")).await }, if retry.is_some() => {
                        dirty = true;
                        Wake::Again
                    },
                    _ = tokio::task::yield_now(), if dirty => Wake::Again,
                };
                match wake {
                    Wake::Again => (),
                    Wake::Reconnect => break,
                    Wake::Stop => return,
                }
            }
        }
    }

    async fn own_identity(&self) -> Result<Option<Identity>, StoreOpError> {
        let store = Arc::clone(&self.store);
        let keys = Arc::clone(&self.keys);
        let own_box = self.hub.box_id().to_owned();
        store_work(move || {
            let public = store.ensure_sync_key()?;
            let Some(signer) = keys
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .read(&store)?
            else {
                return Ok(None);
            };
            Ok(Some(Identity {
                key_entry: sign_key(&own_box, &public, pem(&signer.record)?)?,
                signer,
                hybrid_id: public.key_id(),
            }))
        })
        .await
    }

    async fn record_delivery(&mut self) -> Result<(), ()> {
        let Some(delivery) = self.progress.delivery.clone() else {
            return Ok(());
        };
        let store = Arc::clone(&self.store);
        let own_box = self.hub.box_id().to_owned();
        store_work(move || {
            store.record_sync_delivery(&delivery.peer.target(), &own_box, &delivery.write)
        })
        .await
        .map_err(|_| ())?;
        self.progress.delivery = None;
        Ok(())
    }

    async fn reconcile(&mut self) -> Result<bool, ()> {
        self.record_delivery().await?;
        let candidates = self.views.sample();
        let Some(identity) = self.own_identity().await.map_err(|_| ())? else {
            return Ok(false);
        };
        let own_box = self.hub.box_id().to_owned();
        let store = Arc::clone(&self.store);
        let (enabled, ready) = store_work(move || {
            Ok((
                store.sync_transport_enabled()?,
                store.sync_transport_ready(&own_box)?,
            ))
        })
        .await
        .map_err(|_| ())?;
        if self.progress.key_entry != identity.key_entry {
            self.progress.key_entry.clone_from(&identity.key_entry);
            self.progress.reconnected();
        }
        if enabled {
            put(
                self.hub.as_ref(),
                &format!("{}.key", self.hub.box_id()),
                &identity.key_entry,
            )
            .await
            .map_err(|_| ())?;
        }
        let ready = ready && self.progress.allow_lists_after_lifecycle_check();
        let mut peers = Vec::new();
        for Candidate { binding, listed } in candidates {
            if !self.views.current() {
                return Ok(true);
            }
            let key = self
                .hub
                .entry(SYNC_BUCKET, &format!("{}.key", binding.box_id))
                .await
                .map_err(|_| ())?;
            let Some(peer) = key
                .as_ref()
                .and_then(|entry| VerifiedPeer::verify(&binding, entry))
            else {
                self.key_unverified(&binding).await?;
                continue;
            };
            let active = enabled && listed;
            let incoming = if active && ready {
                self.hub
                    .entry(
                        SYNC_BUCKET,
                        &format!("{}.{}", peer.box_id, self.hub.box_id()),
                    )
                    .await
                    .map_err(|_| ())?
                    .filter(|entry| entry.operation == HubOperation::Put)
            } else {
                None
            };
            peers.push(RoundPeer {
                binding,
                peer,
                active,
                incoming,
            });
        }
        if !self.views.current() {
            return Ok(true);
        }
        let store = Arc::clone(&self.store);
        let views = self.views.clone();
        let targets: Vec<_> = peers.iter().map(|round| round.peer.clone()).collect();
        store_work(move || {
            for peer in targets {
                if !views.current() {
                    break;
                }
                store.record_verified_sync_target(&peer.target())?;
            }
            Ok(())
        })
        .await
        .map_err(|_| ())?;
        self.progress.advertised.retain(|_, (saved, active)| {
            peers
                .iter()
                .any(|peer| &peer.peer == saved && peer.active == *active)
        });
        self.progress.seen.retain(|_, (saved, revision)| {
            peers.iter().any(|peer| {
                &peer.peer == saved
                    && peer
                        .incoming
                        .as_ref()
                        .is_some_and(|entry| entry.revision == *revision)
            })
        });
        self.progress
            .trusted
            .retain(|id| self.progress.seen.contains_key(id));
        if ready {
            let trusted: BTreeMap<_, _> = peers
                .iter()
                .filter_map(|peer| {
                    let id = peer.peer.stream();
                    self.progress
                        .trusted
                        .contains(&id)
                        .then(|| (id, peer.peer.box_id.clone()))
                })
                .collect();
            let store = Arc::clone(&self.store);
            let views = self.views.clone();
            store_work(move || {
                if views.current() && store.sync_transport_enabled()? {
                    store.prepare_sync_publish(|fp, stream, box_id| {
                        trusted
                            .get(&StreamId(fp.into(), stream.into()))
                            .is_some_and(|b| b == box_id)
                    })?;
                }
                Ok(())
            })
            .await
            .map_err(|_| ())?;
        }
        // Keep delivery and receipt on the same task. A reply acknowledging
        // the first empty abandon list cannot commit before its delivery does.
        let mut again = false;
        for peer in &peers {
            if !self.views.current() {
                return Ok(true);
            }
            if !peer.active || ready {
                again |= self.publish(&identity, peer).await?;
            }
        }
        for peer in peers {
            if !self.views.current() {
                return Ok(true);
            }
            again |= self.receive(&identity, peer).await?;
        }
        Ok(again)
    }

    async fn key_unverified(&self, binding: &HubBinding) -> Result<(), ()> {
        let Some(key) = binding.fleet_record_ed25519.as_ref() else {
            return Ok(());
        };
        let Some(fingerprint) = binding
            .member_id
            .strip_prefix("fed-computer:")
            .map(str::to_owned)
        else {
            return Ok(());
        };
        let stream_key = fleet_stream_key(key);
        let store = Arc::clone(&self.store);
        let views = self.views.clone();
        store_work(move || {
            if views.current() {
                store.record_sync_transport_condition(
                    &fingerprint,
                    &stream_key,
                    SyncTransportCondition::KeyUnverified,
                )?;
            }
            Ok(())
        })
        .await
        .map_err(|_| ())
    }

    async fn publish(&mut self, identity: &Identity, round: &RoundPeer) -> Result<bool, ()> {
        let id = round.peer.stream();
        let force = !self.progress.advertised.contains_key(&id);
        let store = Arc::clone(&self.store);
        let own_box = self.hub.box_id().to_owned();
        let peer = round.peer.clone();
        let own_key_id = identity.hybrid_id.clone();
        let signer = Arc::clone(&identity.signer);
        let views = self.views.clone();
        let active = round.active;
        let planned = store_work(move || {
            if !views.current() {
                return Ok(None);
            }
            let Some(write) =
                store.prepare_sync_write(&peer.target(), &own_box, &own_key_id, active, force)?
            else {
                return Ok(None);
            };
            let bytes = if fits_hub_value(write.plaintext().len()) {
                peer.seal_for(
                    &own_box,
                    &own_key_id,
                    write.generation(),
                    write.plaintext(),
                    pem(&signer.record)?,
                )?
            } else {
                Vec::new()
            };
            if bytes.is_empty() || !fits_hub_value(bytes.len()) {
                store.record_sync_transport_condition(
                    &peer.fingerprint,
                    &peer.stream_key,
                    SyncTransportCondition::ListTooLarge,
                )?;
                return Ok(None);
            }
            Ok(Some((Arc::new(Delivery { peer, write }), bytes)))
        })
        .await
        .map_err(|_| ())?;
        let Some((delivery, bytes)) = planned else {
            return Ok(false);
        };
        // Seal only to a key that verified, and recheck the key and both local
        // views before sending: any of them can change during sealing.
        let current_key = self
            .hub
            .entry(SYNC_BUCKET, &format!("{}.key", round.peer.box_id))
            .await
            .map_err(|_| ())?;
        if current_key
            .as_ref()
            .and_then(|entry| VerifiedPeer::verify(&round.binding, entry))
            .as_ref()
            != Some(&round.peer)
            || !self.views.current()
        {
            return Ok(true);
        }
        let name = format!("{}.{}", self.hub.box_id(), round.peer.box_id);
        let prior = self.hub.entry(SYNC_BUCKET, &name).await.map_err(|_| ())?;
        let store = Arc::clone(&self.store);
        let own_box = self.hub.box_id().to_owned();
        let views = self.views.clone();
        let reserved = Arc::clone(&delivery);
        let replacing = prior
            .as_ref()
            .is_some_and(|e| e.operation == HubOperation::Put);
        if !store_work(move || {
            // An outgoing generation above the local reservation can show
            // that the vault was restored. Keep that evidence until startup
            // recovery has compared both generations.
            if !views.current()
                || (!active
                    && !reserved.write.is_empty_abandon()
                    && replacing
                    && store.sync_transport_recovery_pending()?)
            {
                return Ok(false);
            }
            store.reserve_sync_write(&reserved.peer.target(), &own_box, &reserved.write)
        })
        .await
        .map_err(|_| ())?
            || !self.views.current()
        {
            return Ok(false);
        }
        write_entry(self.hub.as_ref(), &name, prior.as_ref(), bytes)
            .await
            .map_err(|_| ())?;
        let empty_abandon = delivery.write.is_empty_abandon();
        self.progress.delivery = Some(delivery);
        self.progress
            .advertised
            .insert(id, (round.peer.clone(), active));
        self.record_delivery().await?;
        Ok(empty_abandon)
    }

    async fn receive(&mut self, identity: &Identity, mut round: RoundPeer) -> Result<bool, ()> {
        let Some(entry) = round.incoming.take() else {
            return Ok(false);
        };
        let id = round.peer.stream();
        if self.progress.seen.contains_key(&id) {
            return Ok(false);
        }
        let current_key = self
            .hub
            .entry(SYNC_BUCKET, &format!("{}.key", round.peer.box_id))
            .await
            .map_err(|_| ())?;
        if current_key
            .as_ref()
            .and_then(|e| VerifiedPeer::verify(&round.binding, e))
            .as_ref()
            != Some(&round.peer)
            || !self.views.current()
        {
            return Ok(true);
        }
        let revision = entry.revision;
        let store = Arc::clone(&self.store);
        let peer = round.peer.clone();
        let own_box = self.hub.box_id().to_owned();
        let own_key_id = identity.hybrid_id.clone();
        let views = self.views.clone();
        let accepted = store_work(move || {
            if !views.current() || !store.sync_transport_ready(&own_box)? {
                return Ok(None);
            }
            let Some(incoming) = peer.open(&store, &own_box, &own_key_id, &entry) else {
                store.record_sync_transport_condition(
                    &peer.fingerprint,
                    &peer.stream_key,
                    SyncTransportCondition::ListRejected,
                )?;
                return Ok(Some(false));
            };
            let feedback = incoming.restore_feedback(&store)?.is_some();
            if !views.current() {
                return Ok(None);
            }
            let outcome = incoming.apply(&store)?;
            Ok(outcome.map(|outcome| {
                feedback
                    && matches!(
                        outcome,
                        SyncApplyOutcome::Applied | SyncApplyOutcome::Replay
                    )
            }))
        })
        .await
        .map_err(|_| ())?;
        let Some(accepted) = accepted else {
            return Ok(false);
        };
        self.progress
            .seen
            .insert(id.clone(), (round.peer, revision));
        Ok(accepted && self.progress.trusted.insert(id))
    }
}

async fn put(hub: &dyn Hub, name: &str, bytes: &[u8]) -> Result<(), HubError> {
    let prior = hub.entry(SYNC_BUCKET, name).await?;
    if prior
        .as_ref()
        .is_some_and(|e| e.operation == HubOperation::Put && e.value == bytes)
    {
        return Ok(());
    }
    write_entry(hub, name, prior.as_ref(), bytes.to_vec()).await
}

async fn write_entry(
    hub: &dyn Hub,
    name: &str,
    prior: Option<&HubEntry>,
    bytes: Vec<u8>,
) -> Result<(), HubError> {
    match prior {
        Some(entry) => hub.update(SYNC_BUCKET, name, bytes, entry.revision).await?,
        None => hub.create(SYNC_BUCKET, name, bytes).await?,
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::{
        contract::{MODULE_ID, STORAGE_NAMESPACE},
        fleet::RECORD_KEY_ID,
        hub_counters::HubGeneration,
        record::{CredentialKind, VaultRecord},
        signing::public_key_ed25519,
        test_support::TestTempDir,
        MasterKey,
    };
    use serde_json::json;

    use super::*;
    use crate::federation::{hub::stand_in::StandIn, sharing::decode_snapshot};

    const A: &str = "11111111111111111111111111111111";
    const B: &str = "22222222222222222222222222222222";
    const FP: &str = "33333333333333333333333333333333";
    const OUTGOING: &str = "11111111111111111111111111111111.22222222222222222222222222222222";

    fn signing_pem(seed: u8) -> String {
        let mut der = vec![
            0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
        ];
        der.extend_from_slice(&[seed; 32]);
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        )
    }

    fn fleet_public(pem: &str) -> [u8; 32] {
        crate::federation::ingress::decode_public_key_hex(
            &public_key_ed25519(pem).unwrap().public_key_hex,
        )
        .unwrap()
    }

    fn vault(dir: &TestTempDir, name: &str, signer: &str) -> Arc<EncryptedStore> {
        let home = dir.join(name);
        std::fs::create_dir(&home).unwrap();
        let path = home.join("store.db");
        let sqlite = open_sqlite(&StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_str().unwrap().into(),
            },
        })
        .unwrap();
        let master = MasterKey::from_bytes([31; 32]);
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = Arc::new(EncryptedStore::open(sqlite, master).unwrap());
        store
            .create(
                RECORD_KEY_ID,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    signer.as_bytes().to_vec(),
                    None,
                ),
            )
            .unwrap();
        // Model the completed lifecycle startup check without running a daemon.
        rusqlite::Connection::open(path).unwrap().execute_batch(
            "UPDATE sync_state SET recovery_id = NULL;
             INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.member_mapping', 'true', 0);",
        ).unwrap();
        store
    }

    fn roster(listed: bool, pairing: &str) -> Arc<VaultSharingSnapshot> {
        Arc::new(
            decode_snapshot(&json!({
                "self":{"static_public_key_hex":"11".repeat(32)},
                "devices":[{"fingerprint":FP,"class":"computer","pairing_id":pairing,
                            "shares":[{"share":"vault","enabled":listed}]}]
            }))
            .unwrap(),
        )
    }

    fn binding(roster: &VaultSharingSnapshot, pairing: &str, key: &[u8; 32]) -> HubBindings {
        let hex = fleet_stream_key(key);
        HubBindings::join(
            A,
            roster,
            &json!({"peers":[{
                "fingerprint":FP,"class":"computer","pairing_id":pairing,"machine_id":B,
                "key_record":{"keys":{"fleet_record_ed25519":{"pub":hex}}}
            }]}),
        )
        .unwrap()
    }

    #[test]
    fn sync_hub_value_accepts_262144_bytes_and_refuses_262145() {
        assert!(fits_hub_value(262_144));
        assert!(!fits_hub_value(262_145));
    }

    #[tokio::test]
    async fn sync_transport_checks_both_keys_and_listing_before_writing_or_reading() {
        let dir = TestTempDir::new(format!("hub-sync-{}", std::process::id()));
        let a_signer = signing_pem(31);
        let b_signer = signing_pem(32);
        let a = vault(&dir, "a.db", &a_signer);
        let b = vault(&dir, "b.db", &b_signer);
        let a_public = a.ensure_sync_key().unwrap();
        let b_public = b.ensure_sync_key().unwrap();
        let b_fleet = fleet_public(&b_signer);
        let listed = roster(true, "pair");
        let (bindings_tx, bindings) = watch::channel(Some(binding(&listed, "pair", &b_fleet)));
        let (pairings_tx, pairings) = watch::channel(Some(listed));
        let stand_in = StandIn::new();
        let hub = stand_in.client(A);
        let remote = stand_in.client(B);
        let a_peer = VerifiedPeer::verify(
            &HubBinding {
                member_id: format!("fed-computer:{A}"),
                box_id: A.into(),
                pairing_id: "pair".into(),
                vault_transfer_x25519: None,
                fleet_record_ed25519: Some(fleet_public(&a_signer)),
            },
            &HubEntry {
                key: format!("{A}.key"),
                value: sign_key(A, &a_public, &a_signer).unwrap(),
                revision: 1,
                operation: HubOperation::Put,
            },
        )
        .unwrap();
        let b_key = format!("{B}.key");
        let incoming = format!("{B}.{A}");
        let payload = |generation: HubGeneration| {
            a_peer
                .seal_for(
                    B,
                    &b_public.key_id(),
                    generation,
                    &serde_json::to_vec(
                        &json!({"kind":"list","generation":generation,"items":[],"notes":[],
                "for_you":{"floor":"0","held":[],"deleted":[],"notes_done":[],"regressed":[]}}),
                    )
                    .unwrap(),
                    &b_signer,
                )
                .unwrap()
        };
        put(&remote, &b_key, &sign_key(B, &b_public, &a_signer).unwrap())
            .await
            .unwrap();
        put(&remote, &incoming, &payload(HubGeneration::FIRST))
            .await
            .unwrap();
        let mut worker = Worker {
            store: Arc::clone(&a),
            hub: Arc::new(hub),
            views: Views { bindings, pairings },
            keys: Arc::default(),
            progress: Progress::default(),
        };
        let floor = || {
            serde_json::to_value(
                a.sync_feedback_for(FP, &fleet_stream_key(&b_fleet))
                    .unwrap(),
            )
            .unwrap()["floor"]
                .clone()
        };
        worker.reconcile().await.unwrap();
        assert!(stand_in.entry(SYNC_BUCKET, OUTGOING).unwrap().is_none());
        assert_eq!(floor(), "0");

        put(&remote, &b_key, &sign_key(B, &b_public, &b_signer).unwrap())
            .await
            .unwrap();
        let sql = rusqlite::Connection::open(dir.join("a.db/store.db")).unwrap();
        sql.execute_batch(
            "CREATE TRIGGER stop_sync_delivery BEFORE UPDATE OF delivered_generation ON sync_peers
                           BEGIN SELECT RAISE(ABORT, 'fixture delivery failure'); END;",
        )
        .unwrap();
        assert!(worker.reconcile().await.is_err());
        assert_eq!(
            floor(),
            "0",
            "receipt must wait for successful delivery bookkeeping"
        );
        let sent = stand_in
            .entry(SYNC_BUCKET, OUTGOING)
            .unwrap()
            .unwrap()
            .revision;
        sql.execute_batch("DROP TRIGGER stop_sync_delivery")
            .unwrap();
        worker.reconcile().await.unwrap();
        assert_eq!(floor(), "1");
        let first = stand_in
            .entry(SYNC_BUCKET, OUTGOING)
            .unwrap()
            .unwrap()
            .revision;
        assert_eq!(
            first, sent,
            "persisting delivery does not repeat the hub write"
        );
        worker.reconcile().await.unwrap();
        assert_eq!(
            stand_in
                .entry(SYNC_BUCKET, OUTGOING)
                .unwrap()
                .unwrap()
                .revision,
            first
        );

        let unlisted = roster(false, "pair");
        pairings_tx.send_replace(Some(Arc::clone(&unlisted)));
        bindings_tx.send_replace(Some(binding(&unlisted, "pair", &b_fleet)));
        put(&remote, &incoming, &payload(HubGeneration::new(2).unwrap()))
            .await
            .unwrap();
        worker.reconcile().await.unwrap();
        assert_eq!(floor(), "1");
        let ended = stand_in.entry(SYNC_BUCKET, OUTGOING).unwrap().unwrap();
        assert!(ended.revision > first);
        assert!(a_peer
            .open(&b, B, &b_public.key_id(), &ended)
            .unwrap()
            .restore_feedback(&b)
            .unwrap()
            .is_none());

        let relisted = roster(true, "new-pair");
        pairings_tx.send_replace(Some(Arc::clone(&relisted)));
        bindings_tx.send_replace(Some(binding(&relisted, "new-pair", &b_fleet)));
        worker.reconcile().await.unwrap();
        assert_eq!(floor(), "2");
        let resumed = stand_in.entry(SYNC_BUCKET, OUTGOING).unwrap().unwrap();
        assert!(resumed.revision > ended.revision);
        assert!(a_peer
            .open(&b, B, &b_public.key_id(), &resumed)
            .unwrap()
            .restore_feedback(&b)
            .unwrap()
            .is_some());

        a.create(
            "opaque:oversized",
            &VaultRecord::new_static(CredentialKind::Opaque, "fixture", vec![b'x'; 155_000], None),
        )
        .unwrap();
        worker.reconcile().await.unwrap();
        assert_eq!(
            stand_in
                .entry(SYNC_BUCKET, OUTGOING)
                .unwrap()
                .unwrap()
                .revision,
            resumed.revision,
            "a plaintext that fits does not permit an oversized sealed envelope"
        );
        assert!(sql
            .query_row(
                "SELECT active FROM sync_conditions WHERE reason = 'list_too_large'",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap());

        sql.execute_batch(
            "UPDATE sync_state SET recovery_id = 'pending';
                           INSERT INTO settings (name, value, updated_at_ms)
                           VALUES ('federation.login_sharing', 'false', 0);",
        )
        .unwrap();
        worker.reconcile().await.unwrap();
        assert_eq!(
            stand_in
                .entry(SYNC_BUCKET, OUTGOING)
                .unwrap()
                .unwrap()
                .revision,
            resumed.revision,
            "pausing before the startup check must not overwrite outgoing restore evidence"
        );
        sql.execute_batch("UPDATE sync_state SET recovery_id = NULL")
            .unwrap();
        worker.reconcile().await.unwrap();
        let paused = stand_in.entry(SYNC_BUCKET, OUTGOING).unwrap().unwrap();
        assert!(paused.revision > resumed.revision);
        assert!(a_peer
            .open(&b, B, &b_public.key_id(), &paused)
            .unwrap()
            .restore_feedback(&b)
            .unwrap()
            .is_none());
    }
}
