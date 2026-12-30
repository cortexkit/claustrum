//! Transfer-specific evidence. A local candidate alone does not establish a peer's fleet.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, OnceLock, Weak},
};

use credentials_core::{
    federation::is_lower_hex_16_bytes,
    recovery_transfer::{distinct_computers, DecodedMutation, Endpoint, MutationAction, Offer},
    signing::key_id_for_public,
    store::EncryptedStore,
};
use ring::digest::{digest, SHA256};
use serde_json::Value;
use tokio::time::Instant;

use crate::federation::{
    hub_binding::{transfer_local_facts, HubBinding, HubBindings},
    ingress::{callosum_lookup, decode_removed_from_account},
    sharing::{decode_snapshot, VaultSharingSnapshot},
    OutboundClient,
};

pub(crate) mod approval_pass;
mod approvals;
mod clock;
pub(crate) mod desktop_sign;
mod giving;
pub(crate) mod local;
#[cfg(test)]
pub(crate) use giving::approval_replay;
pub(crate) mod peer;
mod publications;
pub(crate) mod receiving;
mod receiving_peer;
mod roster;
#[cfg(test)]
mod tests;

#[cfg(all(test, unix))]
pub(crate) use peer::tests::local_start::desktop_reply_samples::locked_sample_replies;

use approvals::PhoneProofs;
use publications::Publications;
use roster::{Computer, Roster};

type PhoneProofFence = Arc<Mutex<PhoneProofObservation>>;

#[derive(Default)]
struct PhoneProofObservation {
    current: Option<PhoneProofs>,
    revision: Arc<()>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EvidenceError {
    /// A read or watch did not supply current evidence. This does not prove absence.
    Unavailable,
    /// The receiving vault could not read its own facts; trying another giver will not help.
    LocalStore,
    Ineligible,
    KeyUnavailable,
    ComputerRemoved,
    Changed,
    ReplyInvalid,
}

#[derive(Clone, Copy)]
pub(crate) enum Side {
    Giver,
    #[allow(
        dead_code,
        reason = "the receiving route does not use peer evidence yet"
    )]
    Receiver,
}

impl Side {
    fn removed(self) -> EvidenceError {
        match self {
            Self::Giver => EvidenceError::KeyUnavailable,
            Self::Receiver => EvidenceError::ComputerRemoved,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct LocalFacts {
    pub(crate) generation: u64,
    pub(crate) member: String,
    pub(crate) fleet: String,
    pub(crate) public_key_id: String,
    pub(crate) removed: bool,
    pub(crate) recovery_key_id: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
struct Material {
    own: Computer,
    peer: Computer,
    pairing: String,
    local: LocalFacts,
    peer_public: [u8; 32],
    peer_key_version: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    generation: u64,
    material: Material,
}

impl Candidate {
    pub(crate) fn own(&self) -> &Endpoint {
        &self.material.own.endpoint
    }
    pub(crate) fn peer(&self) -> &Endpoint {
        &self.material.peer.endpoint
    }
    pub(crate) fn fleet(&self) -> &str {
        &self.material.local.fleet
    }
    pub(crate) fn peer_public(&self) -> &[u8; 32] {
        &self.material.peer_public
    }

    fn check_local(&self, store: &EncryptedStore) -> Result<(), EvidenceError> {
        let current = store
            .recovery_transfer_generation()
            .map_err(|_| EvidenceError::Unavailable)?;
        if store.is_fenced_out() || current != self.material.local.generation {
            return Err(EvidenceError::Changed);
        }
        Ok(())
    }

    fn local_generation(&self) -> u64 {
        self.material.local.generation
    }

    #[allow(dead_code, reason = "local receiving routes are not registered yet")]
    pub(crate) fn check_offer(
        &self,
        offer: &Offer,
        expected_key: &str,
    ) -> Result<(), EvidenceError> {
        let matches = |offered: &Endpoint, local: &Endpoint| {
            offered.is_valid()
                && offered.computer == local.computer
                && offered.machine_id == local.machine_id
        };
        if offer.fleet_id != self.fleet()
            || offer.recovery_key_id != expected_key
            || !distinct_computers(&offer.sender, &offer.receiver)
            || offer.sender.name == offer.receiver.name
            || !matches(&offer.sender, self.peer())
            || !matches(&offer.receiver, self.own())
        {
            return Err(EvidenceError::ReplyInvalid);
        }
        Ok(())
    }

    pub(crate) fn check_start(
        &self,
        authenticated_receiver: &str,
        process: &str,
        mutation: &DecodedMutation,
    ) -> Result<(), EvidenceError> {
        self.check_mutation_identity(authenticated_receiver, mutation)?;
        let body = mutation.body();
        if body.action != MutationAction::Start {
            return Err(EvidenceError::Ineligible);
        }
        if body.process_id != process
            || body.sender_binding_sha256 != self.binding_digest(process, &body.recovery_key_id)?
        {
            return Err(EvidenceError::Changed);
        }
        self.check_mutation_names(mutation)
    }

    fn check_mutation_identity(
        &self,
        authenticated_receiver: &str,
        mutation: &DecodedMutation,
    ) -> Result<(), EvidenceError> {
        let body = mutation.body();
        let same_identity = |signed: &Endpoint, current: &Endpoint| {
            signed.computer == current.computer && signed.machine_id == current.machine_id
        };
        if authenticated_receiver != self.peer().computer
            || body.fleet_id != self.fleet()
            || !same_identity(&body.sender, self.own())
            || !same_identity(&body.receiver, self.peer())
            || body.sender.name == body.receiver.name
            || mutation.verify(self.peer_public()).is_err()
        {
            return Err(EvidenceError::Ineligible);
        }
        Ok(())
    }

    fn check_mutation_names(&self, mutation: &DecodedMutation) -> Result<(), EvidenceError> {
        let body = mutation.body();
        if &body.sender != self.own()
            || &body.receiver != self.peer()
            || body.sender_key_id != self.material.local.public_key_id
        {
            return Err(EvidenceError::Ineligible);
        }
        Ok(())
    }

    pub(crate) fn binding_digest(
        &self,
        process: &str,
        selected_key: &str,
    ) -> Result<String, EvidenceError> {
        if !is_lower_hex_16_bytes(process)
            || !is_lower_hex_16_bytes(selected_key)
            || self.material.local.recovery_key_id.as_deref() != Some(selected_key)
        {
            return Err(EvidenceError::KeyUnavailable);
        }
        // All keys are ASCII and all values are strings, so sorting the keys
        // suffices for the JSON Canonicalization Scheme. Use decimal text to
        // keep the full counter, including values too large for JSON numbers.
        let generation = self.generation.to_string();
        let receiver_key = key_id_for_public(self.peer_public());
        let fields = BTreeMap::from([
            ("counter", generation.as_str()),
            ("fleet_id", self.fleet()),
            ("pairing_id", self.material.pairing.as_str()),
            ("process_id", process),
            ("receiver_computer", self.peer().computer.as_str()),
            ("receiver_key_id", receiver_key.as_str()),
            ("receiver_machine_id", self.peer().machine_id.as_str()),
            ("receiver_raw_name", self.material.peer.raw_name.as_str()),
            ("recovery_key_id", selected_key),
            ("sender_computer", self.own().computer.as_str()),
            ("sender_key_id", self.material.local.public_key_id.as_str()),
            ("sender_machine_id", self.own().machine_id.as_str()),
            ("sender_raw_name", self.material.own.raw_name.as_str()),
        ]);
        let bytes = serde_json::to_vec(&fields).map_err(|_| EvidenceError::Unavailable)?;
        Ok(digest(&SHA256, &bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }
}

#[derive(Default)]
pub(crate) struct PeerEvidence {
    state: Mutex<State>,
    pub(super) reads: tokio::sync::Mutex<()>,
    publication_changed: tokio::sync::Notify,
    giving: OnceLock<Option<Arc<giving::GivingService>>>,
    receiving: OnceLock<Option<Arc<receiving::ReceivingService>>>,
    peer_refreshes: peer::Refreshes,
    transfer_key: Mutex<Option<Arc<desktop_sign::TransferKey>>>,
    #[cfg(test)]
    pub(crate) desktop_sign_gate: Mutex<Option<desktop_sign::TestGate>>,
    #[cfg(test)]
    peer_fence_gate: Mutex<Option<(peer::FencePoint, desktop_sign::TestGate)>>,
}

#[derive(Default)]
struct State {
    box_id: Option<String>,
    watch_revision: Arc<()>,
    phone_proofs: Weak<Mutex<PhoneProofObservation>>,
    paired: Option<Arc<VaultSharingSnapshot>>,
    pairings_committed: bool,
    paired_mark: Option<bool>,
    read_removed: bool,
    peers: Option<Arc<Value>>,
    names: Option<Roster>,
    local: Option<LocalFacts>,
    generation: u64,
    exhausted: bool,
    candidates: BTreeMap<String, Candidate>,
    publications: Publications,
}

impl State {
    fn observe_phone_proofs(&self, body: Option<&Value>) -> Option<Arc<()>> {
        // The watch has no phone work to do unless a transfer is checking signers.
        let active = self.phone_proofs.upgrade()?;
        let mut observed = active.lock().ok()?;
        let fresh = body.and_then(PhoneProofs::read);
        if observed.current != fresh {
            observed.current = fresh;
            observed.revision = Arc::new(());
        }
        Some(observed.revision.clone())
    }

    fn own_removed(&self) -> bool {
        self.read_removed
            || self.paired_mark == Some(true)
            || self.local.as_ref().is_some_and(|local| local.removed)
    }

    fn material(
        &self,
        own_box: &str,
        pairings: &VaultSharingSnapshot,
        binding: &HubBinding,
        keys: &BTreeMap<&str, (u64, [u8; 32])>,
    ) -> Option<Material> {
        let names = self.names.as_ref()?;
        let local = self.local.as_ref()?;
        let own_fp = &pairings.own_fingerprint;
        let peer_fp = binding.member_id.strip_prefix("fed-computer:")?;
        if peer_fp == own_fp
            || binding.box_id == own_box
            || local.member.strip_prefix("fed-computer:") != Some(own_fp)
            || !is_lower_hex_16_bytes(&local.fleet)
            || local.public_key_id.is_empty()
            || self.own_removed()
            || self.paired_mark.is_none()
            || pairings
                .tombstones
                .iter()
                .any(|t| t.member_id == binding.member_id)
            || !pairings
                .members
                .iter()
                .any(|m| m.member_id == binding.member_id && m.pairing_id == binding.pairing_id)
        {
            return None;
        }
        let own = names.computer(own_fp, own_box, true).ok()?;
        let peer = names.computer(peer_fp, &binding.box_id, false).ok()?;
        let &(version, public) = keys.get(peer_fp)?;
        if binding.fleet_record_ed25519 != Some(public) {
            return None;
        }
        Some(Material {
            own,
            peer,
            pairing: binding.pairing_id.clone(),
            local: local.clone(),
            peer_public: public,
            peer_key_version: version,
        })
    }

    fn observe(&mut self) {
        let mut next = BTreeMap::new();
        let mut generation = self.generation;
        if let (true, Some(own_box), Some(pairings), Some(peers)) = (
            !self.exhausted && self.names.is_some() && self.local.is_some(),
            &self.box_id,
            &self.paired,
            &self.peers,
        ) {
            if let (Some(join), Some(keys)) = (
                HubBindings::join(own_box, pairings, peers),
                crate::callosum_fleet::bound_record_keys(peers),
            ) {
                for binding in join.bindings() {
                    let Some(material) = self.material(own_box, pairings, binding, &keys) else {
                        continue;
                    };
                    let existing = self
                        .candidates
                        .get(&binding.member_id)
                        .filter(|c| c.material == material);
                    let revision = if let Some(existing) = existing {
                        existing.generation
                    } else if let Some(n) = generation.checked_add(1) {
                        generation = n;
                        n
                    } else {
                        self.exhausted = true;
                        next.clear();
                        break;
                    };
                    next.insert(
                        binding.member_id.clone(),
                        Candidate {
                            generation: revision,
                            material,
                        },
                    );
                }
            }
        }
        self.replace_candidates(generation, next);
    }

    fn replace_candidates(&mut self, generation: u64, next: BTreeMap<String, Candidate>) {
        // A disappearing candidate counts as a change too. Keep only the
        // process-wide sequence, not a tombstone for every fingerprint seen.
        let retired = self
            .candidates
            .keys()
            .filter(|id| !next.contains_key(*id))
            .count();
        if let Some(generation) = generation.checked_add(retired as u64) {
            self.generation = generation;
            self.candidates = next;
        } else {
            self.exhausted = true;
            self.candidates.clear();
        }
    }
}

impl PeerEvidence {
    pub(crate) fn giving(&self) -> Option<Arc<giving::GivingService>> {
        self.giving
            .get_or_init(|| giving::GivingService::new().ok().map(Arc::new))
            .clone()
    }

    pub(crate) fn receiving(&self) -> Option<Arc<receiving::ReceivingService>> {
        // Share the boot ID with the giver role of this same daemon process.
        self.receiving
            .get_or_init(|| {
                let id = self.giving()?.boot_id()?;
                Some(Arc::new(receiving::ReceivingService::new(id)))
            })
            .clone()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn set_box(&self, own_box: &str) {
        let mut state = self.lock();
        state.watch_revision = Arc::new(());
        state.box_id = Some(own_box.into());
        state.observe();
        self.observe_publication_bindings(&mut state);
    }

    /// Record the change at receipt, but don't use it as committed sharing evidence.
    pub(crate) fn pairing_observed(
        &self,
        paired: Option<VaultSharingSnapshot>,
        removed: Option<bool>,
    ) {
        self.pairing_body_observed(paired, removed, None);
    }

    pub(crate) fn pairing_body_observed(
        &self,
        paired: Option<VaultSharingSnapshot>,
        removed: Option<bool>,
        raw: Option<&Value>,
    ) {
        let mut state = self.lock();
        let _ = state.observe_phone_proofs(raw.filter(|_| paired.is_some() && removed.is_some()));
        state.watch_revision = Arc::new(());
        state.pairings_committed = false;
        state.paired = paired.map(Arc::new);
        state.paired_mark = removed;
        state.observe();
        self.observe_publication_bindings(&mut state);
    }

    pub(crate) fn pairing_committed(&self) {
        let mut state = self.lock();
        if !state.pairings_committed {
            state.pairings_committed = true;
            self.publication_changed.notify_one();
        }
    }

    pub(crate) fn peers_observed(&self, peers: Option<Arc<Value>>) {
        let mut state = self.lock();
        state.watch_revision = Arc::new(());
        state.peers = peers;
        state.observe();
        self.observe_publication_bindings(&mut state);
    }

    fn names_observed(&self, names: Option<Roster>) {
        let mut state = self.lock();
        state.names = names;
        state.observe();
    }

    fn local_observed(&self, local: Option<LocalFacts>) {
        let mut state = self.lock();
        state.local = local;
        state.observe();
    }

    fn candidate(state: &State, side: Side, member: &str) -> Result<Candidate, EvidenceError> {
        if state.own_removed() {
            return Err(side.removed());
        }
        if !state.pairings_committed
            || state.paired_mark.is_none()
            || state.peers.is_none()
            || state.names.is_none()
            || state.local.is_none()
            || state.box_id.is_none()
        {
            return Err(EvidenceError::Unavailable);
        }
        state
            .candidates
            .get(member)
            .cloned()
            .ok_or(EvidenceError::Ineligible)
    }
}

// Each read is consumed at its own completion, not after the other replies.
// A read can retire watch evidence but cannot establish committed sharing.
impl PeerEvidence {
    fn check_pairing_read(&self, body: Option<Value>) -> bool {
        self.check_pairing_read_at(body, None).is_some()
    }

    fn phone_proof_fence(&self) -> (PhoneProofFence, Arc<()>) {
        let mut state = self.lock();
        let active = state.phone_proofs.upgrade().unwrap_or_else(|| {
            let active = Arc::new(Mutex::new(PhoneProofObservation::default()));
            state.phone_proofs = Arc::downgrade(&active);
            active
        });
        (active, state.watch_revision.clone())
    }

    fn check_pairing_read_at(
        &self,
        body: Option<Value>,
        revision: Option<&Arc<()>>,
    ) -> Option<Option<Arc<()>>> {
        let fresh = body.as_ref().and_then(|body| {
            if body.get("code").is_some() || body.get("error").is_some() {
                return None;
            }
            Some((decode_snapshot(body)?, decode_removed_from_account(body)?))
        });
        let mut state = self.lock();
        if revision.is_some_and(|revision| !Arc::ptr_eq(revision, &state.watch_revision)) {
            return None;
        }
        if let Some((_, removed)) = &fresh {
            state.read_removed = *removed;
        }
        let same =
            state
                .paired
                .as_ref()
                .zip(fresh.as_ref())
                .is_some_and(|(watched, (read, mark))| {
                    let mut watched_computers = watched.computers.clone();
                    let mut read_computers = read.computers.clone();
                    watched_computers.sort_unstable();
                    read_computers.sort_unstable();
                    let mut watched_unrecognised = watched.unrecognised.clone();
                    let mut read_unrecognised = read.unrecognised.clone();
                    watched_unrecognised.sort_unstable();
                    read_unrecognised.sort_unstable();
                    watched.own_fingerprint == read.own_fingerprint
                        && watched_computers == read_computers
                        && watched_unrecognised == read_unrecognised
                        && watched.members.len() == read.members.len()
                        && watched.members.iter().all(|member| {
                            read.members.iter().any(|r| {
                                member.member_id == r.member_id && member.pairing_id == r.pairing_id
                            })
                        })
                        && watched.tombstones.len() == read.tombstones.len()
                        && watched
                            .tombstones
                            .iter()
                            .all(|t| read.tombstones.contains(t))
                        && state.paired_mark == Some(*mark)
                });
        if !same {
            self.lose_publication_bindings(&mut state);
            let generation = state.generation;
            state.replace_candidates(generation, BTreeMap::new());
        }
        let phone_revision = state.observe_phone_proofs(body.as_ref().filter(|_| same));
        (same && state.pairings_committed).then_some(phone_revision)
    }

    fn check_keys_read(&self, body: Option<Value>) -> bool {
        let mut state = self.lock();
        let same = (|| {
            let fresh = body.as_ref()?;
            let watched = state.peers.as_ref()?;
            let own = state.box_id.as_ref()?;
            let paired = state.paired.as_deref()?;
            Some(
                crate::callosum_fleet::bound_record_keys(fresh)?
                    == crate::callosum_fleet::bound_record_keys(watched)?
                    && HubBindings::join(own, paired, fresh)?
                        == HubBindings::join(own, paired, watched)?,
            )
        })() == Some(true);
        if !same {
            self.lose_publication_bindings(&mut state);
            let generation = state.generation;
            state.replace_candidates(generation, BTreeMap::new());
        }
        same
    }

    fn live(state: &State, client: &OutboundClient) -> bool {
        state
            .peers
            .as_ref()
            .zip(client.watched_peer_keys().as_ref())
            .is_some_and(|(ours, active)| Arc::ptr_eq(ours, active))
    }

    /// Fetch current roster evidence within the caller's existing deadline. A
    /// candidate is a local view; a signed start or authenticated offer must
    /// separately prove the other vault's identity and fleet.
    pub(crate) async fn refresh(
        &self,
        store: Arc<EncryptedStore>,
        client: &OutboundClient,
        side: Side,
        member: &str,
        deadline: Instant,
    ) -> Result<Candidate, EvidenceError> {
        self.read_current(store, client, side, deadline, |state, names| {
            names?;
            Self::candidate(state, side, member)
        })
        .await
    }

    async fn read_current<T>(
        &self,
        store: Arc<EncryptedStore>,
        client: &OutboundClient,
        side: Side,
        deadline: Instant,
        finish: impl FnOnce(&State, Result<(), EvidenceError>) -> Result<T, EvidenceError>,
    ) -> Result<T, EvidenceError> {
        let _read = tokio::time::timeout_at(deadline, self.reads.lock())
            .await
            .map_err(|_| EvidenceError::Unavailable)?;
        // A timed-out call may evict the cached route without ending its watch.
        // Open a route if needed, recording changes the read observes but requiring
        // a new set of reads under one stable opening before admitting anything.
        if client.route_opening("callosum").is_none() {
            let warm = callosum_lookup(Some(client), "callosum.paired_devices_read", deadline)
                .await
                .ok();
            self.check_pairing_read(warm);
        }
        let opening = client.route_opening("callosum");
        let revision = Arc::clone(&self.lock().watch_revision);
        let names = async {
            let reply = callosum_lookup(Some(client), "callosum.computers_read", deadline)
                .await
                .map_err(|_| EvidenceError::Unavailable)
                .and_then(|reply| Roster::decode(&reply));
            let result = reply.as_ref().map(|_| ()).map_err(|e| *e);
            self.names_observed(reply.ok());
            result
        };
        let paired = async {
            self.check_pairing_read(
                callosum_lookup(Some(client), "callosum.paired_devices_read", deadline)
                    .await
                    .ok(),
            )
        };
        let keys = async {
            self.check_keys_read(
                callosum_lookup(Some(client), "callosum.peer_keys_read", deadline)
                    .await
                    .ok(),
            )
        };
        let (names, paired, keys) = if opening.is_some() {
            tokio::join!(names, paired, keys)
        } else {
            (Err(EvidenceError::Unavailable), false, false)
        };
        let local = tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || transfer_local_facts(&store)),
        )
        .await;
        let local = match local {
            Ok(Ok(Ok(facts))) => Some(facts),
            Ok(_) if matches!(side, Side::Receiver) => {
                self.local_observed(None);
                return Err(EvidenceError::LocalStore);
            }
            _ => None,
        };
        self.local_observed(local);
        let mut state = self.lock();
        if state.own_removed() {
            return Err(side.removed());
        }
        if !paired
            || !keys
            || state.local.is_none()
            || !Arc::ptr_eq(&revision, &state.watch_revision)
            || Instant::now() >= deadline
            || client.route_opening("callosum") != opening
            || !Self::live(&state, client)
        {
            return Err(EvidenceError::Unavailable);
        }
        self.observe_publication_bindings(&mut state);
        finish(&state, names)
    }

    /// Run on the blocking thread under the recovery-change lock, before staging
    /// the change. Never hold the watch mutex while waiting for the local store.
    pub(crate) fn check_current(
        &self,
        store: &EncryptedStore,
        client: &OutboundClient,
        side: Side,
        frozen: &Candidate,
    ) -> Result<(), EvidenceError> {
        if let Err(error) = frozen.check_local(store) {
            if error == EvidenceError::Changed && store.removed_from_account().unwrap_or(false) {
                return Err(side.removed());
            }
            return Err(error);
        }
        self.check_observed_current(client, side, frozen)
    }

    fn check_observed_current(
        &self,
        client: &OutboundClient,
        side: Side,
        frozen: &Candidate,
    ) -> Result<(), EvidenceError> {
        let state = self.lock();
        match Self::candidate(&state, side, &frozen.peer().computer) {
            Ok(current) if &current == frozen && Self::live(&state, client) => Ok(()),
            Err(error @ (EvidenceError::ComputerRemoved | EvidenceError::KeyUnavailable)) => {
                Err(error)
            }
            _ => Err(EvidenceError::Changed),
        }
    }
}
