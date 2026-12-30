use std::{collections::BTreeMap, sync::Arc};

use cortexkit_bus_client::ConnectionState;
use credentials_core::{recovery_transfer::Endpoint, store::EncryptedStore};
use tokio::{sync::watch, time::Instant};

use crate::federation::{
    hub_binding::HubBindings,
    hub_recovery_key::{FleetRecovery, RecoveryStatus},
    OutboundClient,
};

use super::{EvidenceError, PeerEvidence, Side, State};

#[derive(Default)]
pub(super) struct Publications {
    binding: Option<Arc<Binding>>,
    snapshot: Option<Snapshot>,
}

#[derive(PartialEq, Eq)]
struct Binding {
    own_box: String,
    own_fingerprint: String,
    joined: HubBindings,
    versions: BTreeMap<String, u64>,
}

impl Binding {
    fn observed(state: &State) -> Option<Self> {
        let own_box = state.box_id.as_ref()?;
        let paired = state.paired.as_ref()?;
        let keys = state.peers.as_ref()?;
        let joined = HubBindings::join(own_box, paired, keys)?;
        let announced = crate::callosum_fleet::bound_record_keys(keys)?;
        let versions = joined
            .bindings()
            .filter_map(|binding| {
                let fp = binding.member_id.strip_prefix("fed-computer:")?;
                let &(version, public) = announced.get(fp)?;
                (fp != paired.own_fingerprint && binding.fleet_record_ed25519 == Some(public))
                    .then(|| (binding.box_id.clone(), version))
            })
            .collect();
        Some(Self {
            own_box: own_box.clone(),
            own_fingerprint: paired.own_fingerprint.clone(),
            joined,
            versions,
        })
    }
}

struct Snapshot {
    binding: Arc<Binding>,
    generation: ConnectionGeneration,
    // Missing rows are unknown; a present row with a null ID is verified empty.
    rows: BTreeMap<String, Option<String>>,
    status: RecoveryStatus,
}

#[derive(Clone)]
struct ConnectionGeneration {
    connection: watch::Receiver<u64>,
    state: Option<watch::Receiver<ConnectionState>>,
}

impl ConnectionGeneration {
    fn is_current(&self) -> bool {
        matches!(self.connection.has_changed(), Ok(false))
            && self.state.as_ref().is_none_or(|state| {
                matches!(state.has_changed(), Ok(false))
                    && matches!(*state.borrow(), ConnectionState::Connected)
            })
    }
}

/// Pins the existing collector's verification to one trust and connection generation.
pub(crate) struct PublicationWatch<'a> {
    evidence: &'a PeerEvidence,
    own_box: &'a str,
    binding: Option<Arc<Binding>>,
    generation: ConnectionGeneration,
}

impl PublicationWatch<'_> {
    pub(crate) async fn changed(&self, joined: Option<&HubBindings>) {
        loop {
            let notified = self.evidence.publication_changed.notified();
            let changed = {
                let state = self.evidence.lock();
                if let Some(binding) = &self.binding {
                    !state
                        .publications
                        .binding
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(binding, active))
                } else {
                    state.pairings_committed
                        && state.publications.binding.as_ref().is_some_and(|active| {
                            self.own_box == active.own_box && joined == Some(&active.joined)
                        })
                }
            };
            if changed {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn publish(
        &self,
        verified: &BTreeMap<String, Option<String>>,
        status: RecoveryStatus,
    ) {
        let Some(binding) = &self.binding else { return };
        let mut state = self.evidence.lock();
        let publications = &mut state.publications;
        if self.generation.is_current()
            && publications
                .binding
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, binding))
        {
            publications.snapshot = Some(Snapshot {
                binding: Arc::clone(binding),
                generation: self.generation.clone(),
                rows: verified
                    .iter()
                    .filter(|(box_id, _)| binding.versions.contains_key(*box_id))
                    .map(|(box_id, id)| (box_id.clone(), id.clone()))
                    .collect(),
                status,
            });
        }
    }

    pub(crate) fn clear(&self) {
        self.evidence.lock().publications.snapshot = None;
    }
}

impl Drop for PublicationWatch<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

impl PeerEvidence {
    pub(super) fn observe_publication_bindings(&self, state: &mut State) {
        let binding = Binding::observed(state);
        if state.publications.binding.as_deref() != binding.as_ref() {
            state.publications.binding = binding.map(Arc::new);
            state.publications.snapshot = None;
            self.publication_changed.notify_one();
        }
    }

    pub(super) fn lose_publication_bindings(&self, state: &mut State) {
        if state.publications.binding.take().is_some() {
            state.publications.snapshot = None;
            self.publication_changed.notify_one();
        }
    }

    pub(crate) fn publication_watch<'a>(
        &'a self,
        own_box: &'a str,
        joined: Option<&HubBindings>,
        connection: watch::Receiver<u64>,
        state: Option<watch::Receiver<ConnectionState>>,
    ) -> PublicationWatch<'a> {
        let evidence = self.lock();
        let binding = evidence
            .publications
            .binding
            .as_ref()
            .filter(|binding| {
                evidence.pairings_committed
                    && own_box == binding.own_box
                    && joined == Some(&binding.joined)
            })
            .cloned();
        PublicationWatch {
            evidence: self,
            own_box,
            binding,
            generation: ConnectionGeneration { connection, state },
        }
    }

    #[cfg(test)]
    pub(crate) fn published_keys_for_test(&self) -> Option<BTreeMap<String, Option<String>>> {
        self.lock()
            .publications
            .snapshot
            .as_ref()
            .filter(|s| s.generation.is_current())
            .map(|s| s.rows.clone())
    }
}

#[derive(serde::Serialize)]
pub(crate) struct PassiveOffer {
    pub(crate) sender: Endpoint,
    pub(crate) receiver: Endpoint,
    pub(crate) recovery_key_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OffersReason {
    ComputerRemoved,
    NoComputer,
    Unusable,
    NoKey,
    Unknown,
}

pub(crate) struct PassiveOffers {
    pub(crate) offers: Vec<PassiveOffer>,
    pub(crate) offers_reason: Option<OffersReason>,
    pub(crate) known: bool,
    pub(crate) conflict: bool,
}

impl PassiveOffers {
    fn empty(reason: OffersReason, (_, conflict, known): RecoveryStatus) -> Self {
        Self {
            offers: Vec::new(),
            offers_reason: Some(reason),
            known,
            conflict,
        }
    }

    pub(super) fn from_read(
        state: &State,
        names: Result<(), EvidenceError>,
        status: RecoveryStatus,
    ) -> Self {
        if state.own_removed() {
            return Self::empty(OffersReason::ComputerRemoved, status);
        }
        if !matches!(names, Ok(()) | Err(EvidenceError::Ineligible)) {
            return Self::empty(OffersReason::Unknown, status);
        }
        if state
            .paired
            .as_ref()
            .is_some_and(|paired| paired.computers.is_empty() && paired.unrecognised.is_empty())
        {
            return Self::empty(OffersReason::NoComputer, status);
        }
        let Some(snapshot) = state
            .publications
            .snapshot
            .as_ref()
            .filter(|s| s.generation.is_current())
        else {
            return Self::empty(OffersReason::Unknown, status);
        };
        let (id, conflict, known) = &snapshot.status;
        // The candidate map is ordered by the sender's full member ID.
        let offers: Vec<_> = state
            .candidates
            .values()
            .filter_map(|candidate| {
                let machine = &candidate.peer().machine_id;
                let published = snapshot.binding.joined.by_box(machine)?;
                if published.member_id != candidate.peer().computer
                    || published.pairing_id != candidate.material.pairing
                    || snapshot.binding.versions.get(machine)
                        != Some(&candidate.material.peer_key_version)
                {
                    return None;
                }
                let recovery_key_id = snapshot.rows.get(machine)?.clone()?;
                Some(PassiveOffer {
                    sender: candidate.peer().clone(),
                    receiver: candidate.own().clone(),
                    recovery_key_id,
                })
            })
            .collect();
        let offers_reason = if !offers.is_empty() {
            None
        } else if id.is_some() || *conflict {
            Some(OffersReason::Unusable)
        } else if *known {
            Some(OffersReason::NoKey)
        } else {
            Some(OffersReason::Unknown)
        };
        Self {
            offers,
            offers_reason,
            known: *known,
            conflict: *conflict,
        }
    }
}

impl PeerEvidence {
    /// Read-only hints using this computer's names. A verified row does not
    /// establish that the other vault belongs to our current fleet.
    pub(crate) async fn passive_offers(
        &self,
        store: Arc<EncryptedStore>,
        client: Option<&OutboundClient>,
        fleet: &FleetRecovery,
        deadline: Instant,
    ) -> PassiveOffers {
        let Some(client) = client else {
            let reason = match crate::blocking_task(move || store.removed_from_account()).await {
                Ok(Ok(true)) => OffersReason::ComputerRemoved,
                _ => OffersReason::Unknown,
            };
            return PassiveOffers::empty(reason, fleet.status_with_known());
        };
        self.read_current(store, client, Side::Receiver, deadline, |state, names| {
            Ok(PassiveOffers::from_read(
                state,
                names,
                fleet.status_with_known(),
            ))
        })
        .await
        .unwrap_or_else(|error| {
            let reason = match error {
                EvidenceError::ComputerRemoved => OffersReason::ComputerRemoved,
                _ => OffersReason::Unknown,
            };
            PassiveOffers::empty(reason, fleet.status_with_known())
        })
    }
}
