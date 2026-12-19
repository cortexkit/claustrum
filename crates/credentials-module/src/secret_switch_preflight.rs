//! The readiness checks `ck auth secrets switch` runs before it inventories, prepares
//! or commits anything.
//!
//! Every run first reads this vault's mode. A vault that has already switched reports
//! the switch complete with its catch-up state and goes no further. Otherwise the
//! checks run in a fixed order and the first one that fails names its refusal:
//!
//! 1. the secret-home role (an unusable role refuses before anything else);
//! 2. on a vault that does not hold the legacy permissions, the holder must report
//!    `fleet` in the key entry sync status last verified for it;
//! 3. the bot permission switch has run on this vault;
//! 4. this vault's applied `secrets_sync` is true (never `login_sharing`);
//! 5. this vault's Approvals declares every capability the fleet cards need;
//! 6. Connected Devices reports `fleet_records: true` for every paired computer,
//!    this one included;
//! 7. each paired vault has applied everything this vault delivered to it, nothing
//!    is waiting to be published to it, and it has no active sync condition or
//!    unresolved same-name conflict;
//! 8. the operator has confirmed each installed app reader the vault cannot observe.
//!
//! A source that is unavailable, or older than [`MAX_SOURCE_AGE_MS`], fails its check.
//! Gathering and checking only read: a refused run withdraws nothing, files nothing,
//! runs no store step and changes neither the mode nor the `secret.home` reply.
//!
//! The report also lists each other paired vault's mode. A vault cannot read another
//! vault's `secret.home`, so the mode is the one each paired vault states in its signed
//! sync key entry, as sync status recorded it when the entry verified. A vault with no
//! single bound stream, an entry that states no mode, or a sync status older than
//! [`MAX_SOURCE_AGE_MS`] reads as unknown.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use credentials_core::{
    federation::is_lower_hex_16_bytes,
    store::{
        fleet_records::SecretCatchUpStatus, EncryptedStore, SecretHomeRole, SecretSwitchLocalState,
        SyncStatus,
    },
    sync_seal::SecretsMode,
};
use serde_json::{json, Value};

use crate::federation::{
    self,
    sync_status::{wall_ms, OutgoingObservations},
    Lookup, OutboundClient,
};

/// A readiness source older than this, in milliseconds, fails its check.
pub(crate) const MAX_SOURCE_AGE_MS: i64 = 5 * 60 * 1000;

/// What this vault's Approvals must declare before any fleet secret card is filed,
/// in the order a refusal names the first one missing.
pub(crate) const REQUIRED_APPROVALS_CAPABILITIES: [&str; 5] = [
    "flow-install-grants/v1",
    "grant-card-alternatives/v1",
    "grant-card-batch/v1",
    "secret-use-envelope/v1",
    "secret-use-statement-fleet/v1",
];

/// The installed app readers the vault cannot observe. The command lists each one and
/// the operator confirms it by its id; a missing confirmation refuses the run.
pub const READERS: [(&str, &str); 7] = [
    (
        "cingulate-grant-0.4.0",
        "Approvals and the apps read cingulate-grant 0.4.0 records",
    ),
    (
        "secret-vocabulary-v1",
        "the apps read the secret-vocabulary-v1 actions",
    ),
    (
        "automations-flow-install-grants",
        "Automations sends client_features [\"flow-install-grants\"]",
    ),
    (
        "phone-consent-key-signing",
        "the phone signs fleet use and local-program statements with its Connected Devices key",
    ),
    (
        "desktop-consent-key-signing",
        "Desktop signs paired computers' fleet use and local-program statements with its Connected Devices key",
    ),
    (
        "phone-secret-home-mode",
        "the phone reads secret.home's mode and fleet deletes",
    ),
    (
        "desktop-secret-home-mode",
        "Desktop reads secret.home's mode and fleet deletes",
    ),
];

const PAIRED_DEVICES_READ: &str = "callosum.paired_devices_read";

/// A value read from a source at `observed_at_ms` (wall clock).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Observed<T> {
    pub(crate) value: T,
    pub(crate) observed_at_ms: i64,
}

/// What `callosum.paired_devices_read` says about the computers' fleet delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PairedComputers {
    /// This vault's member id, derived from the reply's `self` key.
    pub(crate) self_member: String,
    /// The reply's `self.fleet_records`.
    pub(crate) self_fleet_records: bool,
    /// Each paired computer's device fingerprint and its `fleet_records`.
    pub(crate) computers: BTreeMap<String, bool>,
}

/// Everything the checks decide on, read before any check runs.
pub(crate) struct Readiness<'a> {
    pub(crate) now_ms: i64,
    /// This vault's own state, read at `now_ms`; `None` when the read failed.
    pub(crate) local: Option<SecretSwitchLocalState>,
    /// The capabilities this vault's Approvals declares in `catalog.list`.
    pub(crate) approvals_capabilities: Option<Observed<BTreeSet<String>>>,
    pub(crate) devices: Option<Observed<PairedComputers>>,
    pub(crate) sync: Option<Observed<SyncStatus>>,
    /// The sync writer's latest per-stream view of what is left to publish.
    pub(crate) outgoing: &'a OutgoingObservations,
    /// The reader ids the operator confirmed.
    pub(crate) confirmed_readers: BTreeSet<String>,
}

/// How another paired vault reports itself in its verified sync key entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerModeState {
    /// The entry states `secrets_mode: "fleet"`.
    Fleet,
    /// The entry states `secrets_mode: "forwarded"`.
    Forwarded,
    /// No current verified entry, or one that states no mode.
    Unknown,
}

impl PeerModeState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Fleet => "fleet",
            Self::Forwarded => "forwarded",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeerMode {
    pub(crate) member_id: String,
    pub(crate) mode: PeerModeState,
}

/// Why the switch may not go on. Each names the code the command reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// This vault's state, its secret-home role or its bot permission mode could not
    /// be read.
    StoreError,
    RemoteSetupIncomplete,
    /// The holder, `home_member`, has not reported `fleet`.
    HomeNotSwitched {
        home_member: String,
    },
    BotSwitchNotRun,
    SecretsSyncDisabled,
    /// The first required capability this vault's Approvals does not declare. When the
    /// catalog cannot be read, none is known, so it names the first one.
    ApprovalsCapabilityMissing {
        capability: &'static str,
    },
    /// The computer whose fleet delivery is not ready, by member id; `None` when
    /// Connected Devices could not be read.
    FleetDeliveryNotReady {
        computer: Option<String>,
    },
    /// The paired vault, by member id, whose sync with this vault is not current.
    SyncNotLive {
        computer: String,
    },
    /// The reader ids the operator has not confirmed, in [`READERS`] order.
    ReadersUnconfirmed {
        readers: Vec<&'static str>,
    },
}

impl Refusal {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::StoreError => "store_error",
            Self::RemoteSetupIncomplete => "remote_setup_incomplete",
            Self::HomeNotSwitched { .. } => "home_not_switched",
            Self::BotSwitchNotRun => "bot_switch_not_run",
            Self::SecretsSyncDisabled => "secrets_sync_disabled",
            Self::ApprovalsCapabilityMissing { .. } => "approvals_capability_missing",
            Self::FleetDeliveryNotReady { .. } => "fleet_delivery_not_ready",
            Self::SyncNotLive { .. } => "sync_not_live",
            Self::ReadersUnconfirmed { .. } => "readers_unconfirmed",
        }
    }
}

/// The outcome of one preflight. Every variant carries the other paired vaults' modes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Preflight {
    /// This vault has already switched; nothing more runs.
    Complete {
        catch_up: SecretCatchUpStatus,
        peers: Vec<PeerMode>,
    },
    /// Every readiness check passed. `holder` is true on the vault holding the legacy
    /// permissions (a single or home vault).
    Ready { holder: bool, peers: Vec<PeerMode> },
    Refused {
        refusal: Refusal,
        peers: Vec<PeerMode>,
    },
}

impl Readiness<'_> {
    fn fresh<'v, T>(&self, source: Option<&'v Observed<T>>) -> Option<&'v T> {
        source
            .filter(|seen| self.fresh_at(seen.observed_at_ms))
            .map(|seen| &seen.value)
    }

    /// A time from the future is as untrustworthy as a stale one.
    fn fresh_at(&self, observed_at_ms: i64) -> bool {
        observed_at_ms <= self.now_ms && self.now_ms - observed_at_ms <= MAX_SOURCE_AGE_MS
    }

    /// The mode the key entry of paired vault `member_id` states, as a current sync
    /// status recorded it.
    fn peer_mode(&self, member_id: &str) -> PeerModeState {
        let Some(fingerprint) =
            member_id.strip_prefix(credentials_core::federation::MEMBER_ID_PREFIX)
        else {
            return PeerModeState::Unknown;
        };
        match self
            .fresh(self.sync.as_ref())
            .and_then(|sync| sync.peer_secrets_modes().remove(fingerprint).flatten())
        {
            Some(SecretsMode::Fleet) => PeerModeState::Fleet,
            Some(SecretsMode::Forwarded) => PeerModeState::Forwarded,
            None => PeerModeState::Unknown,
        }
    }

    /// One entry per other paired vault: the computers Connected Devices last listed,
    /// whatever its age, plus every vault sync status lists as bound.
    fn peer_modes(&self) -> Vec<PeerMode> {
        let mut members = BTreeSet::new();
        if let Some(devices) = &self.devices {
            members.extend(devices.value.computers.keys().map(|fp| member_id(fp)));
        }
        if let Some(sync) = &self.sync {
            members.extend(
                sync.value
                    .peer_secrets_modes()
                    .keys()
                    .map(|fp| member_id(fp)),
            );
        }
        members
            .into_iter()
            .map(|member_id| PeerMode {
                mode: self.peer_mode(&member_id),
                member_id,
            })
            .collect()
    }

    fn first_refusal(&self, local: &SecretSwitchLocalState) -> Result<bool, Refusal> {
        let home_member = match &local.role {
            SecretHomeRole::Single | SecretHomeRole::Home { .. } => None,
            SecretHomeRole::Remote { home_member } => Some(home_member),
            SecretHomeRole::RemoteSetupIncomplete { .. } => {
                return Err(Refusal::RemoteSetupIncomplete)
            }
            SecretHomeRole::StoreError => return Err(Refusal::StoreError),
        };
        if let Some(home_member) = home_member {
            if self.peer_mode(home_member) != PeerModeState::Fleet {
                return Err(Refusal::HomeNotSwitched {
                    home_member: home_member.clone(),
                });
            }
        }
        match local.bot_switch_run {
            Some(true) => {}
            Some(false) => return Err(Refusal::BotSwitchNotRun),
            None => return Err(Refusal::StoreError),
        }
        if !local.secrets_sync {
            return Err(Refusal::SecretsSyncDisabled);
        }
        let declared = self.fresh(self.approvals_capabilities.as_ref());
        if let Some(capability) = REQUIRED_APPROVALS_CAPABILITIES
            .into_iter()
            .find(|capability| !declared.is_some_and(|set| set.contains(*capability)))
        {
            return Err(Refusal::ApprovalsCapabilityMissing { capability });
        }
        let Some(devices) = self.fresh(self.devices.as_ref()) else {
            return Err(Refusal::FleetDeliveryNotReady { computer: None });
        };
        if !devices.self_fleet_records {
            return Err(Refusal::FleetDeliveryNotReady {
                computer: Some(devices.self_member.clone()),
            });
        }
        if let Some((fingerprint, _)) = devices.computers.iter().find(|(_, ready)| !**ready) {
            return Err(Refusal::FleetDeliveryNotReady {
                computer: Some(member_id(fingerprint)),
            });
        }
        if let Some(fingerprint) = devices
            .computers
            .keys()
            .find(|fingerprint| !self.sync_live(fingerprint))
        {
            return Err(Refusal::SyncNotLive {
                computer: member_id(fingerprint),
            });
        }
        let unconfirmed: Vec<&'static str> = READERS
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| !self.confirmed_readers.contains(*id))
            .collect();
        if !unconfirmed.is_empty() {
            return Err(Refusal::ReadersUnconfirmed {
                readers: unconfirmed,
            });
        }
        Ok(home_member.is_none())
    }

    /// Whether paired vault `fingerprint` has applied everything this vault delivered
    /// to it, with nothing new waiting to be published and nothing unresolved.
    fn sync_live(&self, fingerprint: &str) -> bool {
        let Some(sync) = self.fresh(self.sync.as_ref()) else {
            return false;
        };
        let rows: Vec<_> = sync
            .peers
            .iter()
            .filter(|peer| peer.fingerprint == fingerprint)
            .collect();
        // Conditions and conflicts on an older stream of the same computer count too.
        if rows
            .iter()
            .any(|peer| !peer.conditions.is_empty() || peer.duplicates > 0)
        {
            return false;
        }
        let mut bound = rows.iter().filter(|peer| peer.bound == Some(true));
        let (Some(current), None) = (bound.next(), bound.next()) else {
            return false;
        };
        let generation = |value: &Option<String>| value.as_deref()?.parse::<u64>().ok();
        let (Some(delivered), Some(applied)) = (
            generation(&current.last_delivered),
            generation(&current.retained_for_you_floor),
        ) else {
            return false;
        };
        applied >= delivered
            && self
                .outgoing
                .get(fingerprint, &current.stream_key)
                .is_some_and(|seen| {
                    self.fresh_at(seen.observed_at_ms) && seen.matches_delivered == Some(true)
                })
    }
}

/// Run the checks over sources already read. Pure: it reads nothing and writes nothing.
pub(crate) fn check(readiness: &Readiness<'_>) -> Preflight {
    let peers = readiness.peer_modes();
    let Some(local) = &readiness.local else {
        return Preflight::Refused {
            refusal: Refusal::StoreError,
            peers,
        };
    };
    if local.catch_up != SecretCatchUpStatus::Forwarded {
        return Preflight::Complete {
            catch_up: local.catch_up,
            peers,
        };
    }
    match readiness.first_refusal(local) {
        Ok(holder) => Preflight::Ready { holder, peers },
        Err(refusal) => Preflight::Refused { refusal, peers },
    }
}

fn member_id(fingerprint: &str) -> String {
    format!(
        "{}{fingerprint}",
        credentials_core::federation::MEMBER_ID_PREFIX
    )
}

/// The capabilities Approvals (`cingulate`) declares in a `catalog.list` reply.
pub(crate) fn approvals_capabilities(catalog: &Value) -> Option<BTreeSet<String>> {
    let modules = catalog.get("modules")?.as_array()?;
    Some(
        modules
            .iter()
            .filter(|entry| entry["module_id"] == "cingulate")
            .filter_map(|entry| entry["capabilities"]["provides"].as_array())
            .flatten()
            .filter_map(|capability| capability.as_str().map(str::to_owned))
            .collect(),
    )
}

/// Read the computers' fleet delivery from a `callosum.paired_devices_read` reply.
/// `None` for a reply this build cannot read, which fails the check like no reply.
pub(crate) fn decode_paired_computers(body: &Value) -> Option<PairedComputers> {
    let Lookup::Found(self_member) = federation::decode_self_member(body) else {
        return None;
    };
    let mut computers = BTreeMap::new();
    for row in body.get("devices")?.as_array()? {
        let fingerprint = row.get("fingerprint")?.as_str()?;
        if !is_lower_hex_16_bytes(fingerprint) {
            return None;
        }
        if row.get("class")?.as_str()? == "computer"
            && computers
                .insert(
                    fingerprint.to_owned(),
                    row.get("fleet_records") == Some(&json!(true)),
                )
                .is_some()
        {
            return None;
        }
    }
    Some(PairedComputers {
        self_member,
        self_fleet_records: body["self"].get("fleet_records") == Some(&json!(true)),
        computers,
    })
}

/// What the caller supplies to [`gather`].
pub(crate) struct Inputs<'a> {
    pub(crate) store: Arc<EncryptedStore>,
    pub(crate) outbound: Option<&'a OutboundClient>,
    pub(crate) outgoing: &'a OutgoingObservations,
    pub(crate) confirmed_readers: BTreeSet<String>,
    /// The time each outbound read may take.
    pub(crate) budget: Duration,
}

/// Read every source once. Only reads: no store write and no filing.
pub(crate) async fn gather(inputs: Inputs<'_>) -> Readiness<'_> {
    let store = Arc::clone(&inputs.store);
    let local = tokio::task::spawn_blocking(move || {
        let local = store.secret_switch_local_state().ok();
        let sync = store.sync_status().ok();
        (local, sync)
    })
    .await
    .ok();
    let (local, sync) = local.unwrap_or_default();
    let read_at = wall_ms();
    let catalog = match inputs.outbound {
        Some(outbound) => outbound
            .control_request(&json!({"op":"catalog.list"}), inputs.budget)
            .await
            .ok(),
        None => None,
    };
    let approvals_capabilities = catalog
        .as_ref()
        .and_then(approvals_capabilities)
        .map(|value| Observed {
            value,
            observed_at_ms: wall_ms(),
        });
    let devices = federation::callosum_lookup(
        inputs.outbound,
        PAIRED_DEVICES_READ,
        tokio::time::Instant::now() + inputs.budget,
    )
    .await
    .ok()
    .as_ref()
    .and_then(decode_paired_computers)
    .map(|value| Observed {
        value,
        observed_at_ms: wall_ms(),
    });
    Readiness {
        now_ms: wall_ms(),
        local,
        approvals_capabilities,
        devices,
        sync: sync.map(|value| Observed {
            value,
            observed_at_ms: read_at,
        }),
        outgoing: inputs.outgoing,
        confirmed_readers: inputs.confirmed_readers,
    }
}

#[cfg(test)]
#[path = "secret_switch_preflight_tests.rs"]
mod tests;
