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
//! 6. Agent Foundational Toolkit, and Browser and Computer Use where it is installed, declare that they
//!    can wait for a card the vault files itself. In `fleet` mode the vault answers a
//!    first use with a short `approval_required`; a module that reads only the longer
//!    answer of `forwarded` mode would fail every first use of a saved key;
//! 7. at least one app of this person looks at cards, and every one that does shows the
//!    vault's new cards, as Approvals reports. Approvals hides such a card from an app that
//!    can't, so the person would never see the card of a first use;
//! 8. Connected Devices can be read, and has delivered to this vault in the current
//!    fleet, so the answered card can arrive. Another computer is not checked here: a
//!    record waits for it, and it runs this same check before its own switch;
//! 9. this vault has a list from each paired vault and has delivered its own to it, nothing
//!    is waiting to be published to it, and it has no active sync condition or
//!    unresolved same-name conflict;
//! 10. the operator has confirmed each installed app reader the vault cannot observe.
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

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use credentials_core::display_name::validate_display_name;
use credentials_core::{
    federation::is_lower_hex_16_bytes,
    store::{
        fleet_records::SecretCatchUpStatus, EncryptedStore, SecretHomeRole, SecretSwitchLocalState,
        SyncStatus,
    },
    sync_seal::SecretsMode,
};
use serde_json::{json, Value};
use tokio::time::Instant;

use crate::federation::{
    self, management_surface,
    sync_status::{wall_ms, OutgoingObservations},
    Lookup, OutboundClient, RouteCall,
};

/// A readiness source older than this, in milliseconds, fails its check.
pub(crate) const MAX_SOURCE_AGE_MS: i64 = 5 * 60 * 1000;

/// What this vault's Approvals must declare before any fleet secret card is filed,
/// in the order a refusal names the first one missing.
pub(crate) const REQUIRED_APPROVALS_CAPABILITIES: [&str; 6] = [
    "flow-install-grants/v1",
    "grant-card-alternatives/v1",
    "grant-card-batch/v1",
    "secret-use-envelope/v1",
    "secret-use-statement-fleet/v1",
    APP_FEATURES_CAPABILITY,
];

/// Approvals answers `consent.app_features`.
const APP_FEATURES_CAPABILITY: &str = "consent-app-features/v1";

/// What an app must read to show and answer a card that the vault files for a first use: a
/// grant card for a secret, with alternatives and a signed local choice.
pub(crate) const CARD_FEATURES: [&str; 4] = [
    "grant-card",
    "grant-card-secrets",
    "grant-card-alternatives",
    "secret-use-envelope",
];

/// What a module that sends secret calls for a Fonso must declare before the switch: it
/// reads the `approval_required` of `fleet` mode and waits for the vault's own card.
pub(crate) const REQUIRED_SENDER_CAPABILITY: &str = "secret-use-fleet/v1";

/// A module that sends secret calls for a Fonso: `aft` is Agent Foundational Toolkit, `cerebellum` is
/// Browser and Computer Use.
struct Sender {
    module_id: &'static str,
    /// Whether the switch waits when the module is not installed. Without Agent Foundational Toolkit no
    /// Fonso can use a saved key, so a catalog without it is one that is not ready yet.
    /// Many computers have no Browser and Computer Use.
    always: bool,
}

/// In the order a refusal names the first one missing.
const SENDERS: [Sender; 2] = [
    Sender {
        module_id: "aft",
        always: true,
    },
    Sender {
        module_id: "cerebellum",
        always: false,
    },
];

pub use claustrum_outbound::switch_readers::READERS;

/// The binding key of the vault's route to Approvals, which its cards are filed on too.
pub(crate) const APPROVALS_ROUTE: &str = "cingulate-access";

const PAIRED_DEVICES_READ: &str = "callosum.paired_devices_read";

/// A value read from a source at `observed_at_ms` (wall clock).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Observed<T> {
    pub(crate) value: T,
    pub(crate) observed_at_ms: i64,
}

/// The computers `callosum.paired_devices_read` lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PairedComputers {
    /// This vault's member id, derived from the reply's `self` key.
    pub(crate) self_member: String,
    /// The other paired computers' device fingerprints.
    pub(crate) computers: BTreeSet<String>,
}

/// Whether the apps that look at this person's cards show the vault's new ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Apps {
    Ready,
    /// No app has looked at cards lately.
    NotSeen,
    /// The first app that lacks a feature, and the first one of [`CARD_FEATURES`] it lacks.
    Lacks {
        kind: &'static str,
        feature: &'static str,
        /// The device's name, if Approvals knows it.
        name: Option<String>,
    },
}

/// Everything the checks decide on, read before any check runs.
pub(crate) struct Readiness<'a> {
    pub(crate) now_ms: i64,
    /// This vault's own state, read at `now_ms`; `None` when the read failed.
    pub(crate) local: Option<SecretSwitchLocalState>,
    /// The capabilities this vault's Approvals declares in `catalog.list`.
    pub(crate) approvals_capabilities: Option<Observed<BTreeSet<String>>>,
    /// The module [`unready_sender`] names in the same reply; `None` when the catalog
    /// could not be read.
    pub(crate) unready_sender: Option<Observed<Option<&'static str>>>,
    /// What Approvals answers about the person's apps; `None` when it was not asked, did
    /// not answer or gave an answer this build cannot read.
    pub(crate) apps: Option<Observed<Apps>>,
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
    SecretsSyncDisabled,
    /// The first required capability this vault's Approvals does not declare. When the
    /// catalog cannot be read, none is known, so it names the first one.
    ApprovalsCapabilityMissing {
        capability: &'static str,
    },
    /// The first module that sends secret calls for a Fonso and does not declare
    /// [`REQUIRED_SENDER_CAPABILITY`]. When the catalog cannot be read, none is known to,
    /// so it names the first one.
    SenderCapabilityMissing {
        module: &'static str,
    },
    /// Approvals did not say whether the person's apps show the vault's new cards.
    AppsUnreadable,
    /// No app of this person has looked at cards lately.
    AppsNotSeen,
    /// An app of this person lacks a feature the vault's new cards need.
    AppsFeatureMissing {
        kind: &'static str,
        feature: &'static str,
        name: Option<String>,
    },
    /// This computer's member id when no fleet record route has reached this vault yet;
    /// `None` when Connected Devices could not be read.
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
            Self::SecretsSyncDisabled => "secrets_sync_disabled",
            Self::ApprovalsCapabilityMissing { .. } => "approvals_capability_missing",
            Self::SenderCapabilityMissing { .. } => "sender_capability_missing",
            Self::AppsUnreadable => "apps_unreadable",
            Self::AppsNotSeen => "apps_not_seen",
            Self::AppsFeatureMissing { .. } => "apps_feature_missing",
            Self::FleetDeliveryNotReady { .. } => "fleet_delivery_not_ready",
            Self::SyncNotLive { .. } => "sync_not_live",
            Self::ReadersUnconfirmed { .. } => "readers_unconfirmed",
        }
    }

    /// `transient` for what may pass without anybody updating anything.
    pub(crate) fn class(&self) -> &'static str {
        match self {
            Self::AppsUnreadable | Self::AppsNotSeen => "transient",
            _ => "permanent",
        }
    }

    /// What the refusal names, as `key=value` pairs. A computer is not among them: the
    /// route names it as the remedy member. A device's name isn't either, because the log
    /// shows this text.
    pub(crate) fn detail(&self) -> Option<String> {
        match self {
            Self::ApprovalsCapabilityMissing { capability } => {
                Some(format!("capability={capability}"))
            }
            Self::SenderCapabilityMissing { module } => Some(format!(
                "module={module} capability={REQUIRED_SENDER_CAPABILITY}"
            )),
            Self::AppsFeatureMissing { kind, feature, .. } => {
                Some(format!("kind={kind} feature={feature}"))
            }
            Self::ReadersUnconfirmed { readers } => Some(format!("readers={}", readers.join(","))),
            Self::StoreError
            | Self::RemoteSetupIncomplete
            | Self::HomeNotSwitched { .. }
            | Self::SecretsSyncDisabled
            | Self::AppsUnreadable
            | Self::AppsNotSeen
            | Self::FleetDeliveryNotReady { .. }
            | Self::SyncNotLive { .. } => None,
        }
    }
}

/// `code/class` with the detail, without naming a computer.
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.code(), self.class())?;
        match self.detail() {
            Some(detail) => write!(f, ": {detail}"),
            None => Ok(()),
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
            members.extend(devices.value.computers.iter().map(|fp| member_id(fp)));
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
        let unready = self
            .fresh(self.unready_sender.as_ref())
            .copied()
            .unwrap_or(Some(SENDERS[0].module_id));
        if let Some(module) = unready {
            return Err(Refusal::SenderCapabilityMissing { module });
        }
        match self.fresh(self.apps.as_ref()) {
            Some(Apps::Ready) => {}
            Some(Apps::NotSeen) => return Err(Refusal::AppsNotSeen),
            Some(Apps::Lacks {
                kind,
                feature,
                name,
            }) => {
                return Err(Refusal::AppsFeatureMissing {
                    kind,
                    feature,
                    name: name.clone(),
                })
            }
            None => return Err(Refusal::AppsUnreadable),
        }
        let Some(devices) = self.fresh(self.devices.as_ref()) else {
            return Err(Refusal::FleetDeliveryNotReady { computer: None });
        };
        if !local.fleet_records_arrive {
            return Err(Refusal::FleetDeliveryNotReady {
                computer: Some(devices.self_member.clone()),
            });
        }
        if let Some(fingerprint) = devices
            .computers
            .iter()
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

    /// Whether the two lists of this vault and paired vault `fingerprint` have met, with
    /// nothing new waiting to be published and nothing unresolved.
    ///
    /// A computer that this vault never had a list or a key from doesn't count. It can be off for good,
    /// and if it comes back, it is like one that joins after the switch.
    ///
    /// It doesn't ask whether the peer has confirmed this vault's newest list. A vault never
    /// writes a list only to confirm one, so when both have gone quiet, the newest list of
    /// one of them, or of both, stays unconfirmed for good.
    fn sync_live(&self, fingerprint: &str) -> bool {
        let Some(sync) = self.fresh(self.sync.as_ref()) else {
            return false;
        };
        let rows: Vec<_> = sync
            .peers
            .iter()
            .filter(|peer| peer.fingerprint == fingerprint)
            .collect();
        if rows.iter().all(|peer| peer.never_heard_from()) {
            return true;
        }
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
        current.last_delivered.is_some()
            && current.retained_for_you_floor.is_some()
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
    use crate::supervisor_catalog::{module_id, modules, provides};
    Some(
        modules(catalog)?
            .iter()
            .filter(|entry| module_id(entry) == Some("cingulate"))
            .filter_map(provides)
            .flatten()
            .filter_map(|capability| capability.as_str().map(str::to_owned))
            .collect(),
    )
}

/// Read a `consent.app_features` reply: `{"apps":[{"kind","lacks":[…],"name"?}]}`, one entry for
/// each app that looked at cards in the last 30 days, with the features asked about that it
/// lacks. `None` for a reply this build cannot read. An app of a kind it does not know is
/// still an app the person may answer with, so it counts.
pub(crate) fn decode_apps(body: &Value) -> Option<Apps> {
    let mut found = Apps::NotSeen;
    for app in body.get("apps")?.as_array()? {
        let lacks = app
            .get("lacks")?
            .as_array()?
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()?;
        if lacks.is_empty() {
            if found == Apps::NotSeen {
                found = Apps::Ready;
            }
            continue;
        }
        let feature = CARD_FEATURES
            .into_iter()
            .find(|feature| lacks.contains(feature))?;
        if !matches!(found, Apps::Lacks { .. }) {
            found = Apps::Lacks {
                kind: match app.get("kind").and_then(Value::as_str) {
                    Some("desktop") => "desktop",
                    Some("phone") => "phone",
                    Some("other_computer") => "other_computer",
                    _ => "unknown",
                },
                feature,
                name: app
                    .get("name")
                    .and_then(Value::as_str)
                    // One that can't be shown is left out, and the text says "a phone".
                    .and_then(|name| validate_display_name(name).ok()),
            };
        }
    }
    Some(found)
}

/// Ask Approvals about the person's apps, on the route the vault files its cards on.
async fn read_apps(outbound: &OutboundClient, budget: Duration) -> Option<Apps> {
    let reply = outbound
        .call(
            APPROVALS_ROUTE,
            RouteCall {
                target: management_surface("cingulate"),
                prelude: None,
                request: json!({
                    "method": "consent.app_features",
                    "params": {"features": CARD_FEATURES},
                }),
            },
            budget,
        )
        .await
        .ok()?;
    decode_apps(&reply)
}

/// The first module in a `catalog.list` reply that sends secret calls for a Fonso and does
/// not declare [`REQUIRED_SENDER_CAPABILITY`].
///
/// The supervisor lists every installed module, also one that is stopped, disabled or
/// failed. Such a module counts by what it declared when it last ran, because it sends
/// again as soon as it is started. One that never declared anything does not have the
/// capability. While `catalog_complete` is false the list may leave out an installed
/// module, so a module that is not in it does not count as absent.
pub(crate) fn unready_sender(catalog: &Value) -> Option<&'static str> {
    use crate::supervisor_catalog::{module_id, modules, provides};
    let modules = modules(catalog).unwrap_or_default();
    let may_leave_out = catalog.get("catalog_complete") == Some(&Value::Bool(false));
    SENDERS
        .iter()
        .find(|sender| {
            match modules
                .iter()
                .find(|entry| module_id(entry) == Some(sender.module_id))
            {
                Some(entry) => !provides(entry).is_some_and(|declared| {
                    declared.iter().any(|one| one == REQUIRED_SENDER_CAPABILITY)
                }),
                None => sender.always || may_leave_out,
            }
        })
        .map(|sender| sender.module_id)
}

/// Read the paired computers from a `callosum.paired_devices_read` reply.
/// `None` for a reply this build cannot read, which fails the check like no reply.
pub(crate) fn decode_paired_computers(body: &Value) -> Option<PairedComputers> {
    let Lookup::Found(self_member) = federation::decode_self_member(body) else {
        return None;
    };
    let mut computers = BTreeSet::new();
    for row in body.get("devices")?.as_array()? {
        let fingerprint = row.get("fingerprint")?.as_str()?;
        if !is_lower_hex_16_bytes(fingerprint) {
            return None;
        }
        if row.get("class")?.as_str()? == "computer" && !computers.insert(fingerprint.to_owned()) {
            return None;
        }
    }
    Some(PairedComputers {
        self_member,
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
    /// When all outbound reads together must have ended, for a caller somebody waits for.
    pub(crate) deadline: Option<Instant>,
}

impl<'a> Inputs<'a> {
    /// The client and the time for the next read, or `None` when there is nobody to ask or
    /// no time left to ask in.
    fn next_read(&self) -> Option<(&'a OutboundClient, Duration)> {
        let left = self.deadline.map_or(self.budget, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .min(self.budget)
        });
        self.outbound.filter(|_| !left.is_zero()).zip(Some(left))
    }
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
    let catalog = match inputs.next_read() {
        Some((outbound, budget)) => outbound
            .control_request(&json!({"op":"catalog.list"}), budget)
            .await
            .ok(),
        None => None,
    };
    crate::secret_ports::note_catalog(&inputs.store, catalog.as_ref());
    let approvals_capabilities = catalog
        .as_ref()
        .and_then(approvals_capabilities)
        .map(|value| Observed {
            value,
            observed_at_ms: wall_ms(),
        });
    let unready_sender = catalog.as_ref().map(|catalog| Observed {
        value: unready_sender(catalog),
        observed_at_ms: wall_ms(),
    });
    // Asked only when it can matter: an older Approvals does not know the method.
    let apps = match (inputs.next_read(), &approvals_capabilities) {
        (Some((outbound, budget)), Some(declared))
            if declared.value.contains(APP_FEATURES_CAPABILITY) =>
        {
            read_apps(outbound, budget).await
        }
        _ => None,
    }
    .map(|value| Observed {
        value,
        observed_at_ms: wall_ms(),
    });
    let devices = match inputs.next_read() {
        Some((outbound, budget)) => federation::callosum_lookup(
            Some(outbound),
            PAIRED_DEVICES_READ,
            Instant::now() + budget,
        )
        .await
        .ok(),
        None => None,
    }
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
        unready_sender,
        apps,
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
