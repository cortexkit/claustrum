//! The secrets switch's inventory of this vault's legacy grant rows and its run state.
//!
//! Every vault reads only its own rows; no other vault is asked. A run row in
//! `secret_switch_runs` keeps the baseline the operator reviewed (the role, each qualifying
//! grant and how it maps, and the prepared records), so the commit transaction can refuse
//! when anything it would retire or re-approve changed since.

use std::collections::{BTreeMap, BTreeSet};

use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
use claustrum_providers::catalog::ProviderCatalog;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{
    secrets::{secret_scope, SecretPin},
    FleetRecordTransaction,
};
use crate::agent_secret::{self, FlowIdentity, SecretScope};
use crate::fleet_record_guard::secret_permission::secret_destination;
use crate::store::{
    flow_entries::{valid_token_scope_method, EntryPin, FlowProvider, TOKEN_SCOPE_MAX_ENTRY_BYTES},
    get_sql_uint, sql_i64,
    store_agent_secrets::secret_home_role_conn,
    SecretHomeRole,
};
use crate::CredentialKind;

#[path = "store_secret_switch_automatic.rs"]
pub(crate) mod automatic;
#[path = "store_secret_switch_card.rs"]
pub(crate) mod card;
#[path = "store_secret_switch_commit.rs"]
pub(crate) mod commit;

/// A head that Agents and Projects' `agent.fleet_identity` lists as live. The vault cannot
/// read the registry, so the switch command reads it and passes the heads in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedHead {
    pub agent_id: String,
    pub display_name: String,
}

/// The secret-home role a switch run was prepared under.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchRole {
    Single,
    Home,
    Remote,
}

impl SwitchRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Home => "home",
            Self::Remote => "remote",
        }
    }
}

/// The legacy table a grant row lives in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyTable {
    SecretGrants,
    SecretFlowGrants,
    FlowEntryGrants,
}

/// Whether a qualifying grant goes on this vault's re-approval card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SwitchOutcome {
    /// One prepared record re-approves it. An agent permission carries the head's display
    /// name from the registry, for the card and the command's listing.
    Mapped { display_name: Option<String> },
    /// The command prints it as `permission_unmappable` with its grant id; the commit
    /// retires it with the other rows, and its next use asks anew.
    Unmappable { reason: String },
}

/// One qualifying legacy grant as the switch reviewed it. Every recorded field takes part
/// in the commit's baseline comparison.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchInventoryEntry {
    pub table: LegacyTable,
    pub grant_id: String,
    /// The holder fields as the row stores them.
    pub holder: Value,
    pub subject: Value,
    /// The secret's incarnation, or a saved key's full entry pin.
    pub pin: Value,
    /// Two mappable rows on one binding key are all left off the card.
    pub binding_key: Value,
    /// The destination the vault derives now, when the subject is current.
    pub destination: Option<Value>,
    pub methods: Option<Vec<String>>,
    /// The computer a prepared record names: always this vault.
    pub target: String,
    pub outcome: SwitchOutcome,
}

impl SwitchInventoryEntry {
    pub fn is_mapped(&self) -> bool {
        matches!(self.outcome, SwitchOutcome::Mapped { .. })
    }
}

/// What preparation builds for a mappable grant, read from the row and the current subject
/// in the same transaction.
pub(crate) enum SwitchPlan {
    Agent {
        name: String,
        agent_id: String,
        workers: bool,
        incarnation: String,
        scope: SecretScope,
        covered: Option<String>,
    },
    FlowSecret {
        name: String,
        flow: FlowIdentity,
        incarnation: String,
        scope: SecretScope,
        methods: Option<Vec<String>>,
        covered: Option<String>,
    },
    FlowCredential {
        name: String,
        flow: FlowIdentity,
        pin: EntryPin,
        provider: &'static str,
        host: String,
        path_prefix: String,
        location: String,
        methods: Vec<String>,
    },
}

impl SwitchPlan {
    pub(crate) fn pin(&self) -> SecretPin {
        match self {
            Self::Agent { incarnation, .. } | Self::FlowSecret { incarnation, .. } => {
                SecretPin::Secret(incarnation.clone())
            }
            Self::FlowCredential { pin, .. } => SecretPin::Credential(pin.clone()),
        }
    }
}

pub(crate) struct SwitchItem {
    pub entry: SwitchInventoryEntry,
    pub plan: Option<SwitchPlan>,
}

impl SwitchItem {
    /// Leave the grant off the card for `reason`, dropping what preparation would build.
    pub(crate) fn unmap(&mut self, reason: &str) {
        self.entry.outcome = SwitchOutcome::Unmappable {
            reason: reason.into(),
        };
        self.plan = None;
    }
}

/// A prepared record of a run and the grant it re-approves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BaselineRecord {
    pub table: LegacyTable,
    pub grant_id: String,
    pub record_id: String,
    pub record_digest: String,
    pub deliver_until_ms: i64,
}

/// What the operator reviewed. The heads passed in at preparation are kept so the commit
/// maps the rows again with the same input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SwitchBaseline {
    pub role: SwitchRole,
    pub fleet_id: String,
    pub verified_heads: Vec<VerifiedHead>,
    pub entries: Vec<SwitchInventoryEntry>,
    pub records: Vec<BaselineRecord>,
}

/// Why a switch run refuses. Each refusal changes nothing; a refusal after preparation is
/// followed by [`FleetRecordTransaction::reset_open_secret_switch_runs`] in its own
/// transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretSwitchRefusal {
    /// The vault's mode is already `"fleet"`: the command reports the switch complete.
    AlreadySwitched,
    RemoteSetupIncomplete,
    StoreError,
    /// There are mappable permissions but no current fleet to address records in.
    NoCurrentFleet,
    BatchTooLarge {
        mappable: usize,
    },
    /// The inventory differs from the recorded baseline. `ids` names the grants whose rows,
    /// mapping or prepared records changed; `role_changed` marks a changed role, fleet or
    /// missing run, which names no grant.
    InventoryChanged {
        ids: Vec<String>,
        role_changed: bool,
    },
}

impl SecretSwitchRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::AlreadySwitched => "already_switched",
            Self::RemoteSetupIncomplete => "remote_setup_incomplete",
            Self::StoreError => "store_error",
            Self::NoCurrentFleet => "no_current_fleet",
            Self::BatchTooLarge { .. } => "batch_too_large",
            Self::InventoryChanged { .. } => "inventory_changed",
        }
    }
}

/// The rows the switch commit moves into the retired-row tables: every legacy grant row
/// except connection items (`flow_entry_grants` rows with `connect_ref` set), which stay
/// local and keep serving.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecretSwitchRetireSet {
    pub secret_grants: Vec<String>,
    pub secret_flow_grants: Vec<String>,
    pub flow_entry_grants: Vec<String>,
}

fn because(reason: &str) -> Option<String> {
    Some(reason.to_owned())
}

fn flow_holder_json(flow: &FlowIdentity) -> Value {
    json!({
        "kind": "flow", "flow_id": flow.flow_id, "version": flow.version,
        "code_hash": flow.code_hash, "install_id": flow.install_id,
    })
}

fn parse_methods(raw: Option<&str>) -> Result<Option<Vec<String>>, ()> {
    raw.map(|text| serde_json::from_str::<Vec<String>>(text).map_err(|_| ()))
        .transpose()
}

/// The derived destination of a secret subject and whether it is a site login. A local
/// program never becomes a fleet row.
fn derived(scope: &SecretScope) -> Option<(Value, bool)> {
    let destination = secret_destination(scope).ok()?;
    let site_login = matches!(
        scope,
        SecretScope::SiteLogin { .. } | SecretScope::SiteLoginOrigins { .. }
    );
    Some((serde_json::to_value(destination).ok()?, site_login))
}

impl FleetRecordTransaction<'_, '_> {
    /// The role a switch run prepares under. A remote whose setup is incomplete, or a role
    /// that cannot be read, refuses before anything else is read.
    pub(crate) fn secret_switch_role(&self) -> Result<SwitchRole, SecretSwitchRefusal> {
        match secret_home_role_conn(self.tx) {
            SecretHomeRole::Single => Ok(SwitchRole::Single),
            SecretHomeRole::Home { .. } => Ok(SwitchRole::Home),
            SecretHomeRole::Remote { .. } => Ok(SwitchRole::Remote),
            SecretHomeRole::RemoteSetupIncomplete { .. } => {
                Err(SecretSwitchRefusal::RemoteSetupIncomplete)
            }
            SecretHomeRole::StoreError => Err(SecretSwitchRefusal::StoreError),
        }
    }

    /// Read this vault's qualifying legacy grants and map each one: permanent
    /// `secret_grants` rows, every `secret_flow_grants` row, and saved-key
    /// `flow_entry_grants` rows (`connect_ref` null, `credential_id` set, `replaced = 0`).
    /// `once`, `hour` and `session` rows and connection items are not inventoried. Reads
    /// only; the order is by table, then grant id.
    pub(crate) fn secret_switch_inventory(
        &self,
        catalog: ProviderCatalog<'_>,
        heads: &[VerifiedHead],
        machine: &str,
    ) -> rusqlite::Result<Vec<SwitchItem>> {
        let names: BTreeMap<&str, &str> = heads
            .iter()
            .map(|head| (head.agent_id.as_str(), head.display_name.as_str()))
            .collect();
        let mut items = self.agent_items(&names, machine)?;
        items.extend(self.flow_secret_items(machine)?);
        items.extend(self.flow_credential_items(catalog, machine)?);
        self.unmap_binding_conflicts(&mut items)?;
        Ok(items)
    }

    fn agent_items(
        &self,
        heads: &BTreeMap<&str, &str>,
        machine: &str,
    ) -> rusqlite::Result<Vec<SwitchItem>> {
        type Row = (
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            String,
            bool,
            Option<String>,
            Option<String>,
        );
        let rows: Vec<Row> = self
            .tx
            .prepare(
                "SELECT grant_id, secret_name, incarnation, scope_kind, coverage, agent_id,
                        asking_member_id, local_use IS NOT NULL, settlement_destination, covered
                   FROM secret_grants WHERE duration = 'permanent' ORDER BY grant_id",
            )?
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    crate::store::secret_coverage::covered_column(r, 9)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut items = Vec::with_capacity(rows.len());
        for (
            grant_id,
            name,
            incarnation,
            scope_kind,
            coverage,
            agent_id,
            asking,
            local,
            signed,
            covered,
        ) in rows
        {
            let workers = coverage == "agent_and_workers";
            let current = secret_scope(self.tx, &name)?;
            let mut effective = None;
            if let Some((_, scope)) = current
                .as_ref()
                .filter(|(current, _)| *current == incarnation)
            {
                let reviewed = signed.as_deref().and_then(|raw| {
                    crate::store::secret_coverage::parse_local_destination(scope.kind(), raw)
                });
                if signed.is_none() || reviewed.is_some() {
                    effective = crate::store::secret_coverage::effective_scope(
                        self.tx,
                        &incarnation,
                        scope,
                        reviewed.as_ref(),
                        covered.as_deref(),
                    )?;
                }
            }
            let destination = effective.as_ref().and_then(derived);
            let agent = agent_id.as_deref().filter(|id| !id.is_empty());
            let display_name = agent.and_then(|id| heads.get(id).copied());
            let reason = if !asking.is_empty() {
                because("asked_on_other_computer")
            } else if local {
                because("local_program")
            } else if scope_kind != "head" {
                because("scope_kind_not_head")
            } else if agent.is_none() {
                because("missing_field")
            } else if display_name.is_none() {
                because("agent_not_verified")
            } else {
                subject_reason(current.as_ref(), &incarnation, destination.is_some())
            };
            let plan = match (&reason, agent, effective) {
                (None, Some(agent_id), Some(scope)) => Some(SwitchPlan::Agent {
                    name: name.clone(),
                    agent_id: agent_id.to_owned(),
                    workers,
                    incarnation: incarnation.clone(),
                    scope,
                    covered,
                }),
                _ => None,
            };
            items.push(SwitchItem {
                entry: SwitchInventoryEntry {
                    table: LegacyTable::SecretGrants,
                    grant_id,
                    holder: json!({
                        "kind": "agent", "agent_id": agent_id, "scope_kind": scope_kind,
                        "coverage": coverage, "asking_member_id": asking,
                        "local_program": local, "workers": workers,
                    }),
                    subject: json!({"kind": "secret", "name": name}),
                    pin: json!({"incarnation": incarnation}),
                    binding_key: json!({"agent_id": agent_id, "secret": name}),
                    destination: destination.map(|(destination, _)| destination),
                    methods: None,
                    target: machine.to_owned(),
                    outcome: outcome(reason, display_name),
                },
                plan,
            });
        }
        Ok(items)
    }

    fn flow_secret_items(&self, machine: &str) -> rusqlite::Result<Vec<SwitchItem>> {
        use crate::store::secret_coverage;
        type Row = (
            String,
            String,
            String,
            FlowIdentity,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
        );
        let rows: Vec<Row> = self
            .tx
            .prepare(
                "SELECT grant_id, secret_name, incarnation, flow_id, flow_version, flow_code_hash,
                        flow_install_id, methods, asking_member_id, covered, destination
                   FROM secret_flow_grants ORDER BY grant_id",
            )?
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    FlowIdentity {
                        flow_id: r.get(3)?,
                        version: get_sql_uint(r, 4)?,
                        code_hash: r.get(5)?,
                        install_id: r.get(6)?,
                    },
                    r.get(7)?,
                    r.get(8)?,
                    secret_coverage::covered_column(r, 9)?,
                    r.get(10)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut items = Vec::with_capacity(rows.len());
        for (grant_id, name, incarnation, flow, raw_methods, asking, covered, destination) in rows {
            let methods = parse_methods(raw_methods.as_deref());
            // Automations may use every scope a fleet row can sign; a local program has no
            // derived destination and is left off below.
            let current = secret_scope(self.tx, &name)?;
            let effective = match current
                .as_ref()
                .filter(|(current, _)| *current == incarnation)
            {
                Some((_, scope)) => {
                    let reviewed = destination.as_deref().and_then(|raw| {
                        secret_coverage::parse_local_destination(scope.kind(), raw)
                    });
                    if destination.is_some() && reviewed.is_none() {
                        None
                    } else {
                        secret_coverage::effective_scope(
                            self.tx,
                            &incarnation,
                            scope,
                            reviewed.as_ref(),
                            covered.as_deref(),
                        )?
                    }
                }
                None => None,
            };
            let destination = effective.as_ref().and_then(derived);
            let reason = if !asking.is_empty() {
                because("asked_on_other_computer")
            } else if flow.validate().is_err() {
                because("missing_field")
            } else if let Some(reason) =
                subject_reason(current.as_ref(), &incarnation, destination.is_some())
            {
                Some(reason)
            } else {
                let site_login = destination.as_ref().is_some_and(|(_, site)| *site);
                let valid = match (&methods, site_login) {
                    (Ok(None), true) => true,
                    (Ok(Some(methods)), false) => {
                        agent_secret::sorted_flow_methods(methods).as_ref() == Ok(methods)
                    }
                    _ => false,
                };
                (!valid).then(|| "methods_invalid".to_owned())
            };
            let methods = methods.ok().flatten();
            let plan = match (&reason, effective) {
                (None, Some(scope)) => Some(SwitchPlan::FlowSecret {
                    name: name.clone(),
                    flow: flow.clone(),
                    incarnation: incarnation.clone(),
                    scope,
                    methods: methods.clone(),
                    covered,
                }),
                _ => None,
            };
            let mut holder = flow_holder_json(&flow);
            holder["asking_member_id"] = json!(asking);
            items.push(SwitchItem {
                entry: SwitchInventoryEntry {
                    table: LegacyTable::SecretFlowGrants,
                    grant_id,
                    holder,
                    subject: json!({"kind": "secret", "name": name}),
                    pin: json!({"incarnation": incarnation}),
                    binding_key: json!({"install_id": flow.install_id, "name": name}),
                    destination: destination.map(|(destination, _)| destination),
                    methods,
                    target: machine.to_owned(),
                    outcome: outcome(reason, None),
                },
                plan,
            });
        }
        Ok(items)
    }

    fn flow_credential_items(
        &self,
        catalog: ProviderCatalog<'_>,
        machine: &str,
    ) -> rusqlite::Result<Vec<SwitchItem>> {
        type Row = (
            String,
            String,
            String,
            FlowIdentity,
            EntryPin,
            String,
            String,
            String,
        );
        let rows: Vec<Row> = self
            .tx
            .prepare(
                "SELECT grant_id, provider, name, flow_id, flow_version, flow_code_hash,
                        flow_install_id, credential_id, incarnation, fingerprint,
                        host, path_prefix, methods
                   FROM flow_entry_grants
                  WHERE connect_ref IS NULL AND credential_id IS NOT NULL AND replaced = 0
                  ORDER BY grant_id",
            )?
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    FlowIdentity {
                        flow_id: r.get(3)?,
                        version: get_sql_uint(r, 4)?,
                        code_hash: r.get(5)?,
                        install_id: r.get(6)?,
                    },
                    EntryPin {
                        id: r.get(7)?,
                        incarnation: r.get(8)?,
                        fingerprint: r.get(9)?,
                        replaced: false,
                    },
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut items = Vec::with_capacity(rows.len());
        for (grant_id, provider_key, name, flow, pin, host, path_prefix, raw_methods) in rows {
            let methods = parse_methods(Some(&raw_methods)).ok().flatten();
            let provider = FlowProvider::by_key(catalog, &provider_key);
            let location = provider.and_then(FlowProvider::location);
            let current = match provider {
                Some(provider) => self.current_credential_pin(&pin.id, provider, catalog, true)?,
                None => None,
            };
            let methods_valid = methods.as_ref().is_some_and(|methods| {
                agent_secret::sorted_flow_methods(methods).as_ref() == Ok(methods)
                    && !(path_prefix != "/" && path_prefix.ends_with('/'))
                    && (provider.is_none_or(|p| p.kind != CredentialKind::TokenKey)
                        || methods.iter().all(|m| {
                            valid_token_scope_method(m)
                                && m.len() + 1 + path_prefix.len() <= TOKEN_SCOPE_MAX_ENTRY_BYTES
                        }))
            });
            let reason = if flow.validate().is_err() {
                because("missing_field")
            } else if provider.is_none() {
                because("provider_unknown")
            } else if location.is_none() {
                because("provider_not_flow_usable")
            } else if !provider.is_some_and(|p| p.hosts.contains(&host.as_str())) {
                because("host_not_listed")
            } else if !methods_valid {
                because("methods_invalid")
            } else {
                match &current {
                    None => because("subject_missing"),
                    Some(current) if *current != pin => because("subject_changed"),
                    Some(_) => None,
                }
            };
            let destination = match (&reason, &location) {
                (None, Some(location)) => Some(json!({
                    "kind": "agent_api_key",
                    "use": {"host": host, "path_prefix": path_prefix, "location": location},
                })),
                _ => None,
            };
            let plan = match (&reason, provider, location, &methods) {
                (None, Some(provider), Some(location), Some(methods)) => {
                    Some(SwitchPlan::FlowCredential {
                        name: name.clone(),
                        flow: flow.clone(),
                        pin: pin.clone(),
                        provider: provider.key,
                        host: host.clone(),
                        path_prefix: path_prefix.clone(),
                        location,
                        methods: methods.clone(),
                    })
                }
                _ => None,
            };
            items.push(SwitchItem {
                entry: SwitchInventoryEntry {
                    table: LegacyTable::FlowEntryGrants,
                    grant_id,
                    holder: flow_holder_json(&flow),
                    subject: json!({"kind": "credential", "id": pin.id, "provider": provider_key}),
                    pin: json!({
                        "credential_id": pin.id, "incarnation": pin.incarnation,
                        "fingerprint": BASE64_URL_SAFE_NO_PAD.encode(&pin.fingerprint),
                        "replaced": false,
                    }),
                    binding_key: json!({"install_id": flow.install_id, "name": name}),
                    destination,
                    methods,
                    target: machine.to_owned(),
                    outcome: outcome(reason, None),
                },
                plan,
            });
        }
        Ok(items)
    }

    /// Leave off every otherwise mappable grant that shares its binding key with another one
    /// or with a local connection item. Unmappable rows never become fleet rows, so they hold
    /// no binding key.
    fn unmap_binding_conflicts(&self, items: &mut [SwitchItem]) -> rusqlite::Result<()> {
        let mut held: BTreeMap<String, usize> = self
            .tx
            .prepare(
                "SELECT flow_install_id, name FROM flow_entry_grants WHERE connect_ref IS NOT NULL",
            )?
            .query_map([], |r| {
                let install: String = r.get(0)?;
                let name: String = r.get(1)?;
                Ok(json!({"install_id": install, "name": name}).to_string())
            })?
            .map(|key| key.map(|key| (key, 1)))
            .collect::<rusqlite::Result<_>>()?;
        for item in items.iter().filter(|item| item.entry.is_mapped()) {
            *held.entry(item.entry.binding_key.to_string()).or_default() += 1;
        }
        for item in items.iter_mut() {
            if item.entry.is_mapped() && held[&item.entry.binding_key.to_string()] > 1 {
                item.unmap("binding_conflict");
            }
        }
        Ok(())
    }

    /// The legacy rows a switch commit retires, read in the commit's own transaction.
    pub fn secret_switch_retire_set(&self) -> rusqlite::Result<SecretSwitchRetireSet> {
        let ids = |sql: &str| -> rusqlite::Result<Vec<String>> {
            self.tx.prepare(sql)?.query_map([], |r| r.get(0))?.collect()
        };
        Ok(SecretSwitchRetireSet {
            secret_grants: ids("SELECT grant_id FROM secret_grants ORDER BY grant_id")?,
            secret_flow_grants: ids("SELECT grant_id FROM secret_flow_grants ORDER BY grant_id")?,
            flow_entry_grants: ids(
                "SELECT grant_id FROM flow_entry_grants WHERE connect_ref IS NULL ORDER BY grant_id",
            )?,
        })
    }

    /// Discard every uncommitted run: its prepared records become inactive and cancelled,
    /// so a container signed for one is refused, and its baseline is cleared.
    /// Call it in its own transaction after a refusal once preparation has begun; a rerun
    /// then records a new baseline and prepares fresh records. Returns the discarded run ids.
    pub fn reset_open_secret_switch_runs(&self, now_ms: u64) -> rusqlite::Result<Vec<String>> {
        let runs: Vec<String> = self
            .tx
            .prepare("SELECT run_id FROM secret_switch_runs WHERE committed_at_ms IS NULL")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for run in &runs {
            self.tx.execute(
                "UPDATE secret_prepared_records SET active = 0 WHERE record_id IN
                   (SELECT record_id FROM secret_switch_run_records WHERE run_id = ?1)",
                [run],
            )?;
            self.tx.execute(
                "INSERT OR IGNORE INTO secret_prepared_cancellations (record_id, cancelled_at_ms)
                   SELECT record_id, ?2 FROM secret_switch_run_records WHERE run_id = ?1",
                params![run, sql_i64(now_ms)?],
            )?;
            self.tx.execute(
                "DELETE FROM secret_switch_run_records WHERE run_id = ?1",
                [run],
            )?;
            self.tx
                .execute("DELETE FROM secret_switch_runs WHERE run_id = ?1", [run])?;
        }
        Ok(runs)
    }

    /// A new flow preparation supersedes an earlier active one for its binding, as any other
    /// preparation for the binding does.
    pub(crate) fn deactivate_flow_binding_preparation(
        &self,
        install_id: &str,
        binding_name: &str,
    ) -> rusqlite::Result<()> {
        self.tx.execute(
            "UPDATE secret_prepared_records SET active = 0
              WHERE flow_install_id = ?1 AND binding_name = ?2 AND active = 1",
            params![install_id, binding_name],
        )?;
        Ok(())
    }

    pub(crate) fn insert_secret_switch_run(
        &self,
        run_id: &str,
        baseline: &SwitchBaseline,
        card_request: Option<&Value>,
    ) -> rusqlite::Result<()> {
        self.tx.execute(
            "INSERT INTO secret_switch_runs (run_id, role, inventory_baseline, card_request, card_filing_state)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                run_id,
                baseline.role.as_str(),
                to_json_bytes(baseline)?,
                card_request.map(to_json_bytes).transpose()?,
                card_request.map(|_| card::UNFILED),
            ],
        )?;
        for record in &baseline.records {
            self.tx.execute(
                "INSERT INTO secret_switch_run_records (run_id, record_id, record_digest, covered)
                 VALUES (?1, ?2, ?3, (SELECT covered FROM secret_prepared_records WHERE record_id = ?2))",
                params![run_id, record.record_id, record.record_digest],
            )?;
        }
        Ok(())
    }

    /// The baseline of the given run, if it is still uncommitted.
    pub(crate) fn open_secret_switch_run(
        &self,
        run_id: &str,
    ) -> rusqlite::Result<Option<SwitchBaseline>> {
        let bytes: Option<Vec<u8>> = self
            .tx
            .query_row(
                "SELECT inventory_baseline FROM secret_switch_runs
                  WHERE run_id = ?1 AND committed_at_ms IS NULL",
                [run_id],
                |r| r.get(0),
            )
            .optional()?;
        bytes
            .map(|bytes| {
                serde_json::from_slice(&bytes)
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
            })
            .transpose()
    }

    /// The ids of every record this vault prepared in a secrets switch run that is open or
    /// committed. A committed run is never deleted, so its ids stay covered after the switch
    /// completes, across restarts.
    pub(crate) fn secret_switch_record_ids(&self) -> rusqlite::Result<BTreeSet<String>> {
        self.tx
            .prepare_cached("SELECT record_id FROM secret_switch_run_records")?
            .query_map([], |r| r.get(0))?
            .collect()
    }

    /// Whether this vault still holds the exact prepared record, active and acceptable now.
    pub(crate) fn secret_switch_record_held(
        &self,
        record: &BaselineRecord,
        now_ms: u64,
    ) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM secret_prepared_records
                WHERE record_id = ?1 AND record_digest = ?2 AND active = 1 AND deliver_until_ms > ?3
                  AND NOT EXISTS (SELECT 1 FROM secret_prepared_cancellations WHERE record_id = ?1))",
            params![record.record_id, record.record_digest, sql_i64(now_ms)?],
            |r| r.get(0),
        )
    }

    /// The stored card body and filing state of a run.
    #[cfg(test)]
    pub(crate) fn test_switch_run(&self, run_id: &str) -> rusqlite::Result<Option<TestSwitchRun>> {
        self.tx
            .query_row(
                "SELECT card_request, card_filing_state FROM secret_switch_runs WHERE run_id = ?1",
                [run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
    }

    /// The incarnation and fingerprint a flow's grant for the saved key `id` pins.
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_saved_key_pin(&self, id: &str) -> rusqlite::Result<Option<(String, Vec<u8>)>> {
        Ok(self
            .store
            .local_flow_entry(self.tx, id, true)?
            .map(|(pin, _)| (pin.incarnation, pin.fingerprint)))
    }

    #[cfg(test)]
    pub(crate) fn test_entry_pin(&self, id: &str) -> rusqlite::Result<Option<EntryPin>> {
        Ok(self
            .store
            .local_flow_entry(self.tx, id, true)?
            .map(|(pin, _)| pin))
    }
}

/// The refusal for a secret subject that is not live at the row's incarnation, or `None`
/// when it is current and has a destination a fleet row can sign.
fn subject_reason(
    current: Option<&(String, SecretScope)>,
    incarnation: &str,
    has_destination: bool,
) -> Option<String> {
    match current {
        None => because("subject_missing"),
        Some((current, _)) if current != incarnation => because("subject_changed"),
        Some(_) if !has_destination => because("local_program"),
        Some(_) => None,
    }
}

fn outcome(reason: Option<String>, display_name: Option<&str>) -> SwitchOutcome {
    match reason {
        Some(reason) => SwitchOutcome::Unmappable { reason },
        None => SwitchOutcome::Mapped {
            display_name: display_name.map(str::to_owned),
        },
    }
}

/// The ids of grants that differ between two inventories, and of grants in only one.
pub(crate) fn changed_grant_ids(
    before: &[SwitchInventoryEntry],
    after: &[SwitchInventoryEntry],
) -> BTreeSet<String> {
    let index = |entries: &[SwitchInventoryEntry]| -> BTreeMap<(LegacyTable, String), Value> {
        entries
            .iter()
            .map(|entry| {
                (
                    (entry.table, entry.grant_id.clone()),
                    serde_json::to_value(entry).unwrap_or(Value::Null),
                )
            })
            .collect()
    };
    let (before, after) = (index(before), index(after));
    before
        .keys()
        .chain(after.keys())
        .filter(|key| before.get(*key) != after.get(*key))
        .map(|(_, id)| id.clone())
        .collect()
}

#[cfg(test)]
pub(crate) type TestSwitchRun = (Option<Vec<u8>>, Option<String>);

fn to_json_bytes<T: Serialize>(value: &T) -> rusqlite::Result<Vec<u8>> {
    serde_json::to_vec(value)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}
