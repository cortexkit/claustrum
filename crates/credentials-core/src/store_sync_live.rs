//! Derive live candidates from sealed items and materialize their winners.

use super::{
    apply::{self, Domain, ItemName, Retained},
    *,
};
use crate::agent_secret::{self, SecretMaterial, SecretScope};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rusqlite::{params, Connection, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialFields<'a> {
    kind: CredentialKind,
    payload: &'a str,
    expires_at_ms: Option<i64>,
    resource: Option<String>,
    label: Option<String>,
    categories: Option<Vec<String>>,
    provider_ids: Vec<String>,
    gateway: Option<crate::gateway::GatewaySettings>,
    plan: Option<SyncPlan>,
    charge_basis: Option<charge_basis_store::SyncChargeBasis>,
    account_id: Option<String>,
    lineage: Option<String>,
    refresh_adapter: Option<serde::de::IgnoredAny>,
    oauth: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    audit_each_signature: bool,
    #[serde(default)]
    operator_sign: bool,
    agent_ssh: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::store) struct SyncPlan {
    pub(in crate::store) plan_tier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::store) since_ms: Option<i64>,
}

fn plan_parts(plan: Option<&SyncPlan>) -> (Option<&str>, Option<i64>) {
    plan.map_or((None, None), |plan| {
        (Some(plan.plan_tier.as_str()), plan.since_ms)
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretFields<'a> {
    kind: &'a str,
    scope: Value,
    material: &'a str,
    #[serde(rename = "lineage")]
    _lineage: Option<serde::de::IgnoredAny>,
    #[serde(rename = "rule_ids")]
    _rule_ids: Option<serde::de::IgnoredAny>,
}

pub(super) struct CredentialValue {
    record: VaultRecord,
    label: Option<String>,
    categories: Option<Vec<String>>,
    provider_ids: Vec<String>,
    gateway: Option<crate::gateway::GatewaySettings>,
    plan: Option<SyncPlan>,
    charge_basis: Option<charge_basis_store::SyncChargeBasis>,
    account_id: Option<String>,
    lineage: Option<String>,
}

pub(super) enum SyncValue {
    Credential(Box<CredentialValue>),
    Secret(
        SecretScope,
        SecretMaterial,
        Option<super::secret_members::SecretMembers>,
    ),
    /// What this build can't read: something a newer vault wrote, or a secret for an address
    /// that isn't allowed any more. It is kept and passed on unchanged, but never installed,
    /// until a build that reads it takes it in.
    Waiting(Value),
}

impl SyncValue {
    pub(super) fn is_waiting(&self) -> bool {
        matches!(self, Self::Waiting(_))
    }

    pub(super) fn equal_group(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Credential(a), Self::Credential(b)) => {
                a.record.kind == b.record.kind && a.record.payload == b.record.payload
            }
            (Self::Secret(a_scope, a_material, _), Self::Secret(b_scope, b_material, _)) => {
                a_scope == b_scope && a_material == b_material
            }
            (Self::Waiting(a), Self::Waiting(b)) => a == b,
            _ => false,
        }
    }

    pub(super) fn account_id(&self) -> Option<&str> {
        match self {
            Self::Credential(value) => value.account_id.as_deref(),
            _ => None,
        }
    }

    /// One version can arrive with or without members that the recipient learned to read.
    /// Lineage and rule identities are not secret content. Two different account IDs still
    /// describe a change to the credential.
    pub(super) fn same_version_value(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Credential(a), Self::Credential(b)) => a.compatible_version(b),
            (Self::Secret(..), Self::Secret(..)) => self.equal_group(other),
            (Self::Waiting(a), Self::Waiting(b)) => a == b,
            _ => false,
        }
    }
}

impl CredentialValue {
    fn compatible_version(&self, other: &Self) -> bool {
        self.record == other.record
            && self.label == other.label
            && self.categories == other.categories
            && self.provider_ids == other.provider_ids
            && self.gateway == other.gateway
            && self.plan == other.plan
            && self.charge_basis == other.charge_basis
            && compatible_optional(&self.account_id, &other.account_id)
            && compatible_optional(&self.lineage, &other.lineage)
    }

    fn effective_lineage<'a>(&'a self, item_id: &'a str) -> &'a str {
        self.lineage.as_deref().unwrap_or(item_id)
    }
}

fn compatible_optional<T: Eq>(a: &Option<T>, b: &Option<T>) -> bool {
    a.is_none() || b.is_none() || a == b
}

pub(in crate::store) fn kind_changed(old: &Value, new: &Value) -> bool {
    old.get("kind") != new.get("kind")
}

fn omit_empty_prefix(fields: &mut serde_json::Map<String, Value>) {
    if fields.get("path_prefix").and_then(Value::as_str) == Some("") {
        fields.remove("path_prefix");
    }
}

#[cfg(test)]
thread_local! {
    /// Makes this build read scopes as one from before ports and IP addresses did.
    pub(super) static WITHOUT_PORT_RULES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Makes this build read items as one from before secrets for local programs synced.
    pub(super) static WITHOUT_LOCAL_PROGRAMS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Makes this build read values as one from before this (known) member did.
    pub(super) static UNREADABLE_MEMBER: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

pub(super) fn is_program_only_scope(kind: &str, scope: &Value) -> bool {
    kind == "agent_api_key"
        && scope.as_object().is_some_and(|fields| {
            fields.len() == 1
                && fields
                    .get("rules")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty)
        })
}

pub(in crate::store) fn decode_create_scope(kind: &str, projected: &Value) -> Option<SecretScope> {
    let mut fields = projected.clone();
    let object = fields.as_object_mut()?;
    let location = object.remove("location");
    // The sync projection spells an unrestricted path as "". Local
    // creation spells it by omitting the input field.
    omit_empty_prefix(object);
    if let Some(rules) = object.get_mut("rules").and_then(Value::as_array_mut) {
        for rule in rules {
            omit_empty_prefix(rule.as_object_mut()?);
        }
    }
    let location = location.as_ref().and_then(Value::as_str);
    let scope = SecretScope::from_input(kind, &fields, location)
        .ok()?
        .canonicalized()
        .ok()?;
    (scope.use_fields() == *projected).then_some(scope)
}

fn decode_scope(kind: &str, projected: &Value) -> Option<SecretScope> {
    if is_program_only_scope(kind, projected) {
        return Some(SecretScope::ProgramsOnly);
    }
    let scope = decode_create_scope(kind, projected)?;
    #[cfg(test)]
    if WITHOUT_PORT_RULES.get() && scope.names_port_or_address() {
        return None;
    }
    Some(scope)
}

/// Read an item's value. Every rule a value must keep before it becomes a key applies
/// here; whatever doesn't keep them waits.
pub(super) fn decode_value(name: &ItemName, value: &Value) -> SyncValue {
    read_value(name, value).unwrap_or_else(|| SyncValue::Waiting(value.clone()))
}

fn read_value(name: &ItemName, value: &Value) -> Option<SyncValue> {
    #[cfg(test)]
    if UNREADABLE_MEMBER
        .get()
        .is_some_and(|member| value.get(member).is_some())
    {
        return None;
    }
    let id = name.id.as_str();
    match name.domain {
        Domain::Credential => {
            let fields = CredentialFields::deserialize(value).ok()?;
            if !token_keys::token_key_kind_matches_id(id, fields.kind)
                || value.get("lineage").is_some_and(|value| {
                    !value
                        .as_str()
                        .is_some_and(crate::federation::is_lower_hex_16_bytes)
                })
                || !sync_local::credential_kind_syncs(id, fields.kind)
                || fields.refresh_adapter.is_some()
                || fields.oauth.is_some()
                || fields.agent_ssh.is_some()
                || fields.audit_each_signature
                || fields.operator_sign
                || validate_deposit_credential_id(id).is_err()
            {
                return None;
            }
            let mut record = VaultRecord::new_static(
                fields.kind,
                "sync",
                STANDARD.decode(fields.payload).ok()?,
                fields.expires_at_ms,
            );
            record.resource = fields.resource;
            if !sync_local::credential_syncs(id, &record, false)
                || credentials::refuse_short_term_bedrock_key(&record).is_err()
                || fields.categories.as_ref().is_some_and(|cats| {
                    !cats.windows(2).all(|pair| pair[0] < pair[1])
                        || !cats.iter().all(|c| crate::catalog::valid_category_name(c))
                })
                || fields.provider_ids.len() > crate::provider_ids::MAX_PROVIDER_IDS_PER_CREDENTIAL
                || !fields.provider_ids.windows(2).all(|pair| pair[0] < pair[1])
                || crate::provider_ids::check_provider_ids(&fields.provider_ids).is_err()
                || fields.plan.as_ref().is_some_and(|plan| {
                    // Acceptance must not depend on the receiver's clock.
                    !crate::plan_tier::valid_plan_tier(&plan.plan_tier)
                        || plan.since_ms.is_some_and(|since| {
                            !u64::try_from(since).is_ok_and(|since| {
                                crate::plan_tier::valid_plan_tier_since_ms(since, u64::MAX)
                            })
                        })
                })
                || fields.charge_basis.as_ref().is_some_and(|setting| {
                    record.kind != CredentialKind::ApiKey
                        || (setting.allowance.is_some()
                            && setting.basis != crate::charge_basis::ChargeBasis::MeteredApi)
                })
                || fields.account_id.as_deref().is_some_and(|account_id| {
                    account_id::format(id, record.kind)
                        .is_none_or(|format| !format.accepts(account_id))
                })
            {
                return None;
            }
            if let Some(gateway) = &fields.gateway {
                // The settings' own decoder skips members it doesn't know. Installed without
                // them, the key would lose them everywhere with its next change here.
                if serde_json::to_value(gateway).ok().as_ref() != value.get("gateway") {
                    return None;
                }
                if record.kind != CredentialKind::ApiKey
                    || fields
                        .categories
                        .as_deref()
                        .is_some_and(|cats| cats != ["llm-gateway"])
                    || crate::gateway::validate_gateway_settings(id, gateway, &fields.provider_ids)
                        .is_err()
                {
                    return None;
                }
            } else if crate::provider_ids::check_reserved_provider_ids(&fields.provider_ids)
                .is_err()
            {
                return None;
            }
            Some(SyncValue::Credential(Box::new(CredentialValue {
                record,
                label: fields.label,
                categories: fields.categories,
                provider_ids: fields.provider_ids,
                gateway: fields.gateway,
                plan: fields.plan,
                charge_basis: fields.charge_basis,
                account_id: fields.account_id,
                lineage: fields.lineage,
            })))
        }
        Domain::Secret => {
            let fields = SecretFields::deserialize(value).ok()?;
            #[cfg(test)]
            if WITHOUT_LOCAL_PROGRAMS.get() && fields.kind == "local_program" {
                return None;
            }
            // A secret for a local program is good on one computer only, so its name must
            // say which. No other secret may look as if it belonged to one computer.
            let name_fits = match fields.kind {
                "local_program" => local_programs::split_address(id).is_some(),
                "agent_api_key" | "site_login" => agent_secret::validate_name(id).is_ok(),
                _ => false,
            };
            if !name_fits {
                return None;
            }
            let frame = crate::secret::Secret::new(STANDARD.decode(fields.material).ok()?);
            let material = agent_secret::decode_deposit_plaintext(fields.kind, &frame).ok()?;
            let scope = decode_scope(fields.kind, &fields.scope)?;
            agent_secret::validate_material_for_scope(&scope, &material).ok()?;
            let members = super::secret_members::SecretMembers::read(&scope, value)?;
            Some(SyncValue::Secret(scope, material, members))
        }
    }
}

pub(super) fn open_owned_value(
    key: &MasterKey,
    id: &str,
    name: &ItemName,
    version: u64,
    blob: &[u8],
) -> Option<(Zeroizing<Vec<u8>>, SyncValue)> {
    let sync_name = name.as_name();
    let (domain, name_id) = sync_name.parts();
    let binding = RecordBinding {
        credential_id: &owned_binding_id(id, domain, name_id),
        record_version: version,
    };
    let plaintext = envelope::open(key, blob, &binding).ok()?;
    let value = serde_json::from_slice(&plaintext).ok()?;
    let decoded = decode_value(name, &value);
    Some((plaintext, decoded))
}

/// Safe metadata for an existing authorized inventory row; never an item value.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct SyncCandidate {
    pub item_id: String,
    pub version: u64,
    pub owner: String,
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "not_in_use")]
    pub in_use: bool,
}

fn not_in_use(value: &bool) -> bool {
    !value
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct SyncConflict {
    pub candidates: Vec<SyncCandidate>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct SyncItem {
    pub item_id: String,
    pub version: u64,
    pub owner: String,
    pub created_at_ms: i64,
    pub in_use: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct SyncInventory {
    pub items: Vec<SyncItem>,
    /// A newer vault changed this name in a way that this build can't read. Until it is
    /// updated, the row keeps its earlier value and can't be changed here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub update_needed: bool,
}

impl SyncInventory {
    /// The set that a change of this name must name, if it has any item that can be read.
    fn reviewed_set(&self) -> Option<Vec<SyncResolveCandidate>> {
        (!self.items.is_empty()).then(|| self.reviewed_items())
    }

    pub fn reviewed_items(&self) -> Vec<SyncResolveCandidate> {
        self.items
            .iter()
            .map(|item| SyncResolveCandidate {
                item_id: item.item_id.clone(),
                version: item.version,
            })
            .collect()
    }
}

pub struct SyncRowInventory {
    pub live: SyncInventory,
    pub conflict: Option<SyncConflict>,
    pub(in crate::store) blocks_person_change: bool,
}

impl SyncRowInventory {
    /// Why a person can't change this name now, whatever set was reviewed.
    pub(in crate::store) fn person_change_refusal(&self) -> Option<StoreOpError> {
        if self.live.update_needed {
            Some(StoreOpError::SyncUpdateNeeded)
        } else {
            self.blocks_person_change
                .then_some(StoreOpError::SyncConflictUnresolved { count: 1 })
        }
    }
}

pub(super) struct Candidate<'a> {
    pub(super) id: String,
    pub(super) owner: &'a str,
    created_at_ms: i64,
    pub(super) version: u64,
    pub(super) stream: Option<&'a Retained>,
    /// The item this one was copied from, in a hand-over or after a restore.
    from: Option<String>,
    pub(super) value: SyncValue,
}

impl<'a> Candidate<'a> {
    pub(super) fn with_value(&self, value: SyncValue) -> Self {
        Self {
            id: self.id.clone(),
            owner: self.owner,
            created_at_ms: self.created_at_ms,
            version: self.version,
            stream: self.stream,
            from: self.from.clone(),
            value,
        }
    }
}

type ByName<'a> = BTreeMap<ItemName, Vec<Candidate<'a>>>;

#[derive(Default)]
pub(super) struct Live<'a> {
    pub(super) by_name: ByName<'a>,
    /// Items that can't be opened here at all.
    unavailable: BTreeSet<String>,
    /// The items that a later build may be able to read, and the notes, by
    /// [`apply::WaitingNote::waiting_id`].
    waiting: BTreeSet<String>,
    /// The names of the waiting items. Their rows stay as they are: an item that can't be
    /// read may be the one that replaced what the row holds.
    waiting_names: BTreeSet<ItemName>,
    /// The names among them that an update of this computer makes readable, as far as can
    /// be known here. An address that isn't allowed any more stays refused.
    update_needed: BTreeSet<ItemName>,
    /// Fingerprint and stream key of the writers whose items or notes need that update.
    /// Both are empty for an item of this vault.
    update_needed_from: BTreeSet<(String, String)>,
}

impl<'a> Live<'a> {
    /// Sort a value into the ones this build can serve and the ones that wait.
    fn add(&mut self, name: Option<&ItemName>, candidate: Candidate<'a>) {
        let SyncValue::Waiting(value) = &candidate.value else {
            if let Some(name) = name {
                self.by_name
                    .entry(name.clone())
                    .or_default()
                    .push(candidate);
            }
            return;
        };
        let refused_address = name.is_some_and(|name| name.domain == Domain::Secret)
            && value["kind"]
                .as_str()
                .is_some_and(|kind| SecretScope::use_names_refused_address(kind, &value["scope"]));
        if !refused_address {
            self.update_needed.extend(name.cloned());
            self.needs_update_from(candidate.stream);
        }
        self.waiting_names.extend(name.cloned());
        self.waiting.insert(candidate.id);
    }

    fn needs_update_from(&mut self, writer: Option<&Retained>) {
        self.update_needed_from
            .insert(writer.map_or_else(Default::default, |peer| {
                (peer.fingerprint.clone(), peer.stream_key.clone())
            }));
    }

    pub(super) fn needs_update(&self, name: &ItemName) -> bool {
        self.update_needed.contains(name)
    }

    /// Whether any item of this name can't be read here, so that its row must stay as it is.
    pub(super) fn waits(&self, name: &ItemName) -> bool {
        self.waiting_names.contains(name)
    }
}

/// What this build could not read when it last installed the live items: `Live::waiting`.
const WAITING_ITEMS: &str = "sync.waiting_items";

pub(super) const UPDATE_NEEDED: &str = "update_needed";

fn recorded_waiting(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    Ok(federation_store::read_setting(conn, WAITING_ITEMS)?
        .and_then(|stored| serde_json::from_str(&stored).ok())
        .unwrap_or_default())
}

fn record_waiting_tx(tx: &Transaction<'_>, live: &Live<'_>) -> rusqlite::Result<()> {
    if recorded_waiting(tx)? != live.waiting {
        let stored = serde_json::to_string(&live.waiting)
            .map_err(|_| rusqlite_err("could not encode waiting sync items"))?;
        federation_store::write_setting_tx(tx, WAITING_ITEMS, &stored)?;
    }
    keep_conditions_tx(tx, UPDATE_NEEDED, &live.update_needed_from)
}

/// Make `reason` active for exactly these `(fingerprint, stream key)` pairs.
fn keep_conditions_tx(
    tx: &Transaction<'_>,
    reason: &str,
    streams: &BTreeSet<(String, String)>,
) -> rusqlite::Result<()> {
    let mut stmt = tx.prepare(
        "SELECT fingerprint, stream_key FROM sync_conditions WHERE active = 1 AND reason = ?1",
    )?;
    let active = stmt
        .query_map([reason], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<BTreeSet<(String, String)>>>()?;
    for (fingerprint, stream_key) in active.difference(streams) {
        tx.execute(
            "UPDATE sync_conditions SET active = 0
             WHERE fingerprint = ?1 AND stream_key = ?2 AND reason = ?3",
            params![fingerprint, stream_key, reason],
        )?;
    }
    for (fingerprint, stream_key) in streams {
        set_active_once(tx, fingerprint, stream_key, reason)?;
    }
    Ok(())
}

/// Whether this build reads something that an earlier one had to leave waiting.
fn waiting_became_readable(
    conn: &Connection,
    key: &MasterKey,
    own_box: &str,
    retained: &[Retained],
) -> rusqlite::Result<bool> {
    let recorded = recorded_waiting(conn)?;
    // An item set aside has no other owner, so it is taken over as soon as that is possible.
    Ok(retained
        .iter()
        .filter_map(|peer| peer.list.as_ref())
        .flat_map(|list| &list.set_aside)
        .any(|item| item.passable_name().is_some())
        || !recorded.is_empty()
            && !recorded.is_subset(&read_live(conn, key, own_box, retained)?.waiting))
}

pub(super) fn live_suppression(
    conn: &Connection,
    retained: &[Retained],
) -> rusqlite::Result<impl Fn(&str, u64) -> bool> {
    let mut stmt =
        conn.prepare("SELECT item_id, MAX(version) FROM sync_deletion_memory GROUP BY item_id")?;
    let deleted = stmt
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, get_sql_uint::<u64>(r, 1)?))
        })?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
    let mut stmt = conn.prepare("SELECT item_id, version FROM sync_replace_notes")?;
    let mut notes = stmt
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, get_sql_uint::<u64>(r, 1)?))
        })?
        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
    for list in retained.iter().filter_map(|peer| peer.list.as_ref()) {
        notes.extend(
            list.notes_versions()
                .map(|(id, version)| (id.to_owned(), version)),
        );
    }
    Ok(move |id: &str, version| {
        deleted.get(id).is_some_and(|v| *v >= version) || notes.contains(&(id.to_owned(), version))
    })
}

pub(super) struct LiveOwnedItem {
    pub(super) id: String,
    pub(super) name: ItemName,
    pub(super) version: u64,
    pub(super) created_at_ms: i64,
    pub(super) recovery_id: Option<String>,
    pub(super) from: Option<apply::ItemSource>,
    blob: Vec<u8>,
    corrupt: bool,
}

impl LiveOwnedItem {
    pub(super) fn open(&self, key: &MasterKey) -> Option<(Zeroizing<Vec<u8>>, SyncValue)> {
        if self.corrupt {
            return None;
        }
        open_owned_value(key, &self.id, &self.name, self.version, &self.blob)
    }
}

pub(super) fn live_owned_items(
    conn: &Connection,
    suppressed: &impl Fn(&str, u64) -> bool,
) -> rusqlite::Result<Vec<LiveOwnedItem>> {
    let local_only = this_computer_only::local_only(conn)?;
    let mut stmt = conn.prepare(
        "SELECT item_id, domain, name, version, created_at_ms, envelope, corrupt, recovery_id,
                from_owner, from_item_id, from_version
         FROM sync_owned_items o
         WHERE NOT EXISTS (SELECT 1 FROM sync_retired_items r WHERE r.item_id = o.item_id)",
    )?;
    let mut items = Vec::new();
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let version = get_sql_uint(row, 3)?;
        if suppressed(&id, version) {
            continue;
        }
        let domain = Domain::from_db(&row.get::<_, String>(1)?)?;
        let name: String = row.get(2)?;
        if local_only.contains(domain, &name) {
            continue;
        }
        let from = if let Some(owner) = row.get(8)? {
            Some(apply::ItemSource {
                owner,
                item_id: row.get(9)?,
                version: get_sql_uint(row, 10)?,
            })
        } else {
            None
        };
        items.push(LiveOwnedItem {
            id,
            name: ItemName { domain, id: name },
            version,
            created_at_ms: row.get(4)?,
            blob: row.get(5)?,
            corrupt: row.get(6)?,
            recovery_id: row.get(7)?,
            from,
        });
    }
    Ok(items)
}

pub(super) fn read_live<'a>(
    conn: &Connection,
    key: &MasterKey,
    own_box: &'a str,
    retained: &'a [Retained],
) -> rusqlite::Result<Live<'a>> {
    let mut live = Live::default();
    let local_only = this_computer_only::local_only(conn)?;
    let suppressed = live_suppression(conn, retained)?;
    for item in live_owned_items(conn, &suppressed)? {
        if let Some((_, value)) = item.open(key) {
            let candidate = Candidate {
                id: item.id,
                owner: own_box,
                version: item.version,
                created_at_ms: item.created_at_ms,
                stream: None,
                from: item.from.map(|from| from.item_id),
                value,
            };
            live.add(Some(&item.name), candidate);
        } else {
            live.unavailable.insert(item.id);
        }
    }
    for peer in retained {
        if let Some(list) = &peer.list {
            for item in list.kept_items() {
                let name = item.name.as_ref();
                if name.is_some_and(|name| local_only.contains(name.domain, &name.id))
                    || suppressed(&item.item_id, item.version)
                {
                    continue;
                }
                let candidate = Candidate {
                    id: item.item_id.clone(),
                    owner: &item.owner,
                    version: item.version,
                    created_at_ms: item.created_at_ms,
                    stream: Some(peer),
                    from: item.from.as_ref().map(|from| from.item_id.clone()),
                    value: item.decode(),
                };
                live.add(name, candidate);
            }
            for note in &list.waiting_notes {
                live.waiting.insert(note.waiting_id());
                live.needs_update_from(Some(peer));
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT item_id FROM sync_item_writers WHERE fingerprint = ?1 AND omitted = 0",
            )?;
            for id in stmt.query_map([&peer.fingerprint], |r| r.get::<_, String>(0))? {
                live.unavailable.insert(id?);
            }
        }
    }
    for candidates in live.by_name.values_mut() {
        candidates.sort_by(|a, b| (a.created_at_ms, &a.id).cmp(&(b.created_at_ms, &b.id)));
    }
    Ok(live)
}

pub(super) fn groups<'a>(
    candidates: &'a [Candidate<'a>],
) -> impl Iterator<Item = (&'a Candidate<'a>, &'a Candidate<'a>)> {
    let mut winners: Vec<&'a Candidate<'a>> = Vec::new();
    candidates.iter().map(move |candidate| {
        if let Some(winner) = winners
            .iter()
            .find(|winner| winner.value.equal_group(&candidate.value))
        {
            (candidate, *winner)
        } else {
            winners.push(candidate);
            (candidate, candidate)
        }
    })
}

fn has_different_values(candidates: &[Candidate<'_>]) -> bool {
    candidates.split_first().is_some_and(|(first, rest)| {
        rest.iter()
            .any(|other| !first.value.equal_group(&other.value))
    })
}

/// The candidate this computer serves. A key in use stays in use: only its own change,
/// or a person's choice, moves the row to another value. The earliest counts only
/// where nothing is served yet, or the value in use is gone.
fn served<'c, 'a>(
    candidates: &'c [Candidate<'a>],
    backing: Option<&String>,
    current: impl FnOnce() -> Option<SyncValue>,
) -> Option<&'c Candidate<'a>> {
    if !has_different_values(candidates) {
        return candidates.first();
    }
    let in_use = backing
        .and_then(|backing| {
            let find = |matches: &dyn Fn(&Candidate<'a>) -> bool| {
                candidates.iter().find(|candidate| matches(candidate))
            };
            // The item itself, a copy that took its place, or the item of the computer
            // that replaced it.
            find(&|c| &c.id == backing)
                .or_else(|| find(&|c| c.from.as_ref() == Some(backing)))
                .or_else(|| {
                    find(&|c| {
                        c.stream
                            .and_then(|peer| peer.list.as_ref())
                            .is_some_and(|list| list.replaces(backing))
                    })
                })
        })
        .or_else(|| {
            let current = current()?;
            candidates
                .iter()
                .find(|candidate| candidate.value.equal_group(&current))
        });
    // Of several equal copies every computer names the same one.
    in_use.map_or(candidates.first(), |in_use| {
        candidates
            .iter()
            .find(|candidate| candidate.value.equal_group(&in_use.value))
    })
}

/// Whether any of these items holds another value than the row.
fn differs<'c, 'a: 'c>(
    name: &ItemName,
    mut candidates: impl Iterator<Item = &'c Candidate<'a>>,
    row: &sync_local::RowValue,
) -> bool {
    let value = eligible_value(name, row);
    candidates.any(|candidate| {
        value
            .as_ref()
            .is_none_or(|value| !candidate.value.equal_group(value))
    })
}

pub(super) fn eligible_value(name: &ItemName, row: &sync_local::RowValue) -> Option<SyncValue> {
    match row {
        sync_local::RowValue::Eligible { bytes, .. } => serde_json::from_slice(bytes)
            .ok()
            .and_then(|value| read_value(name, &value)),
        _ => None,
    }
}

fn refuse_person_change_on_conflict(candidates: &[Candidate<'_>]) -> bool {
    has_different_values(candidates)
}

/// Refresh the backing references used to write replacement notes. A retained
/// list that is no longer readable can leave obsolete entries in the cache.
pub(in crate::store) fn rebuild_live_peer_refs<'a>(
    tx: &Transaction<'_>,
    name: SyncName<'_>,
    peers: impl IntoIterator<Item = (&'a str, u64, &'a str)>,
) -> rusqlite::Result<()> {
    let (domain, id) = name.parts();
    tx.execute(
        "DELETE FROM sync_live_peer_refs WHERE domain = ?1 AND name = ?2",
        params![domain, id],
    )?;
    let mut insert = tx.prepare_cached("INSERT INTO sync_live_peer_refs (domain, name, item_id, version, owner) VALUES (?1, ?2, ?3, ?4, ?5)")?;
    for (item_id, version, owner) in peers {
        insert.execute(params![domain, id, item_id, sql_i64(version)?, owner])?;
    }
    Ok(())
}

pub(super) fn live_peers<'a>(
    candidates: &'a [Candidate<'_>],
) -> impl Iterator<Item = (&'a str, u64, &'a str)> {
    candidates
        .iter()
        .filter(|candidate| candidate.stream.is_some())
        .map(|candidate| (candidate.id.as_str(), candidate.version, candidate.owner))
}

pub(in crate::store) fn own_box(conn: &Connection) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT current_box FROM sync_state WHERE singleton = 1",
        [],
        |r| r.get(0),
    )
    .optional()
    .map(Option::flatten)
}

pub(super) fn backings(conn: &Connection) -> rusqlite::Result<BTreeMap<ItemName, String>> {
    let mut stmt = conn.prepare("SELECT domain, name, item_id FROM sync_name_backing")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            ItemName {
                domain: Domain::from_db(&r.get::<_, String>(0)?)?,
                id: r.get(1)?,
            },
            r.get(2)?,
        ))
    })?;
    rows.collect()
}

/// Project live candidates once for an inventory read. Callers attach them only
/// to rows they already list, using the same read snapshot as those rows.
pub(in crate::store) fn inventory_from_snapshot(
    conn: &Connection,
    key: &MasterKey,
    domain: Domain,
) -> rusqlite::Result<BTreeMap<String, SyncRowInventory>> {
    let mut inventory = BTreeMap::new();
    if !sync_schema_present(conn)? {
        return Ok(inventory);
    }
    let Some(own_box) = own_box(conn)? else {
        return Ok(inventory);
    };
    let backing = backings(conn)?;
    if !backing.keys().any(|name| name.domain == domain) {
        return Ok(inventory);
    }
    let retained = apply::load_retained(conn, key)?;
    let mut live = read_live(conn, key, &own_box, &retained)?;
    for name in &live.update_needed {
        // The row is listed although none of its items can be read.
        live.by_name.entry(name.clone()).or_default();
    }
    for (name, candidates) in live.by_name {
        if name.domain != domain {
            continue;
        }
        let Some(backing) = backing.get(&name) else {
            continue;
        };
        let update_needed = live.update_needed.contains(&name);
        inventory.insert(name.id, row_inventory(candidates, backing, update_needed));
    }
    if domain == Domain::Secret {
        // Callers look for the names of their rows. A row for a local program syncs under
        // an address, and its plain name then has no items of its own.
        for row in local_programs::rows(conn)? {
            let Some(machine) = &row.computer else {
                continue;
            };
            if let Some(items) = inventory.remove(&local_programs::address(&row.name, machine)) {
                inventory.insert(row.name, items);
            }
        }
    }
    Ok(inventory)
}

/// Live state at one local-program address, for a reviewed deletion of another
/// computer's password.
pub(in crate::store) struct LocalProgramAddressLive {
    pub(in crate::store) needs_update: bool,
    /// Every readable live item at the address, sorted by item id, as in `sync.items`.
    /// Items in `Live::unavailable` are not readable and never appear here.
    pub(in crate::store) items: Vec<SyncResolveCandidate>,
}

/// Live state of local-program addresses that have a backing row or unreadable data an
/// update of this vault makes readable, and every machine those addresses name.
///
/// Unlike [`inventory_from_snapshot`], this also covers addresses with no readable item
/// and no backing row: an address that was never readable is named only in
/// `Live::update_needed`, and the caller must still answer `sync_update_needed` for it.
/// A waiting note or a need recorded only for a peer writer names no address, so it
/// adds neither an address nor a machine here.
pub(in crate::store) fn local_program_live_snapshot(
    conn: &Connection,
    key: &MasterKey,
) -> rusqlite::Result<(BTreeSet<String>, BTreeMap<String, LocalProgramAddressLive>)> {
    let mut machines = BTreeSet::new();
    let mut by_address = BTreeMap::<String, LocalProgramAddressLive>::new();
    if !sync_schema_present(conn)? {
        return Ok((machines, by_address));
    }
    // As in programs_elsewhere, no password can be identified as another
    // computer's while both local identities are unknown.
    let Some(own_box) = super::local_program_items::reading_box(conn)? else {
        return Ok((machines, by_address));
    };
    let backing = backings(conn)?;
    let retained = apply::load_retained(conn, key)?;
    let live = read_live(conn, key, &own_box, &retained)?;

    for name in backing.keys().chain(live.update_needed.iter()) {
        if name.domain != Domain::Secret {
            continue;
        }
        let Some((_, machine)) = local_programs::split_address(&name.id) else {
            continue;
        };
        machines.insert(machine.to_owned());
        by_address
            .entry(name.id.clone())
            .or_insert_with(|| LocalProgramAddressLive {
                needs_update: live.needs_update(name),
                items: Vec::new(),
            });
    }
    for (name, candidates) in &live.by_name {
        if name.domain != Domain::Secret {
            continue;
        }
        let Some(entry) = by_address.get_mut(&name.id) else {
            continue;
        };
        let mut items: Vec<_> = candidates
            .iter()
            .map(|candidate| SyncResolveCandidate {
                item_id: candidate.id.clone(),
                version: candidate.version,
            })
            .collect();
        items.sort_by(|a, b| a.item_id.cmp(&b.item_id));
        entry.items = items;
    }
    Ok((machines, by_address))
}

/// What a listing shows about the live items of one name, of which `backing` is in use.
pub(super) fn row_inventory(
    candidates: Vec<Candidate<'_>>,
    backing: &str,
    update_needed: bool,
) -> SyncRowInventory {
    let blocks_person_change = refuse_person_change_on_conflict(&candidates);
    let conflict = (has_different_values(&candidates)
        && candidates.iter().any(|candidate| candidate.id == backing))
    .then(|| SyncConflict {
        candidates: candidates
            .iter()
            .map(|candidate| SyncCandidate {
                in_use: candidate.id == backing,
                item_id: candidate.id.clone(),
                version: candidate.version,
                owner: candidate.owner.to_owned(),
                created_at_ms: candidate.created_at_ms,
            })
            .collect(),
    });
    let mut items: Vec<_> = candidates
        .into_iter()
        .map(|candidate| SyncItem {
            in_use: candidate.id == backing,
            item_id: candidate.id,
            version: candidate.version,
            owner: candidate.owner.to_owned(),
            created_at_ms: candidate.created_at_ms,
        })
        .collect();
    items.sort_unstable_by(|a, b| a.item_id.cmp(&b.item_id));
    SyncRowInventory {
        live: SyncInventory {
            items,
            update_needed,
        },
        conflict,
        blocks_person_change,
    }
}

/// What keeping a name on this computer only does on the person's other computers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepHereReach {
    /// The name has no live sync item, so no other computer has it.
    NothingSynced,
    /// The other computers delete their copies.
    DeletesCopies,
    /// The live values differ, so the other computers keep the values they have.
    OthersKeepTheirs,
}

impl EncryptedStore {
    /// Check a reviewed set before collecting key material or asking for approval.
    /// The applying transaction checks the set again before writing.
    pub fn check_credential_sync_change(
        &self,
        id: &str,
        items: Option<&[SyncResolveCandidate]>,
    ) -> Result<(), StoreOpError> {
        self.store.with_read(|conn| {
            self.check_person_sync_change_tx(conn, SyncName::Credential(id), items)
        })?
    }

    /// [`Self::check_credential_sync_change`] for an agent secret.
    pub fn check_secret_sync_change(
        &self,
        name: &str,
        items: Option<&[SyncResolveCandidate]>,
    ) -> Result<(), StoreOpError> {
        self.store.with_read(|conn| {
            self.check_person_sync_change_tx(conn, SyncName::Secret(name), items)
        })?
    }

    pub fn sync_box_configured_read_only(path: &std::path::Path) -> Result<bool, StoreOpError> {
        let map_err = |error: rusqlite::Error| StoreError::Backend(error.to_string());
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(map_err)?;
        Ok((sync_schema_present(&conn).map_err(map_err)?)
            && own_box(&conn).map_err(map_err)?.is_some())
    }

    pub fn sync_items_read_only(
        path: &std::path::Path,
        key: &MasterKey,
        domain: &str,
        id: &str,
    ) -> Result<Option<Vec<SyncResolveCandidate>>, StoreOpError> {
        let map_err = |error: rusqlite::Error| StoreError::Backend(error.to_string());
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(map_err)?;
        let tx = conn.unchecked_transaction().map_err(map_err)?;
        Ok(
            inventory_from_snapshot(&tx, key, Domain::from_db(domain).map_err(map_err)?)
                .map_err(map_err)?
                .remove(id)
                .and_then(|row| row.live.reviewed_set()),
        )
    }

    pub fn sync_items_for(
        &self,
        domain: &str,
        id: &str,
    ) -> Result<Option<Vec<SyncResolveCandidate>>, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            Ok(
                inventory_from_snapshot(conn, &self.key, Domain::from_db(domain)?)?
                    .remove(id)
                    .and_then(|row| row.live.reviewed_set()),
            )
        })?)
    }

    #[cfg(test)]
    pub(super) fn sync_items_status_for_test(&self, id: &str) -> Option<SyncInventory> {
        self.store
            .with_read(|conn| inventory_from_snapshot(conn, &self.key, Domain::Credential))
            .unwrap()
            .remove(id)
            .map(|row| row.live)
    }

    /// Item id and payload of a credential's live sync items, own and received, and
    /// whether each is the one in use.
    #[cfg(any(test, feature = "test-support"))]
    pub fn live_sync_payloads_for_test(
        &self,
        id: &str,
    ) -> Result<Vec<(String, Vec<u8>, bool)>, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            let retained = apply::load_retained(conn, &self.key)?;
            let mut live = read_live(conn, &self.key, "", &retained)?;
            let name = ItemName {
                domain: Domain::Credential,
                id: id.into(),
            };
            let in_use = backings(conn)?.remove(&name);
            Ok(live
                .by_name
                .remove(&name)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|candidate| match candidate.value {
                    SyncValue::Credential(value) => {
                        let used = in_use.as_ref() == Some(&candidate.id);
                        let payload = value.record.payload.expose().to_vec();
                        Some((candidate.id, payload, used))
                    }
                    SyncValue::Secret(..) | SyncValue::Waiting(_) => None,
                })
                .collect())
        })?)
    }

    /// Before building an ordinary outgoing list for this recipient, require
    /// `Ok(true)`. `Ok(false)` records `own_item_unreadable`; an error also
    /// blocks publication. Do not gate key entries, `ended`, or empty abandon
    /// lists on this check. A check does not clear an earlier refusal: only a
    /// successful ordinary write to this recipient may do that.
    ///
    /// This is a preflight, not a snapshot for a later read. The list builder
    /// must still fail if any owned value in its own snapshot cannot be read.
    pub fn check_sync_owned_items_for_publish(
        &self,
        fingerprint: &str,
        stream_key: &str,
    ) -> Result<bool, StoreOpError> {
        Ok(self.fenced_write(|tx| {
            let local_only = this_computer_only::local_only(tx)?;
            let mut stmt = tx.prepare(
                "SELECT item_id, domain, name, version, envelope, corrupt FROM sync_owned_items",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let name = ItemName {
                    domain: Domain::from_db(&row.get::<_, String>(1)?)?,
                    id: row.get(2)?,
                };
                if local_only.contains(name.domain, &name.id) {
                    continue;
                }
                let version = get_sql_uint(row, 3)?;
                let blob: Vec<u8> = row.get(4)?;
                let corrupt: bool = row.get(5)?;
                if corrupt || open_owned_value(&self.key, &id, &name, version, &blob).is_none() {
                    set_active_once(tx, fingerprint, stream_key, "own_item_unreadable")?;
                    return Ok(false);
                }
            }
            Ok(true)
        })?)
    }

    /// Retire replaced or acknowledged duplicate items, and prune acknowledged
    /// replace notes. The publisher supplies every bound, listed recipient and
    /// separately checks which streams have a current verified list. A stale
    /// acknowledgement alone cannot authorize a drop.
    ///
    /// `still_current` runs once the write fence is held and before anything is
    /// written; returning false changes nothing. It must not access the store.
    pub fn prepare_sync_publish(
        &self,
        recipients: &[(&str, &str, &str)],
        is_current_peer: impl Fn(&str, &str, &str) -> bool,
        still_current: impl FnOnce() -> bool,
    ) -> Result<bool, StoreOpError> {
        let (changed, _) = self.fenced_write_after_commit(
            |tx| {
                if !still_current() {
                    return Ok((false, Vec::new()));
                }
                let Some(own_box) = own_box(tx)? else {
                    return Ok((false, Vec::new()));
                };
                let retained = apply::load_retained(tx, &self.key)?;
                let revived = super::memory::revive_unanswered_tx(tx, &retained, |peer, owner| {
                    is_current_peer(&peer.fingerprint, &peer.stream_key, owner)
                })?;
                let settled = self.settle_readable_tx(tx, &own_box, &retained)?;
                let settled_lists = if settled.is_some() {
                    Some(apply::load_retained(tx, &self.key)?)
                } else {
                    None
                };
                let retained = settled_lists.unwrap_or(retained);
                let mut updated = match settled {
                    Some(updated) => updated,
                    None if revived => {
                        self.sync_materialize_tx(tx, &retained, &own_box, None, now_ms())?
                    }
                    None => Vec::new(),
                };
                let (published, more) =
                    self.publish_missing_account_ids_tx(tx, &retained, &own_box)?;
                updated.extend(more);
                let changed =
                    self.prepare_lists_tx(tx, &own_box, &retained, recipients, &is_current_peer)?;
                Ok((revived || published || changed, updated))
            },
            |(_, credentials)| {
                for id in credentials {
                    self.prune_token_key_runtime(id);
                }
            },
        )?;
        Ok(changed)
    }

    fn prepare_lists_tx(
        &self,
        tx: &Transaction<'_>,
        own_box: &str,
        retained: &[Retained],
        recipients: &[(&str, &str, &str)],
        is_current_peer: &impl Fn(&str, &str, &str) -> bool,
    ) -> rusqlite::Result<bool> {
        let live = read_live(tx, &self.key, own_box, retained)?;
        let mut changed = false;
        // A note above the version here names one this vault had before a restore.
        // Showing the older one again would only be refused as a broken history.
        let mut stmt = tx.prepare(
            "SELECT o.item_id, o.domain, o.name, o.version FROM sync_owned_items o
             WHERE EXISTS (SELECT 1 FROM sync_deletion_memory d WHERE d.item_id = o.item_id
                           AND d.version >= o.version AND d.cause IN ('note', 'handover'))",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                Domain::from_db(&r.get::<_, String>(1)?)?,
                r.get::<_, String>(2)?,
                get_sql_uint::<u64>(r, 3)?,
            ))
        })?;
        for (id, domain, name, version) in rows.collect::<rusqlite::Result<Vec<_>>>()? {
            let mut author = None;
            for peer in retained {
                if peer.list.as_ref().is_some_and(|list| {
                    list.notes_versions()
                        .any(|(target, v)| target == id && v >= version)
                }) {
                    author = tx
                        .query_row(
                            "SELECT box FROM sync_peers WHERE fingerprint = ?1 AND stream_key = ?2",
                            params![peer.fingerprint, peer.stream_key],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()?;
                    break;
                }
            }
            retire_owned_item_tx(tx, &id)?;
            // If the item was only taken over, tell the others so. Seeing it leave
            // this vault's list, they would otherwise take the value for deleted
            // and refuse the copy that carries it on.
            tx.execute(
                "INSERT INTO sync_replace_notes (item_id, version, owner, handover)
                 SELECT ?1, ?2, ?3, 1 WHERE NOT EXISTS (
                     SELECT 1 FROM sync_deletion_memory
                     WHERE item_id = ?1 AND version >= ?2 AND cause = 'note')
                 ON CONFLICT(item_id, version) DO NOTHING",
                params![id, sql_i64(version)?, own_box],
            )?;
            self.sync_row_audit(
                tx,
                domain.name(&name),
                author.as_deref().unwrap_or(own_box),
                AuditOp::SyncReplaced,
            )?;
            changed = true;
        }
        for candidates in live.by_name.values() {
            for (candidate, winner) in groups(candidates) {
                if candidate.stream.is_none()
                    && candidate.id != winner.id
                    && winner.stream.is_none_or(|peer| {
                        is_current_peer(&peer.fingerprint, &peer.stream_key, winner.owner)
                            && peer.list.as_ref().is_some_and(|list| {
                                list.for_you.holds(&candidate.id, candidate.version)
                            })
                    })
                {
                    retire_owned_item_tx(tx, &candidate.id)?;
                    changed = true;
                }
            }
        }
        changed |= apply::prune_replace_notes(tx, retained, recipients, is_current_peer)?;
        changed |= super::memory::forget_old_deletions_tx(tx, retained, now_ms())?;
        Ok(changed)
    }

    /// Project candidate metadata for a name that the caller may already list.
    /// No conflict is returned for an ineligible local row, or if the row still
    /// serves a retired item while waiting for peers to hand over replacements.
    pub fn sync_conflict_for(
        &self,
        domain: &str,
        id: &str,
    ) -> Result<Option<SyncConflict>, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            Ok(
                inventory_from_snapshot(conn, &self.key, Domain::from_db(domain)?)?
                    .remove(id)
                    .and_then(|row| row.conflict),
            )
        })?)
    }

    pub(in crate::store) fn check_person_sync_change_tx(
        &self,
        conn: &Connection,
        name: SyncName<'_>,
        expected: Option<&[SyncResolveCandidate]>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        self.review_person_sync_change(conn, name, expected, false, |_, _| Ok(()))
    }

    /// Check a change that keeps the name on this computer only. Unlike other changes
    /// it is allowed while the live values differ, because it chooses none of them.
    pub fn check_keep_here_sync_change(
        &self,
        domain: &str,
        id: &str,
        items: Option<&[SyncResolveCandidate]>,
    ) -> Result<(), StoreOpError> {
        self.store.with_read(|conn| {
            let name = Domain::from_db(domain)?.name(id);
            self.check_keep_here_sync_change_tx(conn, name, items)
        })?
    }

    /// [`Self::check_keep_here_sync_change`], and what the change would do on the
    /// person's other computers. Both come from one read, so a summary built from the
    /// answer describes exactly the reviewed set.
    pub fn review_keep_here_sync_change(
        &self,
        domain: &str,
        id: &str,
        items: Option<&[SyncResolveCandidate]>,
    ) -> Result<KeepHereReach, StoreOpError> {
        self.store.with_read(|conn| {
            let name = Domain::from_db(domain)?.name(id);
            let mut reach = KeepHereReach::NothingSynced;
            let checked =
                self.review_person_sync_change(conn, name, items, true, |candidates, differ| {
                    if differ {
                        reach = KeepHereReach::OthersKeepTheirs;
                    } else if !candidates.is_empty() {
                        reach = KeepHereReach::DeletesCopies;
                    }
                    Ok(())
                })?;
            Ok(checked.map(|()| reach))
        })?
    }

    pub(in crate::store) fn check_keep_here_sync_change_tx(
        &self,
        conn: &Connection,
        name: SyncName<'_>,
        expected: Option<&[SyncResolveCandidate]>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        self.review_person_sync_change(conn, name, expected, true, |_, _| Ok(()))
    }

    /// Whether a live item of this name holds another value than the row here.
    pub(in crate::store) fn sync_values_differ(
        &self,
        conn: &Connection,
        name: SyncName<'_>,
    ) -> rusqlite::Result<bool> {
        let item_name = ItemName::of(conn, name)?;
        let retained = apply::load_retained(conn, &self.key)?;
        let live = read_live(conn, &self.key, "", &retained)?;
        let current = sync_local::row_value(conn, &self.key, item_name.as_name())?;
        Ok(live
            .by_name
            .get(&item_name)
            .is_some_and(|candidates| differs(&item_name, candidates.iter(), &current)))
    }

    /// Prepare the notes for a change that keeps the name on this computer only. The
    /// other computers delete their copies of the value kept here. While the values
    /// differ nobody chose one, so no note is written against theirs.
    pub(in crate::store) fn prepare_keep_here_sync_change_tx(
        &self,
        tx: &Transaction<'_>,
        name: SyncName<'_>,
        expected: Option<&[SyncResolveCandidate]>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let name = ItemName::of(tx, name)?;
        let name = name.as_name();
        self.review_person_sync_change(tx, name, expected, true, |candidates, differ| {
            if differ {
                rebuild_live_peer_refs(tx, name, [])
            } else {
                rebuild_live_peer_refs(tx, name, live_peers(candidates))
            }
        })
    }

    /// Whether a person's change to this name reaches other computers: the name has
    /// live sync items and this computer's row still takes part in sync. This is the
    /// same test that makes [`Self::check_person_sync_change_tx`] require a set.
    pub(in crate::store) fn has_live_sync_items(
        &self,
        conn: &Connection,
        name: SyncName<'_>,
    ) -> rusqlite::Result<bool> {
        if !sync_schema_present(conn)? {
            return Ok(false);
        }
        let Some(own_box) = own_box(conn)? else {
            return Ok(false);
        };
        let item_name = ItemName::of(conn, name)?;
        let retained = apply::load_retained(conn, &self.key)?;
        let live = read_live(conn, &self.key, &own_box, &retained)?;
        if !live.needs_update(&item_name)
            && live
                .by_name
                .get(&item_name)
                .is_none_or(|candidates| candidates.is_empty())
        {
            return Ok(false);
        }
        Ok(!matches!(
            sync_local::row_value(conn, &self.key, item_name.as_name())?,
            sync_local::RowValue::Ineligible
        ))
    }

    pub(in crate::store) fn prepare_person_sync_change_tx(
        &self,
        tx: &Transaction<'_>,
        name: SyncName<'_>,
        expected: Option<&[SyncResolveCandidate]>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let name = ItemName::of(tx, name)?;
        let name = name.as_name();
        self.review_person_sync_change(tx, name, expected, false, |candidates, _| {
            rebuild_live_peer_refs(tx, name, live_peers(candidates))
        })
    }

    /// A receipt for one local creation cannot authorize deleting another sync item.
    pub(in crate::store) fn prepare_key_take_back_sync_change_tx(
        &self,
        tx: &Transaction<'_>,
        id: &str,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        if !sync_schema_present(tx)? {
            return Ok(Ok(()));
        }
        let name = SyncName::Credential(id);
        if let Some(own_box) = own_box(tx)? {
            let item = ItemName::of(tx, name)?;
            let retained = apply::load_retained(tx, &self.key)?;
            let live = read_live(tx, &self.key, &own_box, &retained)?;
            if live.needs_update(&item) {
                return Ok(Err(StoreOpError::NotFound));
            }
            if let Some(candidates) = live.by_name.get(&item) {
                match candidates.as_slice() {
                    [only]
                        if only.stream.is_none() && backings(tx)?.get(&item) == Some(&only.id) => {}
                    [] => {}
                    _ => return Ok(Err(StoreOpError::NotFound)),
                }
            }
        }
        // Even a stale cached peer reference must not turn this into a peer deletion.
        rebuild_live_peer_refs(tx, name, std::iter::empty())?;
        Ok(Ok(()))
    }

    fn review_person_sync_change(
        &self,
        tx: &Connection,
        name: SyncName<'_>,
        expected: Option<&[SyncResolveCandidate]>,
        keeps_here: bool,
        prepare: impl FnOnce(&[Candidate<'_>], bool) -> rusqlite::Result<()>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let unsynced = || {
            if expected.is_some() {
                Err(StoreOpError::SyncChangeStale)
            } else {
                Ok(())
            }
        };
        if !sync_schema_present(tx)? {
            return Ok(unsynced());
        }
        let Some(own_box) = own_box(tx)? else {
            return Ok(unsynced());
        };
        let item_name = ItemName::of(tx, name)?;
        let name = item_name.as_name();
        let retained = apply::load_retained(tx, &self.key)?;
        let live = read_live(tx, &self.key, &own_box, &retained)?;
        if live.needs_update(&item_name) && self.row_syncs(tx, name)? {
            return Ok(Err(StoreOpError::SyncUpdateNeeded));
        }
        let Some(candidates) = live.by_name.get(&item_name) else {
            if expected.is_none() {
                prepare(&[], false)?;
            }
            return Ok(unsynced());
        };
        let current = sync_local::row_value(tx, &self.key, name)?;
        if matches!(current, sync_local::RowValue::Ineligible) {
            return Ok(unsynced());
        }
        let Some(expected) = expected else {
            // A request without a set uses the form that predates reviewed sets. Say
            // so when the name exists here, so the client can ask for an update; a
            // name with no local row keeps the uniform `not_found`.
            return Ok(Err(if matches!(current, sync_local::RowValue::Missing) {
                StoreOpError::SyncChangeStale
            } else {
                StoreOpError::SyncChangeOutdated
            }));
        };
        if !(valid_sync_items(expected) && resolve::matches_live_items(candidates, expected)) {
            return Ok(Err(StoreOpError::SyncChangeStale));
        }
        let differ = if keeps_here {
            differs(&item_name, candidates.iter(), &current)
        } else {
            refuse_person_change_on_conflict(candidates)
        };
        // This vault can also be the one that looks after a removed computer's value.
        // Leaving sync would delete that value everywhere, so it needs a choice.
        let own = candidates.iter().filter(|c| c.stream.is_none());
        if differ && !(keeps_here && !differs(&item_name, own, &current)) {
            return Ok(Err(StoreOpError::SyncConflictUnresolved { count: 1 }));
        }
        prepare(candidates, differ)?;
        Ok(Ok(()))
    }

    /// Whether a row of this name takes part in sync, or would if there were one.
    pub(super) fn row_syncs(
        &self,
        conn: &Connection,
        name: SyncName<'_>,
    ) -> rusqlite::Result<bool> {
        let name = ItemName::of(conn, name)?;
        Ok(!matches!(
            sync_local::row_value(conn, &self.key, name.as_name())?,
            sync_local::RowValue::Ineligible
        ))
    }

    /// Whether this computer must be updated before it can change this name.
    pub(in crate::store) fn sync_update_needed(
        &self,
        conn: &Connection,
        name: SyncName<'_>,
    ) -> rusqlite::Result<bool> {
        if !sync_schema_present(conn)? || recorded_waiting(conn)?.is_empty() {
            return Ok(false);
        }
        let item_name = ItemName::of(conn, name)?;
        let retained = apply::load_retained(conn, &self.key)?;
        Ok(read_live(conn, &self.key, "", &retained)?.needs_update(&item_name))
    }

    /// Refuse a change of this name here while a newer vault's value of it waits for an
    /// update of this computer.
    pub fn check_sync_update_needed(&self, domain: &str, id: &str) -> Result<(), StoreOpError> {
        self.store.with_read(|conn| {
            let name = Domain::from_db(domain)?.name(id);
            Ok(
                if self.sync_update_needed(conn, name)? && self.row_syncs(conn, name)? {
                    Err(StoreOpError::SyncUpdateNeeded)
                } else {
                    Ok(())
                },
            )
        })?
    }

    /// Marking a synced row for this computer only drops the items of its name, so it waits
    /// for an update like any other change. A name without a row here can still get a new
    /// key that is marked from the start.
    pub(in crate::store) fn check_mark_here_tx(
        &self,
        conn: &Connection,
        name: SyncName<'_>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let name = ItemName::of(conn, name)?;
        let name = name.as_name();
        let refused = self.sync_update_needed(conn, name)?
            && !matches!(
                sync_local::row_value(conn, &self.key, name)?,
                sync_local::RowValue::Missing | sync_local::RowValue::Ineligible
            );
        Ok(if refused {
            Err(StoreOpError::SyncUpdateNeeded)
        } else {
            Ok(())
        })
    }

    /// The live versions a delete statement for this synced secret must name.
    /// `Ok(None)` means the name is not synced. `Ok(Some(Err(..)))` means that the signed
    /// answer would be refused, because its live versions hold different values or this
    /// computer needs an update first, so no statement is issued.
    pub(in crate::store) fn secret_sync_items_from_snapshot(
        &self,
        conn: &Connection,
        name: &str,
    ) -> rusqlite::Result<Option<Result<Vec<SyncResolveCandidate>, StoreOpError>>> {
        Ok(inventory_from_snapshot(conn, &self.key, Domain::Secret)?
            .remove(name)
            .map(|row| match row.person_change_refusal() {
                Some(refusal) => Err(refusal),
                None => Ok(row.live.reviewed_items()),
            }))
    }

    /// Take in what an earlier build had to leave waiting and this one reads. Returns
    /// `None` if there is nothing new, and otherwise the credentials it changed. The
    /// retained lists may have changed then.
    pub(super) fn settle_readable_tx(
        &self,
        tx: &Transaction<'_>,
        own_box: &str,
        retained: &[Retained],
    ) -> rusqlite::Result<Option<Vec<String>>> {
        if !waiting_became_readable(tx, &self.key, own_box, retained)? {
            return Ok(None);
        }
        let now = now_ms();
        apply::remember_notes_tx(tx, retained, now)?;
        super::handover::take_over_set_aside_tx(tx, &self.key, retained, now)?;
        let retained = apply::load_retained(tx, &self.key)?;
        self.sync_materialize_tx(tx, &retained, own_box, None, now)
            .map(Some)
    }

    pub(super) fn sync_materialize_tx(
        &self,
        tx: &Transaction<'_>,
        retained: &[Retained],
        own_box: &str,
        source: Option<&SyncReadContext<'_>>,
        now: i64,
    ) -> rusqlite::Result<Vec<String>> {
        self.note_stale_sync_copies_tx(tx, retained, own_box, now)?;
        let mut live = read_live(tx, &self.key, own_box, retained)?;
        for candidates in live.by_name.values_mut() {
            let mut dropped = BTreeSet::new();
            for (candidate, winner) in groups(candidates) {
                if candidate.id != winner.id
                    && candidate.stream.is_none()
                    && winner.stream.is_none()
                {
                    retire_owned_item_tx(tx, &candidate.id)?;
                    dropped.insert(candidate.id.clone());
                }
            }
            candidates.retain(|candidate| !dropped.contains(&candidate.id));
        }
        record_waiting_tx(tx, &live)?;
        tx.execute("DELETE FROM sync_live_peer_refs", [])?;
        let mut insert = tx.prepare(
            "INSERT INTO sync_live_peer_refs (domain, name, item_id, version, owner) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for (name, candidates) in &live.by_name {
            let sync_name = name.as_name();
            let (domain, id) = sync_name.parts();
            for candidate in candidates
                .iter()
                .filter(|candidate| candidate.stream.is_some())
            {
                insert.execute(params![
                    domain,
                    id,
                    candidate.id,
                    sql_i64(candidate.version)?,
                    candidate.owner
                ])?;
            }
        }
        let backing = backings(tx)?;
        let names = backing
            .keys()
            .chain(live.by_name.keys())
            .collect::<BTreeSet<_>>();
        let mut updated_credentials = Vec::new();
        let mut collisions = BTreeSet::new();
        for name in names {
            let candidates = live
                .by_name
                .get(name)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let backing = backing.get(name);
            let current = sync_local::row_value(tx, &self.key, name.as_name())?;
            if matches!(current, sync_local::RowValue::Ineligible) {
                for peer in candidates.iter().filter_map(|candidate| candidate.stream) {
                    collisions.insert((peer.fingerprint.clone(), peer.stream_key.clone()));
                }
                continue;
            }
            let held = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_held_rows WHERE domain = ?1 AND name = ?2)",
                params![name.as_name().parts().0, name.id],
                |r| r.get::<_, bool>(0),
            )?;
            let mut can_remove = backing.is_some_and(|id| !live.unavailable.contains(id));
            let wait = if name.domain == Domain::Secret {
                super::replacement::Wait::read(tx, &name.id)?
            } else {
                None
            };
            let unreadable = live.waiting_names.contains(name);
            let served = if unreadable && wait.is_none() {
                // An item that can't be read neither deletes nor switches a row, and may be
                // what replaced the row's value. So only the item that the row holds still
                // changes it, or another one while there is no row at all.
                let own = candidates
                    .iter()
                    .find(|candidate| Some(&candidate.id) == backing);
                own.or_else(|| {
                    let empty =
                        backing.is_none() && matches!(current, sync_local::RowValue::Missing);
                    candidates.first().filter(|_| empty)
                })
            } else {
                served(candidates, backing, || eligible_value(name, &current))
            };
            if served.is_none() {
                let wait = match (wait, &current) {
                    (None, sync_local::RowValue::Eligible { .. })
                        if !held && name.domain == Domain::Secret && candidates.is_empty() =>
                    {
                        super::replacement::Wait::start(tx, retained, &name.id)?
                    }
                    (wait, _) => wait,
                };
                if let Some(wait) = wait {
                    if !wait.deletion(tx, retained, source, name)? {
                        continue;
                    }
                    can_remove = true;
                } else if unreadable {
                    continue;
                }
            }
            if !held
                && self.sync_materialize_name_tx(
                    tx,
                    name,
                    served,
                    &current,
                    ApplyRow {
                        can_remove,
                        writer_box: Some(
                            source
                                .map(|ctx| ctx.writer_box)
                                .or_else(|| served.map(|candidate| candidate.owner))
                                .unwrap_or(own_box),
                        ),
                        now,
                    },
                )?
                && name.domain == Domain::Credential
            {
                updated_credentials.push(name.id.clone());
            }
        }
        for peer in retained {
            if peer.list.is_none() {
                set_active_once(
                    tx,
                    &peer.fingerprint,
                    &peer.stream_key,
                    "retained_unreadable",
                )?;
            }
        }
        keep_conditions_tx(tx, "ineligible_collision", &collisions)?;
        Ok(updated_credentials)
    }

    pub(in crate::store) fn sync_uncover_collision_tx(
        &self,
        tx: &Transaction<'_>,
        name: SyncName<'_>,
    ) -> rusqlite::Result<()> {
        let (domain, id) = name.parts();
        let exists = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_live_peer_refs WHERE domain = ?1 AND name = ?2)",
            params![domain, id],
            |r| r.get::<_, bool>(0),
        )?;
        if !exists {
            return Ok(());
        }
        if let Some(own_box) = own_box(tx)? {
            let retained = apply::load_retained(tx, &self.key)?;
            self.sync_materialize_tx(tx, &retained, &own_box, None, now_ms())?;
        }
        Ok(())
    }
}

pub(super) struct ApplyRow<'a> {
    pub(super) can_remove: bool,
    pub(super) writer_box: Option<&'a str>,
    pub(super) now: i64,
}

impl EncryptedStore {
    pub(super) fn sync_remove_abandoned_backing_tx(
        &self,
        tx: &Transaction<'_>,
        item: &LiveOwnedItem,
        own_box: &str,
        now: i64,
    ) -> rusqlite::Result<bool> {
        let name = item.name.as_name();
        let (domain, id) = name.parts();
        let backs_row = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_name_backing WHERE domain = ?1 AND name = ?2 AND item_id = ?3)",
            params![domain, id, item.id],
            |r| r.get::<_, bool>(0),
        )?;
        if !backs_row {
            return Ok(false);
        }
        let current = sync_local::row_value(tx, &self.key, name)?;
        if matches!(current, sync_local::RowValue::Ineligible) {
            return Ok(false);
        }
        self.sync_materialize_name_tx(
            tx,
            &item.name,
            None,
            &current,
            ApplyRow {
                can_remove: true,
                writer_box: Some(own_box),
                now,
            },
        )
    }

    pub(super) fn sync_materialize_name_tx(
        &self,
        tx: &Transaction<'_>,
        name: &ItemName,
        winner: Option<&Candidate<'_>>,
        current: &sync_local::RowValue,
        apply: ApplyRow<'_>,
    ) -> rusqlite::Result<bool> {
        use sync_local::RowValue;
        let id = name.id.as_str();
        let Some(winner) = winner else {
            if !apply.can_remove {
                return Ok(false);
            }
            let changed = match name.domain {
                Domain::Credential => {
                    if is_switched_off(tx, id)? {
                        edit_switched_off_tx(tx, |ids| ids.insert(id.to_owned()))?;
                    }
                    credentials::remove_credential_rows_tx(self, tx, id)?.is_some()
                }
                Domain::Secret => match local_programs::row_name(tx, id)? {
                    Some(row) => delete_secret_tx(self, tx, row, apply.now)?,
                    None => false,
                },
            };
            let sync_name = name.as_name();
            let (domain, id) = sync_name.parts();
            tx.execute(
                "DELETE FROM sync_name_backing WHERE domain = ?1 AND name = ?2",
                params![domain, id],
            )?;
            if let Some(writer_box) = apply.writer_box.filter(|_| changed) {
                self.sync_row_audit(tx, name.as_name(), writer_box, AuditOp::SyncApply)?;
            }
            return Ok(changed);
        };
        let current_value = eligible_value(name, current);
        let changed = match &winner.value {
            SyncValue::Credential(value) => {
                let old_value = match &current_value {
                    Some(SyncValue::Credential(old)) => Some(old.as_ref()),
                    _ => None,
                };
                self.sync_credential_tx(tx, id, winner, value, old_value, apply.now)?
            }
            SyncValue::Secret(scope, material, members) => {
                if let Some(row) = local_programs::row_name(tx, id)? {
                    if let Some(changed) = self.continue_synced_secret_tx(
                        tx,
                        row,
                        winner,
                        current_value.as_ref(),
                        apply.now,
                    )? {
                        changed
                    } else {
                        delete_secret_tx(self, tx, row, apply.now)?;
                        let incarnation =
                            self.sync_create_secret_tx(tx, row, scope, material, apply.now)?;
                        super::secret_members::install(
                            tx,
                            &incarnation,
                            scope,
                            &winner.id,
                            winner.version,
                            members.as_ref(),
                        )?;
                        if let Some((_, machine)) = local_programs::split_address(id) {
                            local_programs::bind_row_tx(tx, &incarnation, machine)?;
                        }
                        true
                    }
                } else {
                    // Another computer's secret for a local program gets no row, so nothing
                    // here can use it. It is listed from its item.
                    false
                }
            }
            // Never a candidate, so it can't be the one served.
            SyncValue::Waiting(_) => return Ok(false),
        };
        associate_backing_tx(tx, name.as_name(), &winner.id)?;
        match &winner.value {
            SyncValue::Credential(value) => {
                remember_credential_lineage(tx, id, Some(value.effective_lineage(&winner.id)))?;
            }
            SyncValue::Secret(..) => super::replacement::finish(tx, id)?,
            SyncValue::Waiting(_) => {}
        }
        if let Some(writer_box) = apply.writer_box.filter(|_| changed) {
            let op = if matches!(current, RowValue::Unreadable) {
                AuditOp::SyncRepair
            } else {
                AuditOp::SyncApply
            };
            self.sync_row_audit(tx, name.as_name(), writer_box, op)?;
        }
        Ok(changed)
    }

    pub(super) fn sync_row_audit(
        &self,
        tx: &Transaction<'_>,
        name: SyncName<'_>,
        owner: &str,
        op: AuditOp,
    ) -> rusqlite::Result<()> {
        let target = match name {
            SyncName::Credential(id) => id.to_owned(),
            SyncName::Secret(name) => format!("secret|{name}"),
        };
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op,
                credential_id: Some(target),
                payload_hash: None,
                actor: format!("sync:{owner}"),
                alarm: None,
            },
        )?;
        Ok(())
    }

    fn sync_create_secret_tx(
        &self,
        tx: &Transaction<'_>,
        name: &str,
        scope: &SecretScope,
        material: &SecretMaterial,
        now: i64,
    ) -> rusqlite::Result<String> {
        let incarnation = mint_sync_id()?;
        let blob = agent_secret::seal(&self.key, &incarnation, name, scope, material)
            .map_err(|_| rusqlite_err("sync secret seal failed"))?;
        let scope_json = scope
            .scope_json()
            .map_err(|_| rusqlite_err("sync scope encoding failed"))?;
        let (host, prefix, location, origin) = store_agent_secrets::phone::columns(scope);
        tx.execute(
            "INSERT INTO agent_secrets (name, kind, incarnation, state, host, path_prefix, location, origin,
             record_version, key_id, envelope, created_at_ms, scope_json) VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7, 1, ?8, ?9, ?10, ?11)",
            params![name, scope.kind(), incarnation, host, prefix, location, origin, self.key_id.to_hex(), blob, now, scope_json],
        )?;
        crate::store::secret_coverage::seed_rules(tx, &incarnation, scope)?;
        Ok(incarnation)
    }

    fn sync_credential_tx(
        &self,
        tx: &Transaction<'_>,
        id: &str,
        winner: &Candidate<'_>,
        next: &CredentialValue,
        old: Option<&CredentialValue>,
        now: i64,
    ) -> rusqlite::Result<bool> {
        let defaults;
        let categories = if let Some(categories) = &next.categories {
            categories
        } else {
            defaults = if next.gateway.is_some() {
                vec!["llm-gateway".to_owned()]
            } else {
                registered_providers::category_defaults(tx, id)?
            };
            &defaults
        };
        let existing = old.filter(|old| old.record.kind == next.record.kind);
        let mut record = next.record.clone();
        record.identity.account_id.clone_from(&next.account_id);
        if let Some(old) = existing {
            let equal_payload = old.record.payload == record.payload;
            if equal_payload
                && old.record.expires_at_ms == record.expires_at_ms
                && old.record.resource == record.resource
                && old.categories.as_ref() == Some(categories)
                && old.label == next.label
                && old.provider_ids == next.provider_ids
                && old.gateway == next.gateway
                && old.plan == next.plan
                && old.charge_basis == next.charge_basis
                // An item without an account id doesn't say that there is none.
                && (next.account_id.is_none() || old.account_id == next.account_id)
            {
                return Ok(false);
            }
            let (version, blob, incarnation): (u64, Vec<u8>, String) = tx.query_row(
                "SELECT record_version, envelope, incarnation FROM credentials WHERE credential_id = ?1",
                [id],
                |r| Ok((get_sql_uint(r, 0)?, r.get(1)?, r.get(2)?)),
            )?;
            let old = envelope::open(
                &self.key,
                &blob,
                &RecordBinding {
                    credential_id: id,
                    record_version: version,
                },
            )
            .ok()
            .and_then(|bytes| VaultRecord::decode(&bytes).ok())
            .ok_or_else(|| rusqlite_err("sync credential disappeared during apply"))?;
            record.record_version = version
                .checked_add(1)
                .ok_or_else(|| rusqlite_err("sync credential version exhausted"))?;
            record.source.clone_from(&old.source);
            if equal_payload {
                record.identity =
                    account_id::received_identity(old.identity.clone(), &next.account_id);
                record.detected_plan.clone_from(&old.detected_plan);
                record.detected_plan_tier_observed_at_ms = old.detected_plan_tier_observed_at_ms;
            }
            let blob = self
                .seal_record(id, &record)
                .map_err(|_| rusqlite_err("sync credential seal failed"))?;
            if !equal_payload {
                let continues = credential_backing(tx, id)?.is_some_and(|(item, lineage)| {
                    item == winner.id || next.lineage.as_deref() == Some(lineage.as_str())
                });
                self.finish_flow_pin_replacement(
                    tx,
                    crate::store::flow_entries::FlowPinChange {
                        id,
                        old_incarnation: &incarnation,
                        new_incarnation: &incarnation,
                        previous: continues.then_some(&old),
                        next: &record,
                        actor: &format!("sync:{}", winner.owner),
                    },
                )?;
                self.end_transfers_of_changed_credential_tx(tx, id)?;
            }
            // The state is this computer's own. Only a person here switches a key back
            // on, and only a new value ends `needs_reauth`.
            tx.execute(
                "UPDATE credentials SET record_version = ?2, key_id = ?3, envelope = ?4, updated_at_ms = ?5,
                     state = CASE WHEN ?6 OR state = 'retired' THEN state ELSE 'active' END,
                     stale_pending = CASE WHEN ?6 THEN stale_pending ELSE 0 END
                 WHERE credential_id = ?1",
                params![id, sql_i64(record.record_version)?, self.key_id.to_hex(), blob, now, equal_payload],
            )?;
            write_token_end_tx(tx, id, &record)?;
            credentials::write_mcp_resource(tx, id, &record)?;
            if !equal_payload {
                clear_intent_tx(tx, id)?;
                delete_local_condition_tx(tx, id)?;
            }
            if existing.and_then(|old| old.categories.as_ref()) != Some(categories) {
                tx.execute(
                    "DELETE FROM credential_categories WHERE credential_id = ?1",
                    [id],
                )?;
                for category in categories {
                    tx.execute(
                        "INSERT INTO credential_categories VALUES (?1, ?2)",
                        params![id, category],
                    )?;
                }
                bump_grants_generation_tx(tx)?;
            }
        } else {
            let switched_off =
                is_switched_off(tx, id)? | edit_switched_off_tx(tx, |ids| ids.remove(id))?;
            credentials::remove_credential_rows_tx(self, tx, id)?;
            self.insert_prepared_record_in_tx(tx, id, &record, now, Some(categories))?
                .map_err(|_| rusqlite_err("sync credential insert failed"))?;
            tx.execute(
                "UPDATE credentials SET created_by = ?2 WHERE credential_id = ?1",
                params![id, format!("sync:{}", winner.owner)],
            )?;
            if switched_off {
                tx.execute(
                    "UPDATE credentials SET state = 'retired' WHERE credential_id = ?1",
                    [id],
                )?;
            }
        }
        tx.execute(
            "DELETE FROM sync_credential_labels WHERE credential_id = ?1",
            [id],
        )?;
        if let Some(label) = &next.label {
            insert_credential_label_tx(tx, id, label)?;
        }
        tx.execute(
            "DELETE FROM credential_provider_ids WHERE credential_id = ?1",
            [id],
        )?;
        insert_credential_provider_ids_tx(tx, id, &next.provider_ids)?;
        tx.execute(
            "DELETE FROM credential_gateway_settings WHERE credential_id = ?1",
            [id],
        )?;
        if let Some(gateway) = &next.gateway {
            let headers = Zeroizing::new(
                serde_json::to_string(&gateway.headers)
                    .map_err(|_| rusqlite_err("sync gateway encoding failed"))?,
            );
            super::super::gateway::insert_gateway_settings_tx(tx, id, gateway, &headers)?;
        }
        let old_plan = plan_parts(existing.and_then(|old| old.plan.as_ref()));
        let next_plan = plan_parts(next.plan.as_ref());
        if old_plan != next_plan {
            metadata::write_plan_row_tx(
                tx,
                MetadataTables::Local,
                id,
                old_plan.0,
                next_plan,
                read_schema_version(tx)?,
            )?;
        }
        if existing.and_then(|old| old.charge_basis.as_ref()) != next.charge_basis.as_ref() {
            charge_basis_store::write_charge_setting_tx(
                tx,
                id,
                next.charge_basis.as_ref().map(|setting| setting.basis),
                next.charge_basis
                    .as_ref()
                    .and_then(|setting| setting.allowance.as_ref()),
            )?;
        }
        Ok(true)
    }
}

pub(in crate::store) fn insert_credential_label_tx(
    tx: &Transaction<'_>,
    id: &str,
    label: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO sync_credential_labels (credential_id, label) VALUES (?1, ?2)",
        params![id, label],
    )?;
    Ok(())
}

pub(in crate::store) fn insert_credential_provider_ids_tx(
    tx: &Transaction<'_>,
    id: &str,
    providers: &[String],
) -> rusqlite::Result<()> {
    for provider in providers {
        tx.execute(
            "INSERT INTO credential_provider_ids (credential_id, provider_id) VALUES (?1, ?2)",
            params![id, provider],
        )?;
    }
    Ok(())
}

/// Credentials a person switched off here whose rows sync then removed. Another
/// computer's edit can arrive as a removal first and a new item later, so the
/// choice has to outlive the row. A local write of the name ends it.
const SWITCHED_OFF: &str = "sync.switched_off";

fn is_switched_off(conn: &Connection, id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1 AND state = 'retired')",
        [id],
        |r| r.get(0),
    )
}

fn edit_switched_off_tx(
    tx: &Transaction<'_>,
    edit: impl FnOnce(&mut BTreeSet<String>) -> bool,
) -> rusqlite::Result<bool> {
    let mut ids: BTreeSet<String> = federation_store::read_setting(tx, SWITCHED_OFF)?
        .and_then(|stored| serde_json::from_str(&stored).ok())
        .unwrap_or_default();
    let changed = edit(&mut ids);
    if changed {
        let stored = serde_json::to_string(&ids)
            .map_err(|_| rusqlite_err("could not encode switched-off credentials"))?;
        federation_store::write_setting_tx(tx, SWITCHED_OFF, &stored)?;
    }
    Ok(changed)
}

/// A person or module on this computer wrote the credential, so its new row stands.
pub(in crate::store) fn forget_switched_off_tx(
    tx: &Transaction<'_>,
    id: &str,
) -> rusqlite::Result<()> {
    // The person's write must not fail over this leftover.
    let _ = edit_switched_off_tx(tx, |ids| ids.remove(id));
    Ok(())
}

fn delete_secret_tx(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    name: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    let incarnation: Option<String> = tx
        .query_row(
            "SELECT incarnation FROM agent_secrets WHERE name = ?1",
            [name],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(incarnation) = incarnation {
        store_agent_secrets::delete_synced_secret_rows_tx(store, tx, name, &incarnation, now)?;
        Ok(true)
    } else {
        Ok(false)
    }
}
