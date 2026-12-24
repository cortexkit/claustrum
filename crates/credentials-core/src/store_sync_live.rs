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
}

#[derive(PartialEq, Eq)]
pub(super) struct CredentialValue {
    record: VaultRecord,
    label: Option<String>,
    categories: Option<Vec<String>>,
    provider_ids: Vec<String>,
    gateway: Option<crate::gateway::GatewaySettings>,
    plan: Option<SyncPlan>,
    charge_basis: Option<charge_basis_store::SyncChargeBasis>,
    account_id: Option<String>,
}

#[derive(PartialEq, Eq)]
pub(super) enum SyncValue {
    Credential(Box<CredentialValue>),
    Secret(SecretScope, SecretMaterial),
    /// A complete secret whose scope this build's rules can't read: one from a newer vault,
    /// or an address that isn't allowed any more. It is kept and passed on unchanged, but
    /// never installed, until a build that reads it takes it in.
    Waiting(Value),
}

impl SyncValue {
    pub(super) fn equal_group(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Credential(a), Self::Credential(b)) => {
                a.record.kind == b.record.kind && a.record.payload == b.record.payload
            }
            (Self::Secret(a_scope, a_material), Self::Secret(b_scope, b_material)) => {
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

    /// Whether two copies of one item version agree. A writer leaves the account id out
    /// for a vault that hasn't declared that it reads it, so one version can arrive both
    /// with and without it. Two different account ids are still a difference.
    pub(super) fn same_version_value(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Credential(a), Self::Credential(b))
                if a.account_id.is_none() || b.account_id.is_none() =>
            {
                a.equal_but_for_account_id(b)
            }
            _ => self == other,
        }
    }
}

impl CredentialValue {
    fn equal_but_for_account_id(&self, other: &Self) -> bool {
        self.record == other.record
            && self.label == other.label
            && self.categories == other.categories
            && self.provider_ids == other.provider_ids
            && self.gateway == other.gateway
            && self.plan == other.plan
            && self.charge_basis == other.charge_basis
    }
}

pub(super) fn kind_changed(old: &Value, new: &Value) -> bool {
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
}

fn decode_scope(kind: &str, projected: &Value) -> Option<SecretScope> {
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
    #[cfg(test)]
    if WITHOUT_PORT_RULES.get() && scope.names_port_or_address() {
        return None;
    }
    (scope.use_fields() == *projected).then_some(scope)
}

pub(super) fn decode_value(name: &ItemName, value: &Value) -> Option<SyncValue> {
    let id = name.id.as_str();
    match name.domain {
        Domain::Credential => {
            let fields = CredentialFields::deserialize(value).ok()?;
            let reserved_token_id = id.starts_with("tokenkey:");
            if reserved_token_id != (fields.kind == CredentialKind::TokenKey)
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
            })))
        }
        Domain::Secret => {
            let fields = SecretFields::deserialize(value).ok()?;
            if !matches!(fields.kind, "agent_api_key" | "site_login")
                || agent_secret::validate_name(id).is_err()
            {
                return None;
            }
            let frame = crate::secret::Secret::new(STANDARD.decode(fields.material).ok()?);
            let material = agent_secret::decode_deposit_plaintext(fields.kind, &frame).ok()?;
            let Some(scope) = decode_scope(fields.kind, &fields.scope) else {
                // One secret this build can't read must not make it refuse the whole list.
                agent_secret::validate_material(&material).ok()?;
                return fields
                    .scope
                    .is_object()
                    .then(|| SyncValue::Waiting(value.clone()));
            };
            agent_secret::validate_material_for_scope(&scope, &material).ok()?;
            Some(SyncValue::Secret(scope, material))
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
    let decoded = decode_value(name, &value)?;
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
}

impl SyncInventory {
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

type ByName<'a> = BTreeMap<ItemName, Vec<Candidate<'a>>>;

#[derive(Default)]
pub(super) struct Live<'a> {
    pub(super) by_name: ByName<'a>,
    unavailable: BTreeSet<String>,
    /// The items among `unavailable` that a later build may be able to read.
    waiting: BTreeSet<String>,
}

impl Live<'_> {
    /// Hand back a value this build can serve; note one that waits for a later build.
    fn installable(&mut self, item_id: &str, value: SyncValue) -> Option<SyncValue> {
        if matches!(value, SyncValue::Waiting(_)) {
            self.waiting.insert(item_id.to_owned());
            return None;
        }
        Some(value)
    }
}

/// The ids of received or own secrets that this build could not read when it last
/// installed the live items.
const WAITING_SECRETS: &str = "sync.waiting_secrets";

fn recorded_waiting(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    Ok(federation_store::read_setting(conn, WAITING_SECRETS)?
        .and_then(|stored| serde_json::from_str(&stored).ok())
        .unwrap_or_default())
}

fn record_waiting_tx(tx: &Transaction<'_>, waiting: &BTreeSet<String>) -> rusqlite::Result<()> {
    if recorded_waiting(tx)? != *waiting {
        let stored = serde_json::to_string(waiting)
            .map_err(|_| rusqlite_err("could not encode waiting sync secrets"))?;
        federation_store::write_setting_tx(tx, WAITING_SECRETS, &stored)?;
    }
    Ok(())
}

/// Whether this build reads a secret that an earlier one had to leave waiting.
fn waiting_became_readable(
    conn: &Connection,
    key: &MasterKey,
    own_box: &str,
    retained: &[Retained],
) -> rusqlite::Result<bool> {
    let recorded = recorded_waiting(conn)?;
    Ok(!recorded.is_empty()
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
        let opened = item.open(key).map(|(_, value)| value);
        if let Some(value) = opened.and_then(|value| live.installable(&item.id, value)) {
            live.by_name.entry(item.name).or_default().push(Candidate {
                id: item.id,
                owner: own_box,
                version: item.version,
                created_at_ms: item.created_at_ms,
                stream: None,
                from: item.from.map(|from| from.item_id),
                value,
            });
        } else {
            live.unavailable.insert(item.id);
        }
    }
    for peer in retained {
        if let Some(list) = &peer.list {
            for item in &list.items {
                if local_only.contains(item.name.domain, &item.name.id)
                    || suppressed(&item.item_id, item.version)
                {
                    continue;
                }
                let decoded = decode_value(&item.name, &item.value);
                if let Some(value) =
                    decoded.and_then(|value| live.installable(&item.item_id, value))
                {
                    live.by_name
                        .entry(item.name.clone())
                        .or_default()
                        .push(Candidate {
                            id: item.item_id.clone(),
                            owner: &item.owner,
                            version: item.version,
                            created_at_ms: item.created_at_ms,
                            stream: Some(peer),
                            from: item.from.as_ref().map(|from| from.item_id.clone()),
                            value,
                        });
                } else {
                    live.unavailable.insert(item.item_id.clone());
                }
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
            .and_then(|value| decode_value(name, &value)),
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

fn backings(conn: &Connection) -> rusqlite::Result<BTreeMap<ItemName, String>> {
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
    let live = read_live(conn, key, &own_box, &retained)?;
    for (name, candidates) in live.by_name {
        if name.domain != domain {
            continue;
        }
        let Some(backing) = backing.get(&name) else {
            continue;
        };
        let blocks_person_change = refuse_person_change_on_conflict(&candidates);
        let conflict = (has_different_values(&candidates)
            && candidates.iter().any(|candidate| candidate.id == *backing))
        .then(|| SyncConflict {
            candidates: candidates
                .iter()
                .map(|candidate| SyncCandidate {
                    in_use: candidate.id == *backing,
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
                in_use: candidate.id == *backing,
                item_id: candidate.id,
                version: candidate.version,
                owner: candidate.owner.to_owned(),
                created_at_ms: candidate.created_at_ms,
            })
            .collect();
        items.sort_unstable_by(|a, b| a.item_id.cmp(&b.item_id));
        inventory.insert(
            name.id,
            SyncRowInventory {
                live: SyncInventory { items },
                conflict,
                blocks_person_change,
            },
        );
    }
    Ok(inventory)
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
                .map(|row| row.live.reviewed_items()),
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
                    .map(|row| row.live.reviewed_items()),
            )
        })?)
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
                let readable = waiting_became_readable(tx, &self.key, &own_box, &retained)?;
                let mut updated = if revived || readable {
                    self.sync_materialize_tx(tx, &retained, &own_box, None, now_ms())?
                } else {
                    Vec::new()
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
        let (domain, id) = name.parts();
        let item_name = ItemName {
            domain: Domain::from_db(domain)?,
            id: id.into(),
        };
        let retained = apply::load_retained(conn, &self.key)?;
        let live = read_live(conn, &self.key, "", &retained)?;
        let current = sync_local::row_value(conn, &self.key, name)?;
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
        let (domain, id) = name.parts();
        let item_name = ItemName {
            domain: Domain::from_db(domain)?,
            id: id.into(),
        };
        let retained = apply::load_retained(conn, &self.key)?;
        let live = read_live(conn, &self.key, &own_box, &retained)?;
        if live
            .by_name
            .get(&item_name)
            .is_none_or(|candidates| candidates.is_empty())
        {
            return Ok(false);
        }
        Ok(!matches!(
            sync_local::row_value(conn, &self.key, name)?,
            sync_local::RowValue::Ineligible
        ))
    }

    pub(in crate::store) fn prepare_person_sync_change_tx(
        &self,
        tx: &Transaction<'_>,
        name: SyncName<'_>,
        expected: Option<&[SyncResolveCandidate]>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        self.review_person_sync_change(tx, name, expected, false, |candidates, _| {
            rebuild_live_peer_refs(tx, name, live_peers(candidates))
        })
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
        let (domain, id) = name.parts();
        let item_name = ItemName {
            domain: Domain::from_db(domain)?,
            id: id.into(),
        };
        let retained = apply::load_retained(tx, &self.key)?;
        let live = read_live(tx, &self.key, &own_box, &retained)?;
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

    /// The live versions a delete statement for this synced secret must name.
    /// `Ok(None)` means the name is not synced. `Ok(Some(Err(..)))` means its live
    /// versions hold different values: the signed answer would be refused, so no
    /// statement is issued until the person chooses a version.
    pub(in crate::store) fn secret_sync_items_from_snapshot(
        &self,
        conn: &Connection,
        name: &str,
    ) -> rusqlite::Result<Option<Result<Vec<SyncResolveCandidate>, StoreOpError>>> {
        Ok(inventory_from_snapshot(conn, &self.key, Domain::Secret)?
            .remove(name)
            .map(|row| {
                if row.blocks_person_change {
                    Err(StoreOpError::SyncConflictUnresolved { count: 1 })
                } else {
                    Ok(row.live.reviewed_items())
                }
            }))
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
        record_waiting_tx(tx, &live.waiting)?;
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
                    collisions.insert((peer.fingerprint.as_str(), peer.stream_key.as_str()));
                }
                continue;
            }
            let held = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_held_rows WHERE domain = ?1 AND name = ?2)",
                params![name.as_name().parts().0, name.id],
                |r| r.get::<_, bool>(0),
            )?;
            let can_remove = backing.is_some_and(|id| !live.unavailable.contains(id));
            let served = served(candidates, backing, || eligible_value(name, &current));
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
        let mut stmt = tx.prepare("SELECT fingerprint, stream_key FROM sync_conditions WHERE active = 1 AND reason = 'ineligible_collision'")?;
        let active = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (fingerprint, stream_key) in active {
            if !collisions.contains(&(fingerprint.as_str(), stream_key.as_str())) {
                tx.execute("UPDATE sync_conditions SET active = 0 WHERE fingerprint = ?1 AND stream_key = ?2 AND reason = 'ineligible_collision'",
                    params![fingerprint, stream_key])?;
            }
        }
        for (fingerprint, stream_key) in collisions {
            set_active_once(tx, fingerprint, stream_key, "ineligible_collision")?;
        }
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
                    credentials::remove_credential_rows_tx(tx, id)?.is_some()
                }
                Domain::Secret => delete_secret_tx(tx, id)?,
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
                self.sync_credential_tx(tx, id, winner.owner, value, old_value, apply.now)?
            }
            SyncValue::Secret(scope, material) => {
                if current_value
                    .as_ref()
                    .is_some_and(|old| old.equal_group(&winner.value))
                {
                    false
                } else {
                    delete_secret_tx(tx, id)?;
                    self.sync_create_secret_tx(tx, id, scope, material, apply.now)?;
                    true
                }
            }
            // Never a candidate, so it can't be the winner.
            SyncValue::Waiting(_) => return Ok(false),
        };
        associate_backing_tx(tx, name.as_name(), &winner.id)?;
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
    ) -> rusqlite::Result<()> {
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
        Ok(())
    }

    fn sync_credential_tx(
        &self,
        tx: &Transaction<'_>,
        id: &str,
        owner: &str,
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
            let (version, blob): (u64, Vec<u8>) = tx.query_row(
                "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1",
                [id],
                |r| Ok((get_sql_uint(r, 0)?, r.get(1)?)),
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
            record.source = old.source;
            if equal_payload {
                record.identity = account_id::received_identity(old.identity, &next.account_id);
                record.detected_plan = old.detected_plan;
                record.detected_plan_tier_observed_at_ms = old.detected_plan_tier_observed_at_ms;
            }
            let blob = self
                .seal_record(id, &record)
                .map_err(|_| rusqlite_err("sync credential seal failed"))?;
            if !equal_payload {
                super::fleet_records::secrets::invalidate_credential_pin(tx, id)?;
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
            credentials::remove_credential_rows_tx(tx, id)?;
            self.insert_prepared_record_in_tx(tx, id, &record, now, Some(categories))?
                .map_err(|_| rusqlite_err("sync credential insert failed"))?;
            tx.execute(
                "UPDATE credentials SET created_by = ?2 WHERE credential_id = ?1",
                params![id, format!("sync:{owner}")],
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
            tx.execute(
                "INSERT INTO sync_credential_labels VALUES (?1, ?2)",
                params![id, label],
            )?;
        }
        tx.execute(
            "DELETE FROM credential_provider_ids WHERE credential_id = ?1",
            [id],
        )?;
        for provider in &next.provider_ids {
            tx.execute(
                "INSERT INTO credential_provider_ids (credential_id, provider_id) VALUES (?1, ?2)",
                params![id, provider],
            )?;
        }
        tx.execute(
            "DELETE FROM credential_gateway_settings WHERE credential_id = ?1",
            [id],
        )?;
        if let Some(gateway) = &next.gateway {
            let headers = Zeroizing::new(
                serde_json::to_string(&gateway.headers)
                    .map_err(|_| rusqlite_err("sync gateway encoding failed"))?,
            );
            tx.execute(
                "INSERT INTO credential_gateway_settings (credential_id, incarnation, base_url, auth_header, auth_scheme, headers_json)
                 SELECT credential_id, incarnation, ?2, ?3, ?4, ?5 FROM credentials WHERE credential_id = ?1",
                params![id, gateway.base_url, gateway.auth.header, gateway.auth.scheme, headers.as_str()],
            )?;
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

fn delete_secret_tx(tx: &Transaction<'_>, name: &str) -> rusqlite::Result<bool> {
    let incarnation: Option<String> = tx
        .query_row(
            "SELECT incarnation FROM agent_secrets WHERE name = ?1",
            [name],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(incarnation) = incarnation {
        store_agent_secrets::delete_synced_secret_rows_tx(tx, name, &incarnation)?;
        Ok(true)
    } else {
        Ok(false)
    }
}
