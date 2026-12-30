use super::super::{
    declared_grants, enrollment, federation_store, gateway, grants, metadata_tables_for,
    read_grants_from_conn, read_schema_version, registered_providers, settings_refs, DeclaredGrant,
    MetadataTables, RegisteredProviderSettings, SelectorKind, SettingsRefSet,
    AGENT_SECRET_SCHEMA_VERSION, ENROLLMENT_DISPLAY_NAME_SCHEMA_VERSION,
    MODULE_SECRET_SCHEMA_VERSION,
};
use super::*;
use crate::federation::MemberGrantOperation;
use crate::record::RecordState;
use crate::settings::MediaKeysForNewKeys;
use rusqlite::{Connection, OptionalExtension};
use std::collections::BTreeMap;

pub(super) struct Draft {
    op: &'static str,
    class: WideningClass,
    ids: BTreeSet<String>,
    effects: WideningEffects,
    incomplete: bool,
}

impl Draft {
    fn new(op: &AdminOpBody, class: WideningClass) -> Self {
        Self {
            op: op.op_name(),
            class,
            ids: op.lock_id().map(str::to_owned).into_iter().collect(),
            effects: BTreeSet::new(),
            incomplete: false,
        }
    }

    fn lookup<T>(&mut self, value: rusqlite::Result<T>) -> Option<T> {
        match value {
            Ok(value) => Some(value),
            Err(_) => {
                self.incomplete = true;
                None
            }
        }
    }

    pub(super) fn into_effects(mut self) -> WideningEffects {
        if self.incomplete {
            self.effects.insert(WideningEffect::Incomplete {
                op: self.op,
                ids: self.ids,
            });
        }
        self.effects
    }

    pub(super) fn finish(
        self,
        display_names: &BTreeMap<Principal, String>,
        automations: usize,
    ) -> WideningPlan {
        let class = self.class;
        let effects = self.into_effects();
        let summary = summary::render(class, &effects, display_names, automations);
        WideningPlan { effects, summary }
    }
}

pub(super) fn unread_effects(op: &AdminOpBody) -> Draft {
    let mut draft = Draft::new(op, op.widening_class());
    match classify(op) {
        Classification::Never => {}
        Classification::Always(effect) => {
            draft.effects.insert(effect);
        }
        Classification::Enrollment(approval) => {
            draft.effects.insert(approval.effect());
            draft.incomplete = approval.gives_grants();
        }
        Classification::Conditional(_)
        | Classification::Reach(_)
        | Classification::EnrollReissue(_)
        | Classification::ModuleSecretMove { .. }
        | Classification::ModuleSecretPutBack { .. }
        | Classification::ModuleSecretSetAside { .. } => {
            draft.incomplete = true;
        }
    }
    draft
}

pub(super) fn effects(
    store: &EncryptedStore,
    conn: &Connection,
    op: &AdminOpBody,
    live: &[DeclaredGrantSet],
) -> Draft {
    let mut draft = Draft::new(op, op.widening_class());
    match classify(op) {
        Classification::Never => {}
        Classification::Always(effect) => {
            draft.effects.insert(effect);
        }
        Classification::Conditional(predicate) => {
            let result = conditional(store, conn, &mut draft, predicate);
            draft.lookup(result);
        }
        Classification::Enrollment(approval) => {
            draft.effects.insert(approval.effect());
            let result = enrollment_grants(conn, &mut draft, &approval);
            draft.lookup(result);
        }
        Classification::EnrollReissue(name) => {
            let id = draft.lookup(conn.query_row(
                "SELECT enrollment_id FROM enrolled_consumers WHERE name=?1 AND revoked_at_ms IS NULL",
                [name], |row| row.get::<_, String>(0),
            ).optional()).flatten();
            let principal = format!("enrolled:{name}");
            let mut labels = vec![principal.as_str()];
            if let Some(id) = &id {
                labels.push(id);
            }
            draft
                .effects
                .insert(item("Reissue enrollment", &labels, None));
        }
        Classification::ModuleSecretMove { from, to } => {
            let result = module_secret_move(conn, &mut draft, from, to);
            draft.lookup(result);
        }
        Classification::ModuleSecretPutBack { module, name } => {
            let revision = (|| {
                if read_schema_version(conn)? < MODULE_SECRET_SCHEMA_VERSION {
                    return Ok(None);
                }
                super::super::module_secrets::module_secret_put_back_revision(conn, module, name)
            })();
            if let Some(revision) = draft.lookup(revision) {
                draft.effects.insert(WideningEffect::ModuleSecretPutBack {
                    module: module.to_owned(),
                    name: name.to_owned(),
                    revision,
                });
            }
        }
        Classification::ModuleSecretSetAside {
            module,
            name,
            expected_version,
        } => {
            use super::super::module_secrets::{
                check_module_secret_set_aside_in_conn, ModuleSecretError, ModuleSecretOwner,
            };
            let Some(schema) = draft.lookup(read_schema_version(conn)) else {
                return draft;
            };
            if schema >= MODULE_SECRET_SCHEMA_VERSION {
                let checked = ModuleSecretOwner::new(module).and_then(|owner| {
                    check_module_secret_set_aside_in_conn(
                        conn,
                        &owner,
                        name,
                        Some(expected_version),
                    )
                });
                match checked {
                    Ok(checked) => {
                        if let Some(revision) = checked.revision() {
                            draft.effects.insert(WideningEffect::ModuleSecretSetAside {
                                module: module.to_owned(),
                                name: name.to_owned(),
                                revision,
                            });
                        }
                    }
                    Err(ModuleSecretError::Store) => draft.incomplete = true,
                    Err(_) => (),
                }
            }
        }
        Classification::Reach(change) => {
            reach(store, conn, &mut draft, change, live);
            // A marked v3 replacement also deletes the key from the other computers.
            if let Some(id) = op.keeps_only_here() {
                let result = keep_only_here(store, conn, &mut draft, id);
                draft.lookup(result);
            }
        }
    }
    draft
}

/// Careful and Locked confirm before the vault deletes a key's copies on the
/// person's other computers. A key with no live sync items has no copies elsewhere,
/// so marking it stays local and needs no confirmation.
fn keep_only_here(
    store: &EncryptedStore,
    conn: &Connection,
    draft: &mut Draft,
    id: &str,
) -> rusqlite::Result<()> {
    keep_name_only_here(
        store,
        conn,
        draft,
        super::super::SyncName::Credential(id),
        id.into(),
    )
}

fn keep_name_only_here(
    store: &EncryptedStore,
    conn: &Connection,
    draft: &mut Draft,
    name: super::super::SyncName<'_>,
    shown: String,
) -> rusqlite::Result<()> {
    if store.has_live_sync_items(conn, name)? {
        draft
            .effects
            .insert(if store.sync_values_differ(conn, name)? {
                WideningEffect::KeepOwnValueHere(shown)
            } else {
                WideningEffect::KeepOnlyHere(shown)
            });
    }
    Ok(())
}

/// The agent-secret counterpart of [`keep_only_here`]. The summary names the secret
/// as `secret <name>` so it cannot be read as a saved key's id.
fn keep_secret_only_here(
    store: &EncryptedStore,
    conn: &Connection,
    draft: &mut Draft,
    name: &str,
) -> rusqlite::Result<()> {
    keep_name_only_here(
        store,
        conn,
        draft,
        super::super::SyncName::Secret(name),
        format!("secret {name}"),
    )
}

pub(super) fn display_names(conn: &Connection, draft: &Draft) -> BTreeMap<Principal, String> {
    let principals: BTreeSet<_> = draft
        .effects
        .iter()
        .filter_map(|effect| match effect {
            WideningEffect::Grant { principal, .. } | WideningEffect::Access { principal, .. } => {
                Some(principal.clone())
            }
            _ => None,
        })
        .collect();
    if principals
        .iter()
        .all(|principal| principal.kind != "enrolled")
    {
        return BTreeMap::new();
    }
    let Ok(schema) = read_schema_version(conn) else {
        return BTreeMap::new();
    };
    if schema < ENROLLMENT_DISPLAY_NAME_SCHEMA_VERSION {
        return BTreeMap::new();
    }
    principals
        .into_iter()
        .filter(|principal| principal.kind == "enrolled")
        .filter_map(|principal| {
            let label: Option<String> = conn.query_row(
                "SELECT display_name FROM enrolled_consumers WHERE name=?1 AND revoked_at_ms IS NULL",
                [&principal.id], |row| row.get::<_, Option<String>>(0),
            ).ok()?;
            label.map(|label| (principal, label))
        })
        .collect()
}

/// The grants that the approved plugin gets: those its request asked for, and those that
/// already stand under its name. A missing or ended request gives none, because the write
/// refuses it.
fn enrollment_grants(
    conn: &Connection,
    draft: &mut Draft,
    approval: &EnrollApproval<'_>,
) -> rusqlite::Result<()> {
    let principal = Principal::new("enrolled", approval.final_name);
    let grant =
        |kind: SelectorKind, selector: &str, operation: GrantOperation| WideningEffect::Grant {
            principal: principal.clone(),
            selector_kind: kind.as_str(),
            selector: selector.into(),
            operation: operation.as_str(),
            may_activate: false,
        };
    if approval.grant_requested {
        let requested: Option<String> = conn
            .query_row(
                "SELECT requested_grants_json FROM pending_enrollments \
                 WHERE request_id = ?1 AND state = 'pending'",
                [approval.request_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        if let Some(requested) = requested {
            for request in enrollment::decode_requested_grants(&requested)? {
                let (kind, selector) = request.selector.parts();
                draft
                    .effects
                    .insert(grant(kind, selector, request.operation));
            }
        }
    }
    if approval.keep_grants {
        let schema = read_schema_version(conn)?;
        let kept = read_grants_from_conn(conn, Some(&principal.kind), Some(&principal.id), schema)?;
        for kept in kept {
            draft
                .effects
                .insert(grant(kept.selector_kind, &kept.selector, kept.operation));
        }
    }
    Ok(())
}

fn module_secret_move(
    conn: &Connection,
    draft: &mut Draft,
    from: &str,
    to: &str,
) -> rusqlite::Result<()> {
    if read_schema_version(conn)? >= MODULE_SECRET_SCHEMA_VERSION {
        let mut stmt =
            conn.prepare("SELECT name FROM module_secrets WHERE module_id=?1 ORDER BY name")?;
        for name in stmt.query_map([from], |row| row.get::<_, String>(0))? {
            draft.effects.insert(item(
                "Move module secret",
                &[&name?, "from", from, "to", to],
                None,
            ));
        }
    }
    // The operation is always in the widening class, even before there are secrets to move.
    if draft.effects.is_empty() {
        draft
            .effects
            .insert(item("Move module secrets from", &[from, "to", to], None));
    }
    Ok(())
}

fn conditional(
    store: &EncryptedStore,
    conn: &Connection,
    draft: &mut Draft,
    predicate: Predicate<'_>,
) -> rusqlite::Result<()> {
    use WideningEffect as Effect;
    match predicate {
        Predicate::ClearThisComputerOnly(id) => {
            if super::super::this_computer_only::marked(conn, id)? {
                draft
                    .effects
                    .insert(item("Sync to all your computers", &[], Some(id)));
            }
        }
        Predicate::KeepOnlyHere(id) => keep_only_here(store, conn, draft, id)?,
        Predicate::ClearSecretThisComputerOnly(name) => {
            if super::super::this_computer_only::secret_marked(conn, name)? {
                draft
                    .effects
                    .insert(item("Sync to all your computers", &["secret", name], None));
            }
        }
        Predicate::KeepSecretOnlyHere(name) => keep_secret_only_here(store, conn, draft, name)?,
        Predicate::ChargeAllowance {
            id,
            incarnation,
            allowance,
        } => {
            let old = super::super::charge_basis_store::previous_allowance(conn, id, incarnation)?;
            if allowance.widens(old.as_ref()) {
                let unit = if allowance.unit() == "usd" {
                    "USD"
                } else {
                    allowance.unit()
                };
                let label = crate::credential_id::parse_credential_id(id).account;
                let mut names = vec![allowance.amount(), unit, "for"];
                names.extend(label.as_deref());
                draft
                    .effects
                    .insert(item("Set monthly free allowance to", &names, Some(id)));
            }
        }
        Predicate::Reactivate(id) => {
            if local_state(conn, id)?.is_some_and(|state| state != RecordState::Active) {
                draft.effects.insert(Effect::Revive(id.into()));
            }
        }
        Predicate::Switch {
            setting,
            name,
            enabled,
            both_ways,
        } => {
            if !enabled && !both_ways {
                return Ok(());
            }
            let current = federation_store::read_setting(conn, setting)?;
            match current.as_deref() {
                None | Some("true" | "false") => {}
                Some(_) => draft.incomplete = true,
            }
            if (current.as_deref() == Some("true")) != enabled || draft.incomplete {
                draft.effects.insert(Effect::Switch { name, enabled });
                if setting == MEMBER_MAPPING_SETTING && enabled {
                    // This vault cannot check whether a stored pairing is still current.
                    // List candidates without asking a peer or changing any state.
                    for grant in federation_store::member_grants_conn(conn)? {
                        if let MemberGrantSelector::Exact(id) = &grant.selector {
                            draft.ids.insert(id.clone());
                        }
                        draft.effects.insert(member_grant(
                            &grant.member_id,
                            &grant.selector,
                            grant.operation.as_str(),
                            true,
                        ));
                    }
                }
            }
        }
        Predicate::TransferInit => {
            draft.ids.insert(VAULT_TRANSFER_ID.into());
            if local_state(conn, VAULT_TRANSFER_ID)?.is_none() {
                draft.effects.insert(item(
                    "Create and share the transfer key",
                    &[],
                    Some(VAULT_TRANSFER_ID),
                ));
            }
        }
        Predicate::ProviderSet {
            service,
            descriptor: Some(input),
        } => provider_descriptor(conn, draft, service, Some(input))?,
        Predicate::ProviderRemove(service) => provider_descriptor(conn, draft, service, None)?,
        Predicate::ProviderSet {
            descriptor: None, ..
        } => {}
        Predicate::SshAllow { id, targets } => {
            let Some(record) = open_record(store, conn, id)? else {
                return Ok(());
            };
            let current = record
                .agent_ssh
                .as_ref()
                .map_or(&[][..], |agent| agent.targets.as_slice());
            for target in targets.iter().filter(|target| !current.contains(target)) {
                draft.effects.insert(Effect::SshTarget {
                    id: id.into(),
                    user: target.user.clone(),
                    host: target.host.clone(),
                    port: target.port,
                });
            }
        }
        Predicate::SecretPut { name, kind } => {
            let exists: bool = read_schema_version(conn)? >= AGENT_SECRET_SCHEMA_VERSION
                && conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM agent_secrets WHERE name=?1)",
                    [name],
                    |row| row.get(0),
                )?;
            if !exists {
                draft
                    .effects
                    .insert(item("Create secret", &[name, kind], None));
            }
        }
        Predicate::SecretHome(SecretHomeTarget::ThisVault | SecretHomeTarget::Unset) => {}
        Predicate::SecretHome(SecretHomeTarget::Member(member)) => {
            draft
                .effects
                .insert(item("Make this member the secret home:", &[member], None));
        }
    }
    Ok(())
}

fn provider_descriptor(
    conn: &Connection,
    draft: &mut Draft,
    service: &str,
    input: Option<DescriptorInput<'_>>,
) -> rusqlite::Result<()> {
    // A key in any state counts. One that is switched off or damaged can serve again later,
    // and the question asked at that moment names the key, not its provider's new address.
    let mut stmt = conn.prepare("SELECT credential_id FROM credentials")?;
    for row in stmt.query_map([], |row| row.get::<_, String>(0))? {
        let id = row?;
        if registered_providers::api_key_service(&id) == Some(service) {
            draft.ids.insert(id);
        }
    }
    if draft.ids.is_empty() {
        return Ok(());
    }
    let rows = registered_providers::from_conn(conn)?;
    let old = rows
        .into_iter()
        .find(|row| row.service == service)
        .map(|row| RegisteredProviderSettings {
            hosts: row.hosts,
            auth_header: row.auth_header,
            auth_scheme: row.auth_scheme,
            fusiform_provider_id: row.fusiform_provider_id,
        })
        .unwrap_or_default();
    let Some(input) = input else {
        if old != RegisteredProviderSettings::default() {
            draft
                .effects
                .insert(WideningEffect::DropDescriptor(service.into()));
        }
        return Ok(());
    };
    let new: RegisteredProviderSettings = serde_json::from_value(serde_json::json!({
        "hosts": input.hosts.filter(|hosts| !hosts.is_null()).cloned().unwrap_or_else(|| serde_json::json!([])),
        "auth_header": input.auth_header, "auth_scheme": input.auth_scheme, "fusiform_provider_id": input.fusiform_provider_id,
    })).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let hosts_changed = old.hosts != new.hosts;
    let host_only_narrows = !new.hosts.is_empty()
        && new.hosts.len() < old.hosts.len()
        && new.hosts.iter().all(|host| old.hosts.contains(host));
    let fields = [
        ("hosts", hosts_changed),
        ("auth_header", old.auth_header != new.auth_header),
        ("auth_scheme", old.auth_scheme != new.auth_scheme),
        (
            "fusiform_provider_id",
            old.fusiform_provider_id != new.fusiform_provider_id,
        ),
    ];
    if (hosts_changed && !host_only_narrows) || fields[1..].iter().any(|(_, changed)| *changed) {
        for (field, _) in fields.into_iter().filter(|(_, changed)| *changed) {
            draft.effects.insert(WideningEffect::Descriptor {
                service: service.into(),
                field,
            });
        }
    }
    Ok(())
}

fn open_record(
    store: &EncryptedStore,
    conn: &Connection,
    id: &str,
) -> rusqlite::Result<Option<crate::VaultRecord>> {
    let row = conn
        .query_row(
            "SELECT record_version, envelope FROM credentials WHERE credential_id=?1",
            [id],
            |row| {
                Ok((
                    super::super::get_sql_uint(row, 0)?,
                    row.get::<_, Vec<u8>>(1)?,
                ))
            },
        )
        .optional()?;
    row.map(|(record_version, blob)| {
        let bytes = super::super::open_credential_envelope(
            &store.key,
            &blob,
            &crate::RecordBinding {
                credential_id: id,
                record_version,
            },
        )
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
        crate::VaultRecord::decode(&bytes).map_err(|_| rusqlite::Error::InvalidQuery)
    })
    .transpose()
}

fn local_state(conn: &Connection, id: &str) -> rusqlite::Result<Option<RecordState>> {
    conn.query_row(
        "SELECT state FROM credentials WHERE credential_id=?1",
        [id],
        read_state,
    )
    .optional()
}

fn read_state(row: &rusqlite::Row<'_>) -> rusqlite::Result<RecordState> {
    let state: String = row.get(0)?;
    let parsed = RecordState::from_str(&state);
    if parsed.as_str() != state {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(parsed)
}

fn servable(state: RecordState) -> bool {
    matches!(state, RecordState::Active | RecordState::NeedsReauth)
}

#[derive(Clone)]
struct Key {
    state: RecordState,
    categories: BTreeSet<String>,
    // Kind is only needed for settings refs, handles and the account-token signer.
    kind: Option<CredentialKind>,
    local: bool,
}

struct Transition {
    id: String,
    before: Option<Key>,
    after: Key,
}

fn categories(
    conn: &Connection,
    tables: MetadataTables,
    id: &str,
) -> rusqlite::Result<BTreeSet<String>> {
    conn.prepare(&format!(
        "SELECT category FROM {} WHERE credential_id=?1",
        tables.categories()
    ))?
    .query_map([id], |row| row.get(0))?
    .collect()
}

/// The key and the groups it isn't in yet, for a change that gives a key groups.
pub(super) fn added_groups<'a>(
    conn: &Connection,
    op: &'a AdminOpBody,
) -> Option<(&'a str, BTreeSet<String>)> {
    let AdminOpBody::SetCategory {
        credential_id,
        mode: SetCategoryMode::Set | SetCategoryMode::Add,
        categories: requested,
        ..
    } = op
    else {
        return None;
    };
    let tables = metadata_tables_for(conn, credential_id).ok()??;
    let current = categories(conn, tables, credential_id).ok()?;
    let added = requested
        .iter()
        .filter(|group| !current.contains(*group))
        .cloned()
        .collect();
    Some((credential_id, added))
}

fn category_transition(
    conn: &Connection,
    id: &str,
    mode: SetCategoryMode,
    requested: &[String],
) -> rusqlite::Result<Option<Transition>> {
    let Some(tables) = metadata_tables_for(conn, id)? else {
        return Ok(None);
    };
    let local = tables == MetadataTables::Local;
    let state = if local {
        if gateway::has_settings(conn, id)? {
            return Ok(None);
        }
        local_state(conn, id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?
    } else {
        let state = conn.query_row("SELECT last_home_state FROM remote_records WHERE credential_id=?1 AND source <> 'home_watch'", [id], read_state).optional()?;
        let Some(state) = state else {
            return Ok(None);
        };
        state
    };
    if !servable(state) {
        return Ok(None);
    }
    let before = Key {
        state,
        categories: categories(conn, tables, id)?,
        kind: None,
        local,
    };
    let requested = requested.iter().cloned().collect::<BTreeSet<_>>();
    let resulting = match mode {
        SetCategoryMode::Set => requested,
        SetCategoryMode::Add => before.categories.union(&requested).cloned().collect(),
        SetCategoryMode::Remove => return Ok(None),
    };
    Ok((resulting != before.categories).then(|| Transition {
        id: id.into(),
        after: Key {
            categories: resulting,
            ..before.clone()
        },
        before: Some(before),
    }))
}

fn reclassify_one(
    conn: &Connection,
    id: String,
    force: bool,
) -> rusqlite::Result<Option<Transition>> {
    let state = local_state(conn, &id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    if !servable(state) || id.contains('|') || gateway::has_settings(conn, &id)? {
        return Ok(None);
    }
    let mut defaults = crate::catalog::category_defaults(&id);
    if defaults.is_empty() {
        return Ok(None);
    }
    let current = categories(conn, MetadataTables::Local, &id)?;
    if !force {
        if !current.is_empty() {
            return Ok(None);
        }
        MediaKeysForNewKeys::filter_defaults(conn, &mut defaults, None)?;
    }
    let defaults = defaults.into_iter().collect();
    let before = Key {
        state,
        categories: current,
        kind: None,
        local: true,
    };
    Ok((before.categories != defaults).then(|| Transition {
        id,
        after: Key {
            categories: defaults,
            ..before.clone()
        },
        before: Some(before),
    }))
}

fn transitions(
    conn: &Connection,
    draft: &mut Draft,
    change: Change<'_>,
) -> rusqlite::Result<Vec<Transition>> {
    let one = match change {
        Change::Providers => {
            // Routing ids are not credential ids, categories, or token audiences.
            None
        }
        Change::Category {
            id,
            mode,
            categories,
        } => category_transition(conn, id, *mode, categories)?,
        Change::Reclassify { force } => {
            let mut out = Vec::new();
            let mut stmt =
                conn.prepare("SELECT credential_id FROM credentials ORDER BY credential_id")?;
            for id in stmt.query_map([], |row| row.get::<_, String>(0))? {
                if let Some(id) = draft.lookup(id) {
                    draft.ids.insert(id.clone());
                    if let Some(Some(change)) = draft.lookup(reclassify_one(conn, id, force)) {
                        out.push(change);
                    }
                }
            }
            return Ok(out);
        }
        Change::Store {
            id,
            kind,
            categories: selection,
        } => {
            if local_state(conn, id)?.is_some() {
                return Ok(Vec::new());
            }
            // A local deposit can shadow a remote row. Its old category coverage
            // belongs in the before-state, but local-only settings refs do not.
            let before = if metadata_tables_for(conn, id)? == Some(MetadataTables::Remote) {
                Some(Key {
                    state: conn.query_row(
                        "SELECT last_home_state FROM remote_records WHERE credential_id=?1",
                        [id],
                        read_state,
                    )?,
                    categories: categories(conn, MetadataTables::Remote, id)?,
                    kind: Some(CredentialKind::Oauth),
                    local: false,
                })
            } else {
                None
            };
            let categories = match selection {
                Categories::Defaults(media) => {
                    let mut defaults = registered_providers::category_defaults(conn, id)?;
                    MediaKeysForNewKeys::filter_defaults(conn, &mut defaults, media)?;
                    defaults.into_iter().collect()
                }
                Categories::Explicit(groups) => groups.iter().cloned().collect(),
                Categories::Gateway => BTreeSet::from(["llm-gateway".to_owned()]),
            };
            Some(Transition {
                id: id.into(),
                before,
                after: Key {
                    state: RecordState::Active,
                    categories,
                    kind: Some(kind),
                    local: true,
                },
            })
        }
        Change::Replace { id, kind } => {
            let Some(state) = local_state(conn, id)? else {
                return Ok(Vec::new());
            };
            if !servable(state) {
                draft.effects.insert(WideningEffect::Revive(id.into()));
            }
            let before = Key {
                state,
                categories: categories(conn, MetadataTables::Local, id)?,
                kind: None,
                local: true,
            };
            Some(Transition {
                id: id.into(),
                after: Key {
                    state: RecordState::Active,
                    kind: Some(kind),
                    ..before.clone()
                },
                before: Some(before),
            })
        }
    };
    Ok(one.into_iter().collect())
}

enum Selector {
    Grant(SelectorKind, String),
    SettingsRef(String),
    Handle(String),
}

struct Rule {
    principal: Principal,
    selector: Selector,
    operation: GrantOperation,
}

impl Rule {
    fn declared(principal: &Principal, grant: &DeclaredGrant) -> Self {
        Self {
            principal: principal.clone(),
            selector: Selector::Grant(grant.selector_kind, grant.selector.clone()),
            operation: grant.operation,
        }
    }

    fn needs_kind(&self, id: &str) -> bool {
        match &self.selector {
            Selector::SettingsRef(key) => key == id,
            Selector::Handle(key) => key == id && self.operation == GrantOperation::Sign,
            Selector::Grant(SelectorKind::Audience, _) => account_machine_version(id).is_some(),
            Selector::Grant(_, _) => false,
        }
    }

    fn access(
        &self,
        id: &str,
        key: &Key,
        newest_account_key: bool,
    ) -> Option<(Principal, GrantOperation)> {
        if !servable(key.state) {
            return None;
        }
        let operation = match &self.selector {
            Selector::Grant(SelectorKind::Exact, selector) if selector == id => self.operation,
            Selector::Grant(SelectorKind::Category, selector)
                if !grants::exact_only_key(id) && key.categories.contains(selector) =>
            {
                self.operation
            }
            // Audiences name the account-token surface, not a credential's group
            // or route. Its signer comes from the account machine key family.
            Selector::Grant(SelectorKind::Audience, _)
                if key.local
                    && key.state == RecordState::Active
                    && key.kind == Some(CredentialKind::SigningKey)
                    && newest_account_key =>
            {
                self.operation
            }
            Selector::SettingsRef(selector)
                if key.local && key.kind == Some(CredentialKind::ApiKey) && selector == id =>
            {
                GrantOperation::Read
            }
            Selector::Handle(selector) if key.local && selector == id => match self.operation {
                GrantOperation::Read => GrantOperation::Read,
                GrantOperation::Sign
                    if key.kind == Some(CredentialKind::SigningKey)
                        && !super::super::is_policy_root_id(id) =>
                {
                    GrantOperation::Sign
                }
                _ => return None,
            },
            _ => return None,
        };
        Some((self.principal.clone(), operation))
    }
}

fn account_machine_version(id: &str) -> Option<u64> {
    let suffix = id.strip_prefix("signing:ck-account-machine:")?;
    let n: u64 = suffix.parse().ok()?;
    (n > 0 && n.to_string() == suffix).then_some(n)
}

fn newest_account_key(conn: &Connection, version: u64) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare("SELECT credential_id FROM credentials WHERE state='active' AND credential_id >= 'signing:ck-account-machine:' AND credential_id < 'signing:ck-account-machine;'")?;
    for row in stmt.query_map([], |row| row.get::<_, String>(0))? {
        if account_machine_version(&row?).is_some_and(|stored| stored > version) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn refs_rules(set: &SettingsRefSet) -> impl Iterator<Item = Rule> + '_ {
    set.refs().iter().map(|id| Rule {
        principal: Principal::new("reserved", set.module_id()),
        selector: Selector::SettingsRef(id.clone()),
        operation: GrantOperation::Read,
    })
}

fn source_sets(conn: &Connection, draft: &mut Draft, live: &[DeclaredGrantSet]) -> [Vec<Rule>; 3] {
    let mut active = Vec::new();
    if let Some(stored) = draft.lookup(
        read_schema_version(conn)
            .and_then(|schema| read_grants_from_conn(conn, None, None, schema)),
    ) {
        active.extend(stored.into_iter().map(|grant| Rule {
            principal: Principal::new(&grant.principal_kind, &grant.principal_id),
            selector: Selector::Grant(grant.selector_kind, grant.selector),
            operation: grant.operation,
        }));
    }
    for set in live {
        if let Some(module_id) = &set.module_id {
            let principal = Principal::new("reserved", module_id);
            active.extend(
                set.grants()
                    .iter()
                    .map(|grant| Rule::declared(&principal, grant)),
            );
        }
        if let Some(set) = &set.settings_refs {
            active.extend(refs_rules(set));
        }
    }
    if let Some(grants) = draft.lookup(federation_store::member_grants_conn(conn)) {
        active.extend(grants.into_iter().filter_map(|grant| {
            if grant.operation != MemberGrantOperation::RemoteRead {
                return None;
            }
            let selector = match grant.selector {
                MemberGrantSelector::Exact(id) => Selector::Grant(SelectorKind::Exact, id),
                MemberGrantSelector::Category(category) => {
                    Selector::Grant(SelectorKind::Category, category)
                }
                MemberGrantSelector::None => return None,
            };
            Some(Rule {
                principal: Principal::new("member", &grant.member_id),
                selector,
                operation: GrantOperation::Read,
            })
        }));
    }
    draft.lookup(load_handles(conn, &mut active));

    let mut declared_inventory = Vec::new();
    if let Some(listing) = draft.lookup(declared_grants::declared_sets_from_conn(conn)) {
        draft.incomplete |= listing.incomplete;
        for row in listing.rows {
            draft.incomplete |= row.skipped_count > 0;
            let principal = Principal::new("reserved", &row.module_id);
            declared_inventory.extend(
                row.grants
                    .grants()
                    .iter()
                    .map(|grant| Rule::declared(&principal, grant)),
            );
        }
    }
    let mut refs_inventory = Vec::new();
    if let Some(listing) = draft.lookup(settings_refs::settings_ref_sets_from_conn(conn)) {
        draft.incomplete |= listing.incomplete;
        for row in listing.rows {
            refs_inventory.extend(refs_rules(&row.set));
        }
    }
    [active, declared_inventory, refs_inventory]
}

fn load_handles(conn: &Connection, rules: &mut Vec<Rule>) -> rusqlite::Result<()> {
    let mut stmt =
        conn.prepare("SELECT handle_hash, credential_id FROM handles WHERE revoked=0")?;
    for row in stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })? {
        let (hash, id) = row?;
        if crate::federation::is_bus_key_id(&id)
            || crate::federation::is_fleet_key_id(&id)
            || crate::federation::is_vault_transfer_id(&id)
            || crate::agent_secret::is_deposit_key(&id)
            || super::super::is_github_app_companion_id(&id)
        {
            continue;
        }
        // A handle can read a credential or its public key. Signing additionally
        // requires a signing key; scoped HPKE open and seal do not accept handles.
        for operation in [GrantOperation::Read, GrantOperation::Sign] {
            rules.push(Rule {
                principal: Principal::new("handle", &hash),
                selector: Selector::Handle(id.clone()),
                operation,
            });
        }
    }
    Ok(())
}

fn reach(
    store: &EncryptedStore,
    conn: &Connection,
    draft: &mut Draft,
    change: Change<'_>,
    live: &[DeclaredGrantSet],
) {
    let result = transitions(conn, draft, change);
    let Some(mut transitions) = draft.lookup(result) else {
        return;
    };
    if transitions.is_empty() {
        return;
    }
    let sources = source_sets(conn, draft, live);
    for transition in &mut transitions {
        let Transition { id, before, after } = transition;
        let account_key = account_machine_version(id)
            .filter(|_| {
                sources
                    .iter()
                    .flatten()
                    .any(|rule| matches!(rule.selector, Selector::Grant(SelectorKind::Audience, _)))
            })
            .and_then(|version| draft.lookup(newest_account_key(conn, version)))
            .unwrap_or(false);
        if sources.iter().flatten().any(|rule| rule.needs_kind(id)) {
            if let Some(before) = before
                .as_mut()
                .filter(|key| key.local && servable(key.state))
            {
                let kind = draft
                    .lookup(open_record(store, conn, id))
                    .flatten()
                    .map(|record| record.kind);
                before.kind = kind;
                if after.kind.is_none() {
                    after.kind = kind;
                }
            }
        }
        // Compare within each source before unioning. An inventory records a
        // past observation, so its overlap cannot cancel a different source's gain.
        for source in &sources {
            let old: BTreeSet<_> = before
                .iter()
                .flat_map(|key| {
                    source
                        .iter()
                        .filter_map(|rule| rule.access(id, key, account_key))
                })
                .collect();
            for (principal, operation) in source
                .iter()
                .filter_map(|rule| rule.access(id, after, account_key))
            {
                if !old.contains(&(principal.clone(), operation)) {
                    draft.effects.insert(WideningEffect::Access {
                        principal,
                        id: id.clone(),
                        operation,
                    });
                }
            }
        }
    }
}
