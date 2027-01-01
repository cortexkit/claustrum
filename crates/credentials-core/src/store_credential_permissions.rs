use super::*;
use crate::{
    ConnectorInventory, ConnectorNaming, ConnectorRecordMetadata, ConnectorRow, PermissionHolder,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The category an operator puts on a stored secret that a module needs in order to run
/// at all, such as Broca's session-storage key. Grants on such a record are left out of
/// the apps' permission list, like grants on vault-held keys: one tap there would stop
/// the module, and that's not something to offer next to ordinary access.
pub const MODULE_RUNTIME_CATEGORY: &str = "module-runtime";

fn visible_grants(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<ReadGrant>> {
    let runtime = runtime_ids(conn)?;
    visible_grants_for_runtime(conn, &runtime)
}

fn visible_grants_for_runtime(
    conn: &rusqlite::Connection,
    runtime: &BTreeSet<String>,
) -> rusqlite::Result<Vec<ReadGrant>> {
    #[cfg(test)]
    tests::count_grant_load();
    Ok(
        read_grants_from_conn(conn, None, None, read_schema_version(conn)?)?
            .into_iter()
            .filter(|grant| is_listed_grant(grant, runtime))
            .collect(),
    )
}

#[derive(Default)]
struct PermissionIndex {
    exact: HashMap<String, Vec<String>>,
    category: HashMap<String, Vec<String>>,
}

impl PermissionIndex {
    fn new(grants: Vec<ReadGrant>) -> Self {
        let mut index = Self::default();
        for grant in grants {
            let bucket = match grant.selector_kind {
                SelectorKind::Exact => &mut index.exact,
                SelectorKind::Category => &mut index.category,
                SelectorKind::Audience => continue,
            };
            let id = grant_id(&grant);
            bucket.entry(grant.selector).or_default().push(id);
        }
        index
    }

    fn ids_for(&self, id: &str, categories: &[String]) -> Vec<String> {
        let mut ids: Vec<_> = self.exact.get(id).into_iter().flatten().cloned().collect();
        for category in categories {
            ids.extend(self.category.get(category).into_iter().flatten().cloned());
        }
        ids.sort_unstable();
        ids
    }
}

impl EncryptedStore {
    /// Whether `id` is a `cg_` permission the apps can list and revoke now. Fleet ids,
    /// unknown ids and revoked grants are not.
    pub fn credential_permission_visible(&self, id: &str) -> Result<bool, StoreOpError> {
        if !id.starts_with("cg_") {
            return Ok(false);
        }
        self.store
            .with_read(|conn| {
                Ok(visible_grants(conn)?
                    .iter()
                    .any(|grant| grant_id(grant) == id))
            })
            .map_err(StoreOpError::from)
    }

    /// The visible `cg_` permission `id` names, with the holder's display name when it
    /// is an enrolled consumer that has one (the `holder.label` the permission list
    /// shows). `None` for anything [`Self::credential_permission_visible`] refuses.
    pub fn credential_permission(
        &self,
        id: &str,
    ) -> Result<Option<(ReadGrant, Option<String>)>, StoreOpError> {
        if !id.starts_with("cg_") {
            return Ok(None);
        }
        self.store
            .with_read(|conn| {
                let Some(grant) = visible_grants(conn)?
                    .into_iter()
                    .find(|grant| grant_id(grant) == id)
                else {
                    return Ok(None);
                };
                let label = holder_label(conn, &grant)?;
                Ok(Some((grant, label)))
            })
            .map_err(StoreOpError::from)
    }

    /// Newest existing diagnostic reason, without imposing a global event limit.
    pub fn connector_auth_reason(&self, id: &str) -> Result<Option<String>, StoreOpError> {
        self.store
            .with_read(|conn| connector_auth_reason(conn, id))
            .map_err(StoreOpError::from)
    }

    /// Open display metadata even for non-active records. Each row, including its
    /// categories and incarnation, must come from the same snapshot as its envelope.
    pub fn connector_inventory(&self) -> Result<ConnectorInventory, StoreOpError> {
        let mut inventory = self
            .store
            .with_read(|conn| self.connector_inventory_in_snapshot(conn))
            .map_err(StoreOpError::from)?;
        self.withhold_untrusted_catalog(&mut inventory.charge_basis);
        Ok(inventory)
    }

    /// What names the `connectors.list` row of one saved sign-in or key held here. Opens
    /// that record alone, only to learn its kind, and drops it before returning. `None`
    /// when the list has no local row for `id`, or when the record cannot be opened.
    pub fn connector_naming(&self, id: &str) -> Result<Option<ConnectorNaming>, StoreOpError> {
        self.store
            .with_read(|conn| {
                if runtime_ids(conn)?.contains(id) {
                    return Ok(None);
                }
                let schema_version = read_schema_version(conn)?;
                let install_pending = github_app_store::install_pending_column(schema_version);
                let stored = conn
                    .query_row(
                        &format!(
                            "SELECT record_version, envelope, incarnation FROM credentials
                              WHERE credential_id = ?1 AND {install_pending} = 0"
                        ),
                        [id],
                        |row| {
                            Ok((
                                super::get_sql_uint(row, 0)?,
                                row.get::<_, Vec<u8>>(1)?,
                                row.get(2)?,
                            ))
                        },
                    )
                    .optional()?;
                let Some((record_version, blob, incarnation)) = stored else {
                    return Ok(None);
                };
                let binding = RecordBinding {
                    credential_id: id,
                    record_version,
                };
                let kind = open_credential_envelope(&self.key, &blob, &binding)
                    .ok()
                    .and_then(|plaintext| VaultRecord::decode(&plaintext).ok())
                    .and_then(|record| connector_kind(&record));
                let Some(kind) = kind else {
                    return Ok(None);
                };
                Ok(Some(ConnectorNaming {
                    kind,
                    incarnation,
                    provider_ids: metadata::provider_ids_from_conn(conn, id, schema_version)?,
                    gateways: gateway::scoped_settings(conn, schema_version, |row| row == id)?,
                }))
            })
            .map_err(StoreOpError::from)
    }

    fn connector_inventory_in_snapshot(
        &self,
        conn: &rusqlite::Connection,
    ) -> rusqlite::Result<ConnectorInventory> {
        let runtime = runtime_ids(conn)?;
        #[cfg(test)]
        tests::after_first_read()?;
        let grants = visible_grants_for_runtime(conn, &runtime)?;
        let mut permission_holders = BTreeMap::new();
        // Audience grants never reach a row, so no row lists their ids.
        for grant in grants
            .iter()
            .filter(|grant| grant.selector_kind != SelectorKind::Audience)
        {
            let holder = PermissionHolder {
                principal_kind: grant.principal_kind.clone(),
                principal_id: grant.principal_id.clone(),
                label: holder_label(conn, grant)?,
            };
            permission_holders.insert(grant_id(grant), holder);
        }
        let permissions = PermissionIndex::new(grants);
        let mut local = Vec::new();
        let now = now_ms();
        let schema_version = read_schema_version(conn)?;
        let mut sync =
            sync::inventory_from_snapshot(conn, &self.key, sync::ConflictDomain::Credential)?;
        let local_only = this_computer_only::ids(conn)?;
        let token_end = metadata::token_ends_at_column(schema_version);
        let provider_ids = metadata::provider_ids_column(schema_version);
        let signed_in = metadata::signed_in_at_column(schema_version);
        let install_pending = github_app_store::install_pending_column(schema_version);
        let mut stmt = conn.prepare(&format!(
            "SELECT credential_id, record_version, envelope, incarnation, state,
                COALESCE((SELECT group_concat(category, ',') FROM (
                    SELECT category FROM credential_categories
                    WHERE credential_id=credentials.credential_id ORDER BY category
                )), ''),
                (SELECT plan_tier FROM credential_plan_tiers WHERE credential_id=credentials.credential_id),
                {token_end}, created_at_ms, {provider_ids}, {signed_in}
              FROM credentials WHERE {install_pending} = 0 ORDER BY credential_id",
        ))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            if runtime.contains(&id) {
                continue;
            }
            let version = super::get_sql_uint(row, 1)?;
            let bytes: Vec<u8> = row.get(2)?;
            let Ok(plaintext) = envelope::open(
                &self.key,
                &bytes,
                &RecordBinding {
                    credential_id: &id,
                    record_version: version,
                },
            ) else {
                continue;
            };
            // Undecodable records have no trustworthy kind for the connector list.
            let Ok(record) = VaultRecord::decode(&plaintext) else {
                continue;
            };
            let Some(kind) = connector_kind(&record) else {
                continue;
            };
            let stored_state = RecordState::from_str(&row.get::<_, String>(4)?);
            let state =
                crate::health::state_by_clock(stored_state, metadata::over_from_ms(&record), now);
            let categories = crate::store::metadata::split_categories(row.get(5)?);
            let incarnation: String = row.get(3)?;
            let resource = if state != RecordState::Corrupt {
                crate::refresh_adapters::mcp::record_resource(&id, &record).map(str::to_owned)
            } else {
                None
            };
            let token_ends_at_ms =
                metadata::shown_end(&id, record.refresh_adapter.as_deref(), row.get(7)?);
            let synced = sync.remove(&id);
            let this_computer_only = local_only.contains(&id);
            local.push(ConnectorRow {
                sync_conflict: synced.as_ref().and_then(|row| row.conflict.clone()),
                sync: synced.map(|row| row.live),
                permissions: permissions.ids_for(&id, &categories),
                auth_reason: if state == RecordState::Active {
                    None
                } else if state != stored_state {
                    Some(TOKEN_ENDED.to_owned())
                } else {
                    connector_auth_reason(conn, &id)?
                },
                condition: conditions::local_condition_conn(conn, &id, &incarnation)?,
                record: ConnectorRecordMetadata {
                    id,
                    incarnation,
                    created_at_ms: row.get(8)?,
                    state,
                    categories,
                    provider_ids: metadata::split_provider_ids(row.get(9)?),
                    kind,
                    auth_method: (state != RecordState::Corrupt)
                        .then(|| {
                            crate::list_auth_method(record.kind, record.refresh_adapter.as_deref())
                        })
                        .flatten(),
                    resource,
                    scopes: (state != RecordState::Corrupt)
                        .then(|| crate::granted_scopes::for_record(&record))
                        .flatten(),
                    signed_in_at_ms: if state == RecordState::Corrupt {
                        None
                    } else {
                        row.get(10)?
                    },
                    identity: record.identity,
                    detected_plan: record.detected_plan,
                    plan_tier: row.get(6)?,
                    token_ends_at_ms,
                    this_computer_only,
                },
            });
        }
        let mut remote = Vec::new();
        for entry in Self::remote_inventory_in_snapshot(conn)? {
            let id = &entry.record.credential_id;
            if !runtime.contains(id) {
                remote.push(ConnectorRow {
                    sync_conflict: None,
                    sync: None,
                    permissions: permissions.ids_for(id, &entry.categories),
                    auth_reason: connector_auth_reason(conn, id)?,
                    condition: conditions::remote_condition_conn(
                        conn,
                        id,
                        &entry.record.incarnation,
                    )?,
                    record: entry,
                });
            }
        }
        let local_ids: BTreeSet<_> = local.iter().map(|entry| entry.record.id.as_str()).collect();
        let gateways = gateway::scoped_settings(conn, schema_version, |id| local_ids.contains(id))?;
        let providers = registered_providers::from_conn(conn)?;
        let computer =
            federation_store::read_setting(conn, crate::federation::SELF_MEMBER_SETTING)?;
        Ok(ConnectorInventory {
            local,
            remote,
            permission_holders,
            providers,
            gateways,
            charge_basis: charge_basis_store::charge_basis_inventory(conn, schema_version)?,
            computer,
            moving: super::login_moves::leaving_logins_conn(conn)?
                .into_iter()
                .map(|leaving| (leaving.credential_id.clone(), leaving))
                .collect(),
            hidden_logins: super::hidden_logins::hidden_logins_conn(conn, Some(&self.key))?
                .into_iter()
                .filter(|hidden| !runtime.contains(&hidden.credential_id))
                .collect(),
            lost_logins: super::shared_copies::lost_logins_conn(conn, now_ms())?,
        })
    }
}

/// The kind `connectors.list` shows for a record, or `None` for a record it doesn't list.
pub(in crate::store) fn connector_kind(record: &VaultRecord) -> Option<&'static str> {
    match record.kind {
        CredentialKind::Oauth
            if record.refresh_adapter.as_deref().is_some_and(|adapter| {
                adapter != crate::refresh_adapters::github_app::ADAPTER_NAME
            }) =>
        {
            Some("account")
        }
        CredentialKind::Cookie => Some("account"),
        CredentialKind::ApiKey if record.refresh_adapter.is_none() => Some("api_key"),
        CredentialKind::TokenKey => Some("token_key"),
        CredentialKind::Oauth
        | CredentialKind::ApiKey
        | CredentialKind::Dsn
        | CredentialKind::Opaque
        | CredentialKind::SigningKey
        | CredentialKind::KemKey => None,
    }
}

/// The reason that a row gives for a login that is over at its known end. The refusals of the
/// provider have their own reasons, from the diagnostics.
const TOKEN_ENDED: &str = "token_ended";

fn connector_auth_reason(
    conn: &rusqlite::Connection,
    id: &str,
) -> rusqlite::Result<Option<String>> {
    // This is a reason label, not a count of events. A merged row has the same
    // detail for every observation it represents.
    conn.query_row("SELECT detail FROM auth_events WHERE credential_id=?1 AND detail IS NOT NULL ORDER BY seq DESC LIMIT 1", [id], |row| row.get(0)).optional()
}

pub(in crate::store) fn is_listed_grant(grant: &ReadGrant, runtime: &BTreeSet<String>) -> bool {
    matches!(grant.principal_kind.as_str(), "reserved" | "enrolled")
        && !(grant.selector_kind == SelectorKind::Exact
            && (grant.selector.starts_with("signing:")
                || grant.selector.starts_with("kem:")
                || runtime.contains(&grant.selector)))
}

pub(in crate::store) fn runtime_ids(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<BTreeSet<String>> {
    conn.prepare("SELECT credential_id FROM credential_categories WHERE category=?1 UNION SELECT credential_id FROM remote_record_categories WHERE category=?1")?
        .query_map([MODULE_RUNTIME_CATEGORY], |row| row.get(0))?
        .collect()
}

fn grant_id(grant: &ReadGrant) -> String {
    credential_permission_id([
        &grant.principal_kind,
        &grant.principal_id,
        grant.selector_kind.as_str(),
        &grant.selector,
        grant.operation.as_str(),
    ])
}

/// What removing a permission would stop, when the vault knows it: nothing, because the
/// module has the same one built in.
const BUILT_IN_TOO: &str = "Nothing stops working: the same permission is built in.";

pub(super) fn permission_rows(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<Value>> {
    permission_rows_matching(conn, |_| true)
}

pub(in crate::store) fn permission_rows_matching(
    conn: &rusqlite::Connection,
    matches: impl FnMut(&ReadGrant) -> bool,
) -> rusqlite::Result<Vec<Value>> {
    // Only for the text below, so an unreadable inventory must not hide a permission.
    let declared = crate::store::declared_grants::declared_sets_from_conn(conn).unwrap_or_default();
    visible_grants(conn)?
        .into_iter()
        .filter(matches)
        .map(|grant| {
            let mut holder = if grant.principal_kind == "reserved" {
                json!({"kind":"module", "module_id":grant.principal_id})
            } else {
                json!({"kind":"enrolled", "name":grant.principal_id})
            };
            if let Some(label) = holder_label(conn, &grant)? {
                holder["label"] = json!(label);
            }
            let reach = if grant.selector_kind == SelectorKind::Category {
                conn.query_row(
                    "SELECT COUNT(*) FROM (\
                         SELECT cc.credential_id FROM credential_categories cc JOIN credentials c \
                         ON c.credential_id=cc.credential_id WHERE cc.category=?1 \
                         UNION ALL \
                         SELECT rc.credential_id FROM remote_record_categories rc JOIN remote_records r \
                         ON r.credential_id=rc.credential_id WHERE rc.category=?1 \
                         AND NOT EXISTS (SELECT 1 FROM credentials c WHERE c.credential_id=rc.credential_id)\
                     )",
                    [&grant.selector],
                    |row| super::get_sql_uint::<usize>(row, 0),
                )?
            } else {
                0
            };
            let mut row = json!({
                "id":grant_id(&grant),
                "holder":holder,
                "module":"claustrum",
                "subject_label": if grant.operation == GrantOperation::AccountIdentity {
                    "This computer's CortexKit account".to_owned()
                } else {
                    credential_subject_label(grant.selector_kind.as_str(), &grant.selector)
                },
                "scope":grant.operation.as_str(),
                "scope_label":credential_scope_label(grant.selector_kind.as_str(), &grant.selector, grant.operation.as_str(), reach),
                "granted_at_ms":grant.created_at_ms,
            });
            if grant.principal_kind == "reserved"
                && declared.covers(
                    &grant.principal_id,
                    grant.selector_kind,
                    &grant.selector,
                    grant.operation,
                )
            {
                row["removal_note"] = json!(BUILT_IN_TOO);
            }
            Ok(row)
        })
        .collect()
}

pub(super) fn revoke(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8; 32],
    id: &str,
    actor: &str,
    mode: super::super::grant_revoke::LocalRevoke,
) -> rusqlite::Result<super::super::grant_revoke::RevokeOutcome> {
    use super::super::grant_revoke::RevokeOutcome;
    let Some(grant) = visible_grants(tx)?
        .into_iter()
        .find(|grant| grant_id(grant) == id)
    else {
        return Ok(RevokeOutcome::NotFound);
    };
    if mode.keeps(grant.created_at_ms) {
        return Ok(RevokeOutcome::KeptRegranted);
    }
    // Resolve the opaque id and remove the grant within the same transaction. The CLI
    // and provider share the deletion, audit record and grant-generation update.
    let changed = revoke_read_grant_audited_tx(
        tx,
        key,
        &grant.principal_kind,
        &grant.principal_id,
        grant.selector_kind,
        &grant.selector,
        grant.operation,
        AuditCtx {
            actor,
            op: AuditOp::GrantRevoke,
            alarm: None,
        },
    )?;
    Ok(if changed > 0 {
        RevokeOutcome::Revoked
    } else {
        RevokeOutcome::NotFound
    })
}

/// An enrolled holder's display name: its stored label, else the default for an
/// exact CortexKit plugin name. Module holders have none.
fn holder_label(
    conn: &rusqlite::Connection,
    grant: &ReadGrant,
) -> rusqlite::Result<Option<String>> {
    if grant.principal_kind != "enrolled" {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT display_name FROM enrolled_consumers WHERE name=?1 AND revoked_at_ms IS NULL",
            [&grant.principal_id],
            |row| {
                let label: Option<String> = row.get(0)?;
                Ok(crate::display_name::effective_enrollment_display_name(
                    &grant.principal_id,
                    label.as_deref(),
                )
                .map(str::to_owned))
            },
        )
        .optional()?
        .flatten())
}

fn credential_permission_id(columns: [&str; 5]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"claustrum-credential-permission/v1\0");
    for column in columns {
        hash.update((column.len() as u64).to_be_bytes());
        hash.update(column.as_bytes());
    }
    format!("cg_{:x}", hash.finalize())
}

/// The name a person sees for a built-in group. A group somebody made up has none.
pub(in crate::store) fn group_label(group: &str) -> Option<&'static str> {
    Some(match group {
        "llm-provider" => "Model provider logins and keys",
        "llm-gateway" => "Company AI gateway keys",
        "web-search" => "Web search keys",
        "media-provider" => "Speech and media keys",
        "embedding-provider" => "Embedding model keys",
        "connector" => "Connector sign-ins",
        "chat-bot" => "Chat bot tokens",
        "browser-session" => "Browser sign-ins",
        "github-app-native" => "GitHub App keys",
        "anthropic-native" => "Claude logins",
        "openai-native" => "ChatGPT logins",
        "antigravity-native" => "Antigravity logins",
        _ => return None,
    })
}

fn credential_subject_label(selector_kind: &str, selector: &str) -> String {
    match selector_kind {
        "category" => group_label(selector).map_or_else(
            || format!("Credentials in the {selector} group"),
            str::to_owned,
        ),
        "audience" => format!("CortexKit account tokens for {selector}"),
        _ => selector.into(),
    }
}

fn credential_scope_label(
    selector_kind: &str,
    selector: &str,
    operation: &str,
    reach: usize,
) -> String {
    if selector_kind == "audience" {
        if operation == "account_identity" {
            return "can read the CortexKit account this computer is signed into".into();
        }
        return format!("can get CortexKit account tokens for {selector}");
    }
    if selector_kind == "category" {
        let credentials = if reach == 1 {
            "1 credential".to_owned()
        } else {
            format!("{reach} credentials")
        };
        return match operation {
            "read" => format!("can read the secrets of {credentials} in this group"),
            "list" => format!(
                "can see the accounts and plans of {credentials} in this group, but not their secrets"
            ),
            "deposit" => format!(
                "can store browser sign-ins in this group, which currently contains {credentials}"
            ),
            "sign" => format!("can sign with {credentials} in this group"),
            "open" => format!("can decrypt messages with {credentials} in this group"),
            "seal" => format!("can encrypt messages with {credentials} in this group"),
            _ => format!("can get account tokens with {credentials} in this group"),
        };
    }
    match operation {
        "read" => "can read the secret of this credential",
        "list" => "can see this account and its plan, but not its secret",
        "deposit" => "can store browser sign-ins for this credential",
        "sign" => "can sign with this credential",
        "open" => "can decrypt messages with this credential",
        "seal" => "can encrypt messages with this credential",
        "policy_token" => "can get GitHub tokens limited to what you allowed this bot",
        "installation_token" => "can get a read-only token to clone one GitHub repository",
        _ => "can get account tokens with this credential",
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::taxonomy_tests::{api_record, rig};
    use std::cell::{Cell, RefCell};

    type BetweenReads = Box<dyn FnOnce() -> rusqlite::Result<()>>;
    thread_local! {
        static BETWEEN_READS: RefCell<Option<BetweenReads>> = const { RefCell::new(None) };
        static GRANT_LOADS: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn after_first_read() -> rusqlite::Result<()> {
        BETWEEN_READS.with(|hook| hook.take().map_or(Ok(()), |hook| hook()))
    }

    pub(super) fn count_grant_load() {
        GRANT_LOADS.with(|count| count.set(count.get() + 1));
    }

    #[test]
    fn connector_inventory_keeps_coherent_rows_across_replacement_and_removal() {
        const REPLACED: &str = "apikey:zai";
        const REMOVED: &str = "apikey:to-remove";
        const NEXT: &str = "11111111111111111111111111111111";
        let (root, store) = rig("connector-snapshot", 95);
        let record_with_identity = |identity: &str| {
            api_record().with_identity(crate::record::RecordIdentity {
                account_id: Some(identity.into()),
                ..Default::default()
            })
        };
        store
            .create(REPLACED, &record_with_identity("old"))
            .unwrap();
        store.create(REMOVED, &api_record()).unwrap();
        let old = store.meta(REPLACED).unwrap();
        let replacement = store
            .seal_record(REPLACED, &record_with_identity("new"))
            .unwrap();
        let path = root.join("store.db");
        BETWEEN_READS.with(|slot| slot.replace(Some(Box::new(move || {
            let writer = rusqlite::Connection::open(path)?;
            let tx = writer.unchecked_transaction()?;
            tx.execute("UPDATE credentials SET envelope=?1,incarnation=?2,state='retired' WHERE credential_id=?3",
                rusqlite::params![replacement, NEXT, REPLACED])?;
            tx.execute("DELETE FROM credential_categories WHERE credential_id=?1", [REPLACED])?;
            tx.execute("INSERT INTO credential_categories(credential_id,category) VALUES (?1,'monitoring')", [REPLACED])?;
            tx.execute("DELETE FROM credentials WHERE credential_id=?1", [REMOVED])?;
            tx.commit()
        }))));
        let first = store.connector_inventory().unwrap();
        let snapshot = first
            .local
            .iter()
            .find(|row| row.record.id == REPLACED)
            .unwrap();
        assert_eq!(Some(&snapshot.record.incarnation), old.incarnation.as_ref());
        assert_eq!(snapshot.record.identity.account_id.as_deref(), Some("old"));
        assert_eq!(snapshot.record.state, RecordState::Active);
        assert_eq!(snapshot.record.categories, old.categories);
        assert!(first.local.iter().any(|row| row.record.id == REMOVED));

        let next = store.connector_inventory().unwrap();
        assert_eq!(next.local.len(), 1);
        let row = &next.local[0].record;
        assert_eq!(row.incarnation, NEXT);
        assert_eq!(row.identity.account_id.as_deref(), Some("new"));
        assert_eq!(row.state, RecordState::Retired);
        assert_eq!(row.categories, ["monitoring"]);
    }

    #[test]
    fn connector_inventory_loads_grants_once_for_many_rows() {
        let (_root, store) = rig("connector-permission-index", 96);
        let grant = |kind, selector: &str| {
            store
                .create_read_grant_audited(
                    "reserved",
                    "consumer",
                    kind,
                    selector,
                    GrantOperation::Read,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
        };
        grant(SelectorKind::Category, "monitoring");
        for n in 0..20 {
            let id = format!("apikey:test-{n}");
            store.create(&id, &api_record()).unwrap();
            grant(SelectorKind::Exact, &id);
        }
        store.with_raw_conn(|conn| {
            conn.execute("INSERT INTO credential_categories(credential_id,category) VALUES ('apikey:test-0','monitoring')", [])?;
            Ok(())
        }).unwrap();
        GRANT_LOADS.with(|count| count.set(0));
        let inventory = store.connector_inventory().unwrap();
        GRANT_LOADS.with(|count| assert_eq!(count.get(), 1));
        assert_eq!(inventory.local.len(), 20);
        for row in inventory.local {
            let mut expected = vec![credential_permission_id([
                "reserved",
                "consumer",
                "exact",
                &row.record.id,
                "read",
            ])];
            if row.record.id == "apikey:test-0" {
                expected.push(credential_permission_id([
                    "reserved",
                    "consumer",
                    "category",
                    "monitoring",
                    "read",
                ]));
            }
            expected.sort_unstable();
            assert_eq!(row.permissions, expected);
        }
    }

    #[test]
    fn connector_naming_opens_only_the_record_it_names() {
        let (_root, store) = rig("connector-naming", 99);
        for id in ["apikey:openai:example", "apikey:zai", "opaque:broken"] {
            store.create(id, &api_record()).unwrap();
        }
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "UPDATE credentials SET envelope = x'00' WHERE credential_id = 'opaque:broken'",
                    [],
                )
            })
            .unwrap();
        let opened = || crate::store::CREDENTIAL_OPEN_COUNT.get();
        let before = opened();
        let naming = store
            .connector_naming("apikey:openai:example")
            .unwrap()
            .unwrap();
        assert_eq!(opened() - before, 1);
        let inventory = store.connector_inventory().unwrap();
        let listed = &inventory
            .local
            .iter()
            .find(|row| row.record.id == "apikey:openai:example")
            .unwrap()
            .record;
        assert_eq!(naming.kind, listed.kind);
        assert_eq!(naming.incarnation, listed.incarnation);
        assert_eq!(naming.provider_ids, listed.provider_ids);
        assert!(naming.gateways.is_empty());
        assert!(store.connector_naming("apikey:absent").unwrap().is_none());
        assert!(store.connector_naming("opaque:broken").unwrap().is_none());
    }

    #[test]
    fn credential_permission_ids_are_framed_and_stable() {
        assert_eq!(
            credential_permission_id(["reserved", "broca", "category", "llm-provider", "read"]),
            "cg_0b27e0d58a8329b15f72cc8765399faba1656d3b263a93cb2f567b3c3a2d9955"
        );
        assert_ne!(
            credential_permission_id(["ab", "c", "exact", "key", "read"]),
            credential_permission_id(["a", "bc", "exact", "key", "read"])
        );
        assert_ne!(
            credential_permission_id(["reserved", "broca", "category", "llm-provider", "read"]),
            credential_permission_id(["reserved", "broca", "category", "llm-provider", "list"])
        );
    }

    #[test]
    fn a_permission_that_is_built_in_too_says_that_nothing_stops() {
        let (_root, store) = rig("permission-built-in-too", 98);
        let (declared, _) = crate::store::parse_declared_grants(
            "broca",
            &json!({"v":1, "grants":[{"category":"llm-gateway", "operation":"read"}]}),
        );
        store
            .record_declared_grants_seen("broca", Some("digest"), None, None, &declared, 0)
            .unwrap();
        for (kind, holder, category, operation) in [
            ("reserved", "broca", "llm-gateway", GrantOperation::Read),
            ("reserved", "broca", "llm-gateway", GrantOperation::List),
            ("reserved", "broca", "llm-provider", GrantOperation::Read),
            ("reserved", "striatum", "llm-gateway", GrantOperation::Read),
            ("enrolled", "broca", "llm-gateway", GrantOperation::Read),
        ] {
            store
                .create_read_grant_audited(
                    kind,
                    holder,
                    SelectorKind::Category,
                    category,
                    operation,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
        }
        let list = store.secret_permissions_list(None, 100).unwrap();
        let rows = list["grants"].as_array().unwrap();
        assert_eq!(rows.len(), 5);
        let built_in =
            credential_permission_id(["reserved", "broca", "category", "llm-gateway", "read"]);
        for row in rows {
            let expected = (row["id"] == built_in).then(|| json!(BUILT_IN_TOO));
            assert_eq!(row.get("removal_note"), expected.as_ref(), "{row}");
        }
    }

    #[test]
    fn grant_revoke_store_resolves_credential_time_and_preserves_structural_exclusions() {
        use crate::store::grant_revoke::{GrantRevokeApplication, GrantRevokeRequest};

        let (_root, store) = rig("grant-revoke-credential", 97);
        let holder = "consumer";
        let signing = "signing:never-listed";
        let runtime = "apikey:changed-category";
        let ordinary = "apikey:ordinary";
        store.create(runtime, &api_record()).unwrap();
        for selector in [signing, runtime, ordinary] {
            store
                .create_read_grant_audited(
                    "reserved",
                    holder,
                    SelectorKind::Exact,
                    selector,
                    GrantOperation::Read,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
        }
        let id =
            |selector| credential_permission_id(["reserved", holder, "exact", selector, "read"]);
        let runtime_id = id(runtime);
        let list = store.secret_permissions_list(None, 100).unwrap();
        assert!(list["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == runtime_id));
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "INSERT INTO credential_categories(credential_id,category) VALUES (?1,?2)",
                    rusqlite::params![runtime, MODULE_RUNTIME_CATEGORY],
                )?;
                conn.execute(
                    "UPDATE read_grants SET created_at_ms = 100 WHERE principal_id = ?1",
                    [holder],
                )
            })
            .unwrap();

        let delayed = |revoke_id: &str, grant_id: &str, requested_at_ms| {
            let request = GrantRevokeRequest {
                account: "box_11111111111111111111111111111111",
                revoke_id,
                module: crate::MODULE_ID,
                grant_id,
                granted_at_ms: Some(0),
                requested_at_ms,
                device_checked: false,
                fleet: None,
            };
            let GrantRevokeApplication::Confirmed(confirmation) =
                store.apply_local_grant_revoke(&request, None).unwrap()
            else {
                panic!("expected a confirmation");
            };
            serde_json::from_slice::<Value>(&confirmation.bytes).unwrap()["outcome"].clone()
        };
        let before = store.audit_tip().unwrap();
        let generation = store.grants_generation().unwrap();
        for (revoke, id) in [("signing", id(signing)), ("runtime", runtime_id)] {
            assert_eq!(delayed(revoke, &id, 100), "not_found");
            assert_eq!(
                store
                    .secret_permissions_revoke(&id, "operator", 100)
                    .unwrap()["outcome"],
                "not_found"
            );
        }
        let ordinary_id = id(ordinary);
        assert_eq!(delayed("keep", &ordinary_id, 99), "kept_regranted");
        assert_eq!(store.audit_tip().unwrap(), before);
        assert_eq!(store.grants_generation().unwrap(), generation);
        assert_eq!(delayed("equal", &ordinary_id, 100), "revoked");
        let removed = store.audit_tip().unwrap();
        assert_ne!(removed, before);
        assert_ne!(store.grants_generation().unwrap(), generation);
        assert_eq!(delayed("equal", &ordinary_id, 100), "revoked");
        assert_eq!(
            store
                .secret_permissions_revoke(&ordinary_id, "operator", 100)
                .unwrap()["outcome"],
            "not_found"
        );
        assert_eq!(store.audit_tip().unwrap(), removed);
        assert_eq!(
            store
                .with_raw_conn(|conn| conn.query_row(
                    "SELECT count(*) FROM read_grants WHERE principal_id = ?1",
                    [holder],
                    |row| row.get::<_, i64>(0),
                ))
                .unwrap(),
            2
        );
    }

    #[test]
    fn credential_permission_subject_labels_cover_every_catalog_category() {
        let labels = [
            ("llm-provider", "Model provider logins and keys"),
            ("llm-gateway", "Company AI gateway keys"),
            ("data-warehouse", "Credentials in the data-warehouse group"),
            (
                "cloud-infrastructure",
                "Credentials in the cloud-infrastructure group",
            ),
            ("web-search", "Web search keys"),
            ("media-provider", "Speech and media keys"),
            ("embedding-provider", "Embedding model keys"),
            ("connector", "Connector sign-ins"),
            ("chat-bot", "Chat bot tokens"),
        ];
        assert_eq!(labels.len(), crate::catalog::CredentialCategory::ALL.len());
        for category in crate::catalog::CredentialCategory::ALL {
            let (_, expected) = labels
                .iter()
                .find(|(name, _)| *name == category.as_str())
                .expect("every catalog category has a pinned subject label");
            assert_eq!(
                credential_subject_label("category", category.as_str()),
                *expected
            );
        }
    }

    #[test]
    fn credential_permission_labels_cover_groups_and_operations() {
        for (category, expected) in [
            ("llm-provider", "Model provider logins and keys"),
            ("llm-gateway", "Company AI gateway keys"),
            ("web-search", "Web search keys"),
            ("media-provider", "Speech and media keys"),
            ("embedding-provider", "Embedding model keys"),
            ("connector", "Connector sign-ins"),
            ("browser-session", "Browser sign-ins"),
            ("github-app-native", "GitHub App keys"),
            ("anthropic-native", "Claude logins"),
            ("openai-native", "ChatGPT logins"),
            ("antigravity-native", "Antigravity logins"),
            ("custom", "Credentials in the custom group"),
        ] {
            assert_eq!(credential_subject_label("category", category), expected);
        }
        assert_eq!(credential_subject_label("exact", "key-1"), "key-1");
        assert_eq!(
            credential_subject_label("audience", "cortexkit-runners"),
            "CortexKit account tokens for cortexkit-runners"
        );
        for operation in [
            "read",
            "list",
            "sign",
            "open",
            "seal",
            "deposit",
            "account_token",
        ] {
            let empty = credential_scope_label("category", "custom", operation, 0);
            let populated = credential_scope_label("category", "custom", operation, 37);
            assert!(empty.contains("0 credentials"), "{empty}");
            assert!(populated.contains("37 credentials"), "{populated}");
            assert!(credential_scope_label("exact", "key-1", operation, 1).starts_with("can "));
        }
        assert_eq!(
            credential_scope_label("exact", "github_app:sample", "policy_token", 1),
            "can get GitHub tokens limited to what you allowed this bot"
        );
    }
}
