//! Read grants, scoped coverage, and credential taxonomy mutations.

use super::{store_agent_secrets::credential_permissions, *};
use crate::federation::{is_vault_transfer_id, valid_member_id, SELF_MEMBER_SETTING};

#[cfg(test)]
thread_local! {
    pub(super) static SCOPED_ENVELOPE_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn enrolled_name(conn: &rusqlite::Connection, token: &str) -> rusqlite::Result<Option<String>> {
    let Some(hash) = crate::enrollment::enrollment_secret_hash(token) else {
        return Ok(None);
    };
    Ok(enrollment::find_live_enrollment_by_hash(conn, &hash)?.map(|(_, name, _)| name))
}

pub(super) fn exact_only_key(id: &str) -> bool {
    crate::federation::is_bus_key_id(id) || crate::federation::is_bus_seal_key_id(id)
}

fn record_state(state: crate::federation::RemoteHomeState) -> RecordState {
    match state {
        crate::federation::RemoteHomeState::Active => RecordState::Active,
        crate::federation::RemoteHomeState::NeedsReauth => RecordState::NeedsReauth,
        crate::federation::RemoteHomeState::Corrupt => RecordState::Corrupt,
    }
}

fn same_key_digest(parts: &[&[u8]]) -> String {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part);
    }
    let bytes = digest.finalize();
    format!(
        "{:032x}",
        u128::from_be_bytes(bytes[..16].try_into().unwrap())
    )
}

fn is_github_app(id: &str, adapter: Option<&str>) -> bool {
    id.starts_with("github_app:")
        || adapter == Some(crate::refresh_adapters::github_app::ADAPTER_NAME)
}

fn login_same_key(home_member: &str, credential_id: &str) -> Option<String> {
    // Both sides use the full id the borrower sends to the home, not a local label.
    (valid_member_id(home_member)
        && !credential_id.is_empty()
        && !is_vault_transfer_id(credential_id))
    .then(|| {
        same_key_digest(&[
            b"ck-list-same-key/login/v1\0",
            home_member.as_bytes(),
            b"\0",
            credential_id.as_bytes(),
        ])
    })
}

/// The scoped-listing rows for every remote record `grants` reach, built from this
/// vault's storage alone, exactly as the local listing builds a row: operations
/// from the matching grants (deposit never lists), identity, adapter, MCP server
/// address, auth method and plan disclosed only to `read` or `list`, categories, provider ids and the
/// operator tier from this vault's own tables, `record_version` the last home
/// version and `state` the last authoritative home state.
fn scoped_remote_rows(
    entries: Vec<crate::federation::RemoteInventoryRow>,
    grants: &[ReadGrant],
    providers: &[RegisteredProvider],
) -> Vec<ScopedListRow> {
    let mut rows = Vec::new();
    for entry in entries {
        let record = entry.record;
        let operations: BTreeSet<GrantOperation> = grants
            .iter()
            .filter(|grant| grant.operation != GrantOperation::Deposit)
            .filter(|grant| match grant.selector_kind {
                SelectorKind::Exact => grant.selector == record.credential_id,
                SelectorKind::Audience => false,
                SelectorKind::Category => {
                    !exact_only_key(&record.credential_id)
                        && entry.categories.contains(&grant.selector)
                }
            })
            .map(|grant| grant.operation)
            .collect();
        if operations.is_empty() {
            continue;
        }
        let disclose = operations.contains(&GrantOperation::Read)
            || operations.contains(&GrantOperation::List);
        let (identity, refresh_adapter, auth_method, detected_plan) = if disclose {
            let auth_method = crate::list_auth_method::list_auth_method(
                CredentialKind::Oauth,
                record.refresh_adapter.as_deref(),
            );
            let mut identity = record.identity.clone();
            // A shared copy keeps the ChatGPT person id its home sent. Claude's
            // separate account and organization UUIDs never travel between vaults.
            if record.refresh_adapter.as_deref() != Some("openai") {
                identity.person_id = None;
            }
            identity.org_id = None;
            (
                Some(identity),
                record.refresh_adapter.clone(),
                auth_method,
                record.detected_plan.clone(),
            )
        } else {
            (None, None, None, None)
        };
        let (plan_tier, plan_tier_source) = crate::plan_detection::effective_plan(
            identity.as_ref().and(entry.plan_tier),
            detected_plan.as_ref(),
        );
        rows.push(ScopedListRow {
            same_key: if disclose
                && record.last_home_version != 0
                && record_state(record.last_home_state) != RecordState::Corrupt
                && !is_github_app(&record.credential_id, record.refresh_adapter.as_deref())
            {
                login_same_key(&record.home_member, &record.credential_id)
            } else {
                None
            },
            github_app: None,
            scopes: None,
            signed_in_at_ms: None,
            shared_copy: true,
            resource: record
                .mcp_resource()
                .filter(|_| disclose)
                .map(str::to_owned),
            org_id: None,
            token_ends_at_ms: None,
            plan_tier_since_ms: if plan_tier_source.as_deref() == Some("operator") {
                entry.plan_tier_since_ms
            } else {
                None
            },
            provider: crate::store::RegisteredProvider::service_for_id(
                providers,
                &record.credential_id,
            )
            .map(str::to_owned),
            incarnation: record.incarnation.clone(),
            plan_tier_observed_at_ms: match plan_tier_source.as_deref() {
                Some("operator") => entry.plan_tier_observed_at_ms,
                Some("detected") => record.detected_plan_tier_observed_at_ms,
                _ => None,
            },
            id: record.credential_id.clone(),
            categories: entry.categories,
            state: record_state(record.last_home_state),
            record_version: record.last_home_version,
            operations: operations.into_iter().collect(),
            identity,
            refresh_adapter,
            provider_ids: entry.provider_ids,
            plan_tier,
            plan_tier_source,
            auth_method,
        });
    }
    rows
}

fn scoped_coverage_conn(
    store: &EncryptedStore,
    conn: &rusqlite::Connection,
    (principal_kind, principal_id): (&str, &str),
    credential_id: &str,
    operation: GrantOperation,
    declared: &DeclaredGrantSet,
    closed_at_snapshot: bool,
) -> rusqlite::Result<ScopedCoverage> {
    let exact_only = exact_only_key(credential_id);
    let schema = read_schema_version(conn)?;
    let mut grants = read_grants_from_conn(conn, Some(principal_kind), Some(principal_id), schema)?;
    let gated_candidate = if closed_at_snapshot || store.grant_revoke_barrier().is_closed() {
        grant_revoke_barrier::partition_read_grants(
            conn,
            (principal_kind, principal_id),
            schema,
            &mut grants,
        )?
        .iter()
        .any(|grant| grant_revoke_barrier::could_cover(grant, credential_id, operation))
    } else {
        false
    };
    declared.union_into(principal_kind, principal_id, &mut grants);
    let has_settings_candidate = operation == GrantOperation::Read
        && principal_kind == "reserved"
        && declared.settings_refs.as_ref().is_some_and(|set| {
            set.module_id() == principal_id
                && set
                    .refs()
                    .binary_search_by(|id| id.as_str().cmp(credential_id))
                    .is_ok()
        });
    // A caller with only gated candidates must not look up the selector at all.
    if gated_candidate
        && !has_settings_candidate
        && !grants
            .iter()
            .any(|grant| grant_revoke_barrier::could_cover(grant, credential_id, operation))
    {
        return Ok(ScopedCoverage {
            covered: false,
            revocations_pending: true,
            settings_read: None,
            caller_active_grants: 0,
            holds_category_selector: false,
            id_exists: false,
            id_category_count: None,
        });
    }
    let grants: Vec<_> = grants
        .into_iter()
        .filter(|grant| grant.operation == operation)
        .filter(|grant| !exact_only || grant.selector_kind == SelectorKind::Exact)
        .map(|grant| (grant.selector_kind.as_str().to_owned(), grant.selector))
        .collect();
    let caller_active_grants = grants.len() as u32;
    if operation.uses_audience() {
        let covered = grants.iter().any(|(kind, selector)| {
            kind == SelectorKind::Audience.as_str() && credential_id == selector
        });
        return Ok(ScopedCoverage {
            covered,
            revocations_pending: !covered && gated_candidate,
            settings_read: None,
            caller_active_grants,
            holds_category_selector: false,
            id_exists: false,
            id_category_count: None,
        });
    }
    if operation == GrantOperation::Deposit {
        let categories = crate::catalog::category_defaults(credential_id);
        let covered = grants.iter().any(|(kind, selector)| {
            kind == SelectorKind::Category.as_str() && categories.contains(selector)
        });
        return Ok(ScopedCoverage {
            covered,
            revocations_pending: !covered && gated_candidate,
            settings_read: None,
            caller_active_grants,
            holds_category_selector: grants
                .iter()
                .any(|(kind, _)| kind == SelectorKind::Category.as_str()),
            // A fresh id has no stored categories: authorize the vault-assigned
            // defaults instead, without looking up any existing credential.
            id_exists: false,
            id_category_count: Some(categories.len() as u32),
        });
    }
    // The stored kind text is compared through the enum rather than against a
    // literal spelled again here: this predicate reads raw columns, so a
    // vocabulary change that misses it would silently cover nothing.
    let holds_category_selector = grants
        .iter()
        .any(|(kind, _)| kind == SelectorKind::Category.as_str());
    let mut covered = grants
        .iter()
        .any(|(kind, selector)| kind == SelectorKind::Exact.as_str() && credential_id == selector);
    // A remote record exists here as fully as a local one: local exact and
    // category grants reach it unchanged, with categories from this vault's
    // own remote-record set.
    let tables = metadata_tables_for(conn, credential_id)?;
    let pending = tables == Some(MetadataTables::Local)
        && conn.query_row(
            &format!(
                "SELECT {} FROM credentials WHERE credential_id=?1",
                github_app_store::install_pending_column(schema)
            ),
            [credential_id],
            |row| row.get::<_, bool>(0),
        )?;
    let tables = if pending { None } else { tables };
    let id_exists = tables.is_some();

    let id_category_count = if !covered && holds_category_selector {
        let categories = if pending {
            Vec::new()
        } else {
            let mut categories_stmt = conn.prepare(&format!(
                "SELECT category FROM {} WHERE credential_id = ?1 ORDER BY category",
                tables.unwrap_or(MetadataTables::Local).categories()
            ))?;
            let categories = categories_stmt
                .query_map(rusqlite::params![credential_id], |row| {
                    row.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            categories
        };
        covered = grants.iter().any(|(kind, selector)| {
            kind == SelectorKind::Category.as_str()
                && categories.iter().any(|category| selector == category)
        });
        Some(categories.len() as u32)
    } else {
        None
    };

    // Inspect the envelope in the same snapshot as grants and categories.
    let settings_read =
        if !covered && has_settings_candidate && tables == Some(MetadataTables::Local) {
            store.settings_read_pin(conn, credential_id)?
        } else {
            None
        };
    Ok(ScopedCoverage {
        covered: covered || settings_read.is_some(),
        revocations_pending: !covered && settings_read.is_none() && gated_candidate,
        caller_active_grants: caller_active_grants + u32::from(settings_read.is_some()),
        settings_read,
        holds_category_selector,
        id_exists,
        id_category_count,
    })
}

pub const BACKUP_ENABLE_AUDIENCE: &str = "cortexkit-account:backup-enable";
pub const BACKUP_READ_AUDIENCE: &str = "cortexkit-account:backup-read";
pub const RESTORE_AUDIENCE: &str = "cortexkit-engram:restore";
pub const BACKUP_AUDIENCE: &str = "cortexkit-engram:backup";
pub const COMPUTER_LINK_AUDIENCE: &str = "cortexkit-computer-link";

/// Account-token audiences accepted by both the exchange and declaration parser.
pub const ACCOUNT_TOKEN_AUDIENCES: [&str; 9] = [
    "cortexkit-runners",
    "cortexkit-account",
    "cortexkit-webhook-relay",
    "cortexkit-hub",
    BACKUP_ENABLE_AUDIENCE,
    BACKUP_READ_AUDIENCE,
    RESTORE_AUDIENCE,
    BACKUP_AUDIENCE,
    COMPUTER_LINK_AUDIENCE,
];

pub(super) struct ReservedAccountTokenAudience {
    audience: &'static str,
    module: &'static str,
    refusal: fn() -> StoreOpError,
    pub(super) declaration_reason: &'static str,
    lifetime_s: i64,
}

const RESERVED_ACCOUNT_TOKEN_AUDIENCES: &[ReservedAccountTokenAudience] = &[
    ReservedAccountTokenAudience {
        audience: "cortexkit-hub",
        module: "ckbus",
        refusal: || StoreOpError::HubAudienceReserved,
        declaration_reason: "cortexkit-hub audience is reserved for reserved:ckbus",
        lifetime_s: 900,
    },
    ReservedAccountTokenAudience {
        audience: BACKUP_ENABLE_AUDIENCE,
        module: "engram",
        refusal: || StoreOpError::BackupAudienceReserved,
        declaration_reason:
            "cortexkit-account:backup-enable audience is reserved for reserved:engram",
        lifetime_s: 300,
    },
    ReservedAccountTokenAudience {
        audience: BACKUP_READ_AUDIENCE,
        module: "engram",
        refusal: || StoreOpError::BackupAudienceReserved,
        declaration_reason:
            "cortexkit-account:backup-read audience is reserved for reserved:engram",
        lifetime_s: 900,
    },
    ReservedAccountTokenAudience {
        audience: RESTORE_AUDIENCE,
        module: "engram",
        refusal: || StoreOpError::BackupAudienceReserved,
        declaration_reason: "cortexkit-engram:restore audience is reserved for reserved:engram",
        lifetime_s: 900,
    },
    ReservedAccountTokenAudience {
        audience: BACKUP_AUDIENCE,
        module: "engram",
        refusal: || StoreOpError::BackupAudienceReserved,
        declaration_reason: "cortexkit-engram:backup audience is reserved for reserved:engram",
        lifetime_s: 900,
    },
    ReservedAccountTokenAudience {
        audience: COMPUTER_LINK_AUDIENCE,
        module: "callosum",
        refusal: || StoreOpError::ComputerLinkAudienceReserved,
        declaration_reason: "cortexkit-computer-link audience is reserved for reserved:callosum",
        lifetime_s: 900,
    },
];

pub(super) fn reserved_account_token_audience(
    audience: &str,
) -> Option<&'static ReservedAccountTokenAudience> {
    RESERVED_ACCOUNT_TOKEN_AUDIENCES
        .iter()
        .find(|rule| rule.audience == audience)
}

pub fn account_token_lifetime_s(audience: &str) -> i64 {
    reserved_account_token_audience(audience).map_or(900, |rule| rule.lifetime_s)
}

pub fn account_token_audience_admits(audience: &str, kind: &str, id: &str) -> bool {
    ACCOUNT_TOKEN_AUDIENCES.contains(&audience)
        && reserved_account_token_audience(audience).is_none_or(|rule| rule.admits(kind, id))
}

impl ReservedAccountTokenAudience {
    fn admits(&self, kind: &str, id: &str) -> bool {
        kind == "reserved" && id == self.module
    }
}

pub(super) fn validate_read_grant(
    principal_kind: &str,
    principal_id: &str,
    selector_kind: SelectorKind,
    selector: &str,
    operation: GrantOperation,
) -> Result<(), StoreOpError> {
    if is_github_app_companion_id(selector) {
        return Err(StoreOpError::NotFound);
    }
    if selector_kind == SelectorKind::Audience && operation == GrantOperation::AccountToken {
        if let Some(rule) = reserved_account_token_audience(selector) {
            if !rule.admits(principal_kind, principal_id) {
                return Err((rule.refusal)());
            }
        }
    }
    if crate::federation::is_bus_key_id(selector) {
        if selector_kind != SelectorKind::Exact {
            return Err(StoreOpError::BusKeyReserved);
        }
        crate::federation::bus_key_admits_grant(
            selector,
            &format!("{principal_kind}:{principal_id}"),
            operation,
        )
        .map_err(|_| StoreOpError::BusKeyReserved)?;
    }
    // The bus-seal allowlist already restricts exact grants to valid operations.
    // Let it name the reserved-key refusal even for an otherwise invalid operation.
    if selector_kind != SelectorKind::Exact || !crate::federation::is_bus_seal_key_id(selector) {
        selector_kind
            .validate_selector(selector, operation)
            .map_err(StoreOpError::Store)?;
    }
    // The transfer key's one admissible grant is checked before every other grant
    // rule, so an id under its prefix is refused by that name rather than by
    // whichever unrelated rule it happens to trip first.
    if selector_kind == SelectorKind::Exact {
        if crate::agent_secret::is_deposit_key(selector) {
            return Err(StoreOpError::NotFound);
        }
        if operation == GrantOperation::Sign && is_policy_root_id(selector) {
            return Err(StoreOpError::NotFound);
        }
        crate::federation::transfer_key_admits_grant(
            selector,
            &format!("{principal_kind}:{principal_id}"),
            operation,
        )
        .map_err(|_| crate::federation::key_grant_refusal(selector))?;
    }
    // An enrolled name outside the approval grammar could never be held, so a grant
    // to it is unusable. Only creation checks this: revocation keeps the wider rule
    // so grants created before this check can still be removed.
    if !matches!(principal_kind, "reserved" | "enrolled")
        || principal_id.is_empty()
        || principal_id.contains('|')
        || (principal_kind == "enrolled" && !valid_enrollment_name(principal_id))
    {
        return Err(StoreOpError::InvalidPrincipal);
    }
    if operation == GrantOperation::Deposit
        && (principal_kind != "reserved"
            || selector_kind != SelectorKind::Category
            || selector != "browser-session")
    {
        return Err(StoreOpError::InvalidDepositGrant);
    }
    if selector.is_empty()
        || (selector_kind == SelectorKind::Category
            && !crate::catalog::valid_category_name(selector))
    {
        return Err(StoreOpError::InvalidCategoryName);
    }
    Ok(())
}

pub(super) fn validate_grant_create_v2(
    principal_kind: &str,
    principal_id: &str,
    selector_kind: SelectorKind,
    selector: &str,
    operation: GrantOperation,
) -> Result<(), StoreOpError> {
    if selector_kind == SelectorKind::Category && !crate::catalog::valid_category_name(selector) {
        return Err(StoreOpError::InvalidCategoryName);
    }
    // Give the transfer-key refusal precedence over the generic grant validator.
    if selector_kind == SelectorKind::Exact {
        crate::federation::transfer_key_admits_grant(
            selector,
            &format!("{principal_kind}:{principal_id}"),
            operation,
        )
        .map_err(|_| crate::federation::key_grant_refusal(selector))?;
    }
    validate_read_grant(
        principal_kind,
        principal_id,
        selector_kind,
        selector,
        operation,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn create_read_grant_audited_tx(
    tx: &rusqlite::Transaction,
    audit_key: &[u8; 32],
    principal_kind: &str,
    principal_id: &str,
    selector_kind: SelectorKind,
    selector: &str,
    operation: GrantOperation,
    now: i64,
    provenance: GrantProvenance,
    ctx: AuditCtx<'_>,
) -> rusqlite::Result<usize> {
    let changed = tx.execute(
        "INSERT INTO read_grants \
         (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms, provenance) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT DO NOTHING",
        rusqlite::params![
            principal_kind,
            principal_id,
            selector_kind.as_str(),
            selector,
            operation.as_str(),
            now,
            provenance.as_str(),
        ],
    )?;
    if changed > 0 {
        append_audit_tx(
            tx,
            audit_key,
            &AuditRecord {
                op: ctx.op,
                credential_id: Some(format!(
                    "grant:{}:{principal_kind}:{principal_id}:{}|{selector}",
                    operation.as_str(),
                    selector_kind.as_str()
                )),
                payload_hash: None,
                actor: ctx.actor.to_string(),
                alarm: ctx.alarm,
            },
        )?;
        bump_grants_generation_tx(tx)?;
    }
    Ok(changed)
}

/// Advance the store-wide grant generation inside the caller's own transaction.
///
/// Grant and category mutations change what a principal reaches, and a consumer
/// enumerating its credentials reads the rows and this counter from one snapshot. The
/// bump therefore commits with the mutation that caused it: a counter advanced in a
/// separate transaction could be observed alongside the row set it predates, and a
/// consumer holding that pairing would record a high-water mark for state it never saw
/// and stop re-enumerating.
pub(super) fn bump_grants_generation_tx(tx: &rusqlite::Transaction) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE grants_generation SET value = value + 1 WHERE id = 1",
        [],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn revoke_read_grant_audited_tx(
    tx: &rusqlite::Transaction<'_>,
    audit_key: &[u8; 32],
    principal_kind: &str,
    principal_id: &str,
    selector_kind: SelectorKind,
    selector: &str,
    operation: GrantOperation,
    ctx: AuditCtx<'_>,
) -> rusqlite::Result<usize> {
    let changed = tx.execute(
        "DELETE FROM read_grants \
         WHERE principal_kind = ?1 AND principal_id = ?2 \
         AND selector_kind = ?3 AND selector = ?4 AND operation = ?5",
        rusqlite::params![
            principal_kind,
            principal_id,
            selector_kind.as_str(),
            selector,
            operation.as_str()
        ],
    )?;
    if changed > 0 {
        append_audit_tx(
            tx,
            audit_key,
            &AuditRecord {
                op: ctx.op,
                credential_id: Some(format!(
                    "grant:{}:{principal_kind}:{principal_id}:{}|{selector}",
                    operation.as_str(),
                    selector_kind.as_str()
                )),
                payload_hash: None,
                actor: ctx.actor.to_string(),
                alarm: ctx.alarm,
            },
        )?;
        bump_grants_generation_tx(tx)?;
    }
    Ok(changed)
}

pub(super) fn read_grants_from_conn(
    conn: &rusqlite::Connection,
    principal_kind: Option<&str>,
    principal_id: Option<&str>,
    schema_version: u32,
) -> rusqlite::Result<Vec<ReadGrant>> {
    // Legacy prefix grants cannot be represented by the current exact/category model.
    // Refuse explicitly rather than understating the reach of a stored grant. A store
    // with no grants table at all (bootstrapped, never migrated) holds no grants, so it
    // reads as empty instead of being refused for a schema it never reached.
    if schema_version < SELECTOR_SCHEMA_VERSION {
        let has_grants_table: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'read_grants')",
            [],
            |row| row.get(0),
        )?;
        if !has_grants_table {
            return Ok(Vec::new());
        }
        return Err(rusqlite::Error::InvalidParameterName(format!(
            "store schema {schema_version}: current selector kinds arrive with migration 10; \
             restart the daemon on this build to migrate the store, or read it with the \
             ck-auth that matches the store"
        )));
    }
    let selector_kind_column = "selector_kind";
    let selector_column = "selector";
    let selector_order = "selector";
    let sql = if principal_kind.is_some() && principal_id.is_some() {
        format!(
            "SELECT principal_kind, principal_id, {selector_kind_column}, {selector_column}, operation, created_at_ms \
             FROM read_grants WHERE principal_kind = ?1 AND principal_id = ?2 \
             ORDER BY {selector_kind_column}, {selector_order}, operation"
        )
    } else {
        format!(
            "SELECT principal_kind, principal_id, {selector_kind_column}, {selector_column}, operation, created_at_ms \
             FROM read_grants ORDER BY principal_kind, principal_id, {selector_kind_column}, {selector_order}, operation"
        )
    };
    let mut stmt = conn.prepare(&sql)?;
    let parse = |row: &rusqlite::Row<'_>| {
        let selector_kind = row
            .get::<_, String>(2)?
            .parse()
            .map_err(|message: String| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::types::Type::Text,
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        message,
                    )),
                )
            })?;
        let operation = row
            .get::<_, String>(4)?
            .parse()
            .map_err(|message: String| {
                rusqlite::Error::FromSqlConversionFailure(
                    4,
                    rusqlite::types::Type::Text,
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        message,
                    )),
                )
            })?;
        Ok(ReadGrant {
            principal_kind: row.get(0)?,
            principal_id: row.get(1)?,
            selector_kind,
            selector: row.get(3)?,
            operation,
            created_at_ms: row.get(5)?,
        })
    };
    // The SQL ORDER BY is the listing's order, and it sorts on the stored TEXT. Do not
    // re-sort here by the enums: their declaration order (exact before category, open
    // after sign) is not the text order, and `ck auth grants` refuses a listing whose
    // text order is not strictly increasing, so a re-sort takes the operator's only
    // grant inventory down as soon as one principal holds both selector kinds.
    let grants = if let (Some(kind), Some(id)) = (principal_kind, principal_id) {
        stmt.query_map(rusqlite::params![kind, id], parse)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        stmt.query_map([], parse)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    Ok(grants)
}

/// List operation grants from a store file WITHOUT a lease or a master key, with the
/// store's recorded schema version.
///
/// The version rides along for the same reason as the metadata reader: a store one
/// migration behind has no category grants yet, and a caller that renders the grant
/// set has to be able to say so rather than present a prefix-only view as complete.
pub fn list_read_grants_read_only_with_schema(
    store_path: &std::path::Path,
) -> Result<(Vec<ReadGrant>, u32), StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    let conn = rusqlite::Connection::open_with_flags(
        store_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(map)?;
    let schema_version = read_schema_version(&conn).map_err(map)?;
    read_grants_from_conn(&conn, None, None, schema_version)
        .map(|grants| (grants, schema_version))
        .map_err(map)
        .map_err(|error| match error {
            StoreOpError::Store(message) if message.contains("no such table: read_grants") => {
                StoreOpError::NotFound
            }
            other => other,
        })
}

/// List operation grants from a store file WITHOUT a lease or a master key.
///
/// A thin wrapper over [`list_read_grants_read_only_with_schema`] for callers that want
/// only the rows. Reach for the version-aware reader when the caller has to say
/// anything about what the store is missing; do not add a third reader beside these two.
pub fn list_read_grants_read_only(
    store_path: &std::path::Path,
) -> Result<Vec<ReadGrant>, StoreOpError> {
    list_read_grants_read_only_with_schema(store_path).map(|(grants, _)| grants)
}

impl EncryptedStore {
    // ---- principal-scoped operation grants ------------------------------

    /// Install a built-in operation grant and append its audit transition in one
    /// transaction so neither change can commit without the other. Operator commands
    /// and approved access requests use the authority-checked grant creation path.
    ///
    /// TWO PRINCIPAL KINDS, AND THE LIST IS CLOSED. `reserved` names a supervised module,
    /// attested by the supervisor's launch nonce. `enrolled` names a consumer this vault
    /// itself admitted through the enrollment ceremony. A grant may only name one of
    /// those two, and that closure is the reason `Principal::Direct` cannot be granted
    /// to: a grant to an unattested caller is a grant to every same-UID process on the
    /// machine, unrevocable in practice because there is nothing to revoke.
    ///
    /// `enrolled` is NOT validated against the live enrollment table here, deliberately.
    /// A grant may be created before its consumer enrolls — that is how an operator
    /// prepares reach for a module about to be installed — and coupling the two would
    /// make grant creation depend on ceremony ordering. What defends it is the resolver:
    /// a token only resolves to a name with a LIVE enrollment, so a grant naming a name
    /// that never enrolled, or one since revoked, reaches nothing.
    pub fn create_read_grant_audited(
        &self,
        principal_kind: &str,
        principal_id: &str,
        selector_kind: SelectorKind,
        selector: &str,
        operation: GrantOperation,
        ctx: AuditCtx<'_>,
    ) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            if let Err(error) = validate_read_grant(
                principal_kind,
                principal_id,
                selector_kind,
                selector,
                operation,
            ) {
                return Ok(Err(error));
            }
            let changed = create_read_grant_audited_tx(
                tx,
                &self.audit_key,
                principal_kind,
                principal_id,
                selector_kind,
                selector,
                operation,
                grant_install_ms(),
                GrantProvenance::BuiltInDefault,
                ctx,
            )?;
            if changed == 0 {
                return Ok(Err(StoreOpError::AlreadyExists));
            }
            Ok(Ok(()))
        })?
    }

    #[cfg(test)]
    pub(crate) fn grant_create_v2(
        &self,
        principal_kind: &str,
        principal_id: &str,
        selector_kind: SelectorKind,
        selector: &str,
        operation: GrantOperation,
        actor: &str,
    ) -> Result<serde_json::Value, StoreOpError> {
        self.grant_create_v2_approved(
            principal_kind,
            principal_id,
            selector_kind,
            selector,
            operation,
            actor,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn grant_create_v2_approved(
        &self,
        principal_kind: &str,
        principal_id: &str,
        selector_kind: SelectorKind,
        selector: &str,
        operation: GrantOperation,
        actor: &str,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<serde_json::Value, StoreOpError> {
        self.fenced_write_approved(approval, |tx| {
            let now = grant_install_ms();
            let result = self.grant_create_v2_tx(
                tx,
                ApplyAuthority::AdminMac,
                principal_kind,
                principal_id,
                selector_kind,
                selector,
                operation,
                actor,
                now,
            )?;
            if let Some(press) = approval.terminal_history() {
                if result
                    .as_ref()
                    .is_ok_and(|reply| reply["grant_created"] == true)
                {
                    let rows = credential_permissions::permission_rows_matching(tx, |grant| {
                        grant.principal_kind == principal_kind
                            && grant.principal_id == principal_id
                            && grant.selector_kind == selector_kind
                            && grant.selector == selector
                            && grant.operation == operation
                    })?;
                    press.save(tx, terminal_history::Kind::Given, now, rows)?;
                }
            }
            Ok(result)
        })?
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn grant_create_v2_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        authority: ApplyAuthority<'_>,
        principal_kind: &str,
        principal_id: &str,
        selector_kind: SelectorKind,
        selector: &str,
        operation: GrantOperation,
        actor: &str,
        now: i64,
    ) -> rusqlite::Result<Result<serde_json::Value, StoreOpError>> {
        let provenance = authority.grant_provenance();
        authority.assert_approved(tx)?;
        if let Err(error) = validate_grant_create_v2(
            principal_kind,
            principal_id,
            selector_kind,
            selector,
            operation,
        ) {
            return Ok(Err(error));
        }
        let changed = create_read_grant_audited_tx(
            tx,
            &self.audit_key,
            principal_kind,
            principal_id,
            selector_kind,
            selector,
            operation,
            now,
            provenance,
            AuditCtx::route_admin(AuditOp::GrantCreate, actor),
        )?;
        Ok(Ok(Self::grant_create_v2_result_tx(
            tx,
            principal_kind,
            principal_id,
            selector_kind,
            selector,
            operation,
            changed != 0,
        )))
    }

    pub(crate) fn grant_create_v2_result_tx(
        tx: &rusqlite::Transaction<'_>,
        principal_kind: &str,
        principal_id: &str,
        selector_kind: SelectorKind,
        selector: &str,
        operation: GrantOperation,
        created: bool,
    ) -> serde_json::Value {
        let mut result = if created {
            serde_json::json!({"grant_created": true})
        } else {
            serde_json::json!({"grant_created": false, "already_granted": true})
        };
        // The declaration inventory is advisory; a listing fault must not hide a grant.
        if principal_kind == "reserved"
            && declared_grants::declared_sets_from_conn(tx).is_ok_and(|listing| {
                listing.covers(principal_id, selector_kind, selector, operation)
            })
        {
            result["declared_covers"] = serde_json::json!(true);
        }
        result
    }

    /// Revoke exactly one selector-kind-specific grant and audit the transition.
    pub fn revoke_read_grant_audited(
        &self,
        principal_kind: &str,
        principal_id: &str,
        selector_kind: SelectorKind,
        selector: &str,
        operation: GrantOperation,
        ctx: AuditCtx<'_>,
    ) -> Result<(), StoreOpError> {
        self.revoke_read_grant_with_history(
            principal_kind,
            principal_id,
            selector_kind,
            selector,
            operation,
            ctx,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn revoke_read_grant_with_history(
        &self,
        principal_kind: &str,
        principal_id: &str,
        selector_kind: SelectorKind,
        selector: &str,
        operation: GrantOperation,
        ctx: AuditCtx<'_>,
        history: Option<terminal_history::Press>,
    ) -> Result<(), StoreOpError> {
        selector_kind
            .validate_selector(selector, operation)
            .map_err(StoreOpError::Store)?;
        // Before the closed kind list, it is the transfer key's own fence that answers:
        // an id under its prefix is refused by that name rather than by whichever
        // unrelated rule it happens to trip first. Revocation is fenced too, so the
        // vault and a caller cannot disagree about which grants the key may hold; the
        // admitted announce read can still be revoked.
        if matches!(selector_kind, SelectorKind::Exact) {
            crate::federation::transfer_key_admits_grant(
                selector,
                &format!("{principal_kind}:{principal_id}"),
                operation,
            )
            .map_err(|_| crate::federation::key_grant_refusal(selector))?;
        }
        // Same closed kind list as creation. If revocation accepted a NARROWER set than
        // creation, a grant could be created and never revocable through this API -- the
        // asymmetry that turns a reach mistake into a permanent one.
        if !matches!(principal_kind, "reserved" | "enrolled")
            || principal_id.is_empty()
            || principal_id.contains('|')
        {
            return Err(StoreOpError::InvalidPrincipal);
        }
        if selector.is_empty() {
            return Err(StoreOpError::InvalidCategoryName);
        }
        let changed = self.fenced_write(|tx| {
            let before = if history.is_some() {
                credential_permissions::permission_rows_matching(tx, |grant| {
                    grant.principal_kind == principal_kind
                        && grant.principal_id == principal_id
                        && grant.selector_kind == selector_kind
                        && grant.selector == selector
                        && grant.operation == operation
                })?
            } else {
                Vec::new()
            };
            let changed = revoke_read_grant_audited_tx(
                tx,
                &self.audit_key,
                principal_kind,
                principal_id,
                selector_kind,
                selector,
                operation,
                ctx,
            )?;
            if let Some(press) = history.filter(|_| changed != 0) {
                press.save(tx, terminal_history::Kind::Removed, now_ms(), before)?;
            }
            Ok(changed)
        })?;
        if changed == 0 {
            return Err(StoreOpError::NotFound);
        }
        Ok(())
    }

    /// Keep the boolean compatibility API by delegating to `evaluate_scoped_coverage`
    /// and returning only whether the requested operation is covered.
    pub fn read_grant_covers(
        &self,
        principal_kind: &str,
        principal_id: &str,
        credential_id: &str,
        operation: GrantOperation,
        declared: &DeclaredGrantSet,
    ) -> Result<bool, StoreOpError> {
        Ok(self
            .evaluate_scoped_coverage(
                principal_kind,
                principal_id,
                credential_id,
                operation,
                declared,
            )?
            .covered)
    }

    /// Evaluate all facts used by scoped authorization. Category rows are read only
    /// when no exact selector covered and this operation has a category selector.
    pub fn evaluate_scoped_coverage(
        &self,
        principal_kind: &str,
        principal_id: &str,
        credential_id: &str,
        operation: GrantOperation,
        declared: &DeclaredGrantSet,
    ) -> Result<ScopedCoverage, StoreOpError> {
        let bus_key = crate::federation::is_bus_key_id(credential_id);
        if bus_key {
            crate::federation::bus_key_admits_grant(
                credential_id,
                &format!("{principal_kind}:{principal_id}"),
                operation,
            )
            .map_err(|_| StoreOpError::BusKeyReserved)?;
        }
        if crate::agent_secret::is_deposit_key(credential_id)
            || is_github_app_companion_id(credential_id)
        {
            return Err(StoreOpError::NotFound);
        }
        // An open signal must not authorize grants from a snapshot taken before
        // the revocation that opened the barrier was applied.
        let closed_at_snapshot = self.grant_revoke_barrier().is_closed();
        self.store
            .with_read(|conn| {
                scoped_coverage_conn(
                    self,
                    conn,
                    (principal_kind, principal_id),
                    credential_id,
                    operation,
                    declared,
                    closed_at_snapshot,
                )
            })
            .map_err(StoreOpError::from)
    }

    /// Resolve a bearer and evaluate its grants in the same read transaction.
    pub fn evaluate_enrolled_scoped_coverage(
        &self,
        token: &str,
        credential_id: &str,
        operation: GrantOperation,
    ) -> Result<Option<(String, ScopedCoverage)>, StoreOpError> {
        if crate::federation::is_bus_key_id(credential_id)
            || crate::agent_secret::is_deposit_key(credential_id)
            || is_github_app_companion_id(credential_id)
        {
            return Ok(None);
        }
        let closed_at_snapshot = self.grant_revoke_barrier().is_closed();
        self.store
            .with_read(|conn| {
                let Some(name) = enrolled_name(conn, token)? else {
                    return Ok(None);
                };
                let coverage = scoped_coverage_conn(
                    self,
                    conn,
                    ("enrolled", &name),
                    credential_id,
                    operation,
                    &DeclaredGrantSet::empty(),
                    closed_at_snapshot,
                )?;
                Ok(Some((name, coverage)))
            })
            .map_err(StoreOpError::from)
    }

    /// The store-wide grant generation: every grant and category mutation advances it
    /// in its own transaction, so a consumer that observes a changed value knows the
    /// set of credentials it may reach has moved and re-enumerates.
    ///
    /// Seeded to 1 by the migration that creates the row, and a store row rather than
    /// a process counter, so it never regresses across a restart.
    pub fn grants_generation(&self) -> Result<u64, StoreOpError> {
        self.store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT value FROM grants_generation WHERE id = 1",
                    [],
                    |row| row.get::<_, i64>(0).map(|value| value as u64),
                )
            })
            .map_err(StoreOpError::from)
    }

    /// List every grant in deterministic principal/kind/selector/operation order.
    pub fn list_read_grants(&self) -> Result<Vec<ReadGrant>, StoreOpError> {
        self.store
            .with_conn(|conn| read_grants_from_conn(conn, None, None, read_schema_version(conn)?))
            .map_err(StoreOpError::from)
    }

    /// Enumerate one principal's visible rows and grants from one read snapshot.
    pub fn list_scoped_snapshot(
        &self,
        principal_kind: &str,
        principal_id: &str,
        declared: &DeclaredGrantSet,
    ) -> Result<ScopedListSnapshot, StoreOpError> {
        self.scoped_inventory_snapshot_inner(
            ScopedInventoryCaller::Principal {
                kind: principal_kind,
                id: principal_id,
            },
            declared,
            false,
            false,
            || Ok(()),
        )?
        .map(|snapshot| snapshot.list)
        .ok_or(StoreOpError::NotFound)
    }

    /// The list projection and held-key generations from the same SQLite snapshot.
    /// Key kind is sealed, so watch recomputation also opens sign/open-only rows
    /// internally. Neither their identity nor their material is disclosed by this API.
    pub fn watch_scoped_snapshot(
        &self,
        principal_kind: &str,
        principal_id: &str,
        declared: &DeclaredGrantSet,
    ) -> Result<(ScopedListSnapshot, Vec<(String, u64)>), StoreOpError> {
        self.scoped_inventory_snapshot_inner(
            ScopedInventoryCaller::Principal {
                kind: principal_kind,
                id: principal_id,
            },
            declared,
            true,
            false,
            || Ok(()),
        )?
        .map(|snapshot| (snapshot.list, snapshot.key_versions))
        .ok_or(StoreOpError::NotFound)
    }

    /// Read the complete list/watch projection, including any enrolled authority, in
    /// one transaction. A presented bearer never falls back to the route principal.
    pub fn scoped_inventory_snapshot(
        &self,
        caller: ScopedInventoryCaller<'_>,
        declared: &DeclaredGrantSet,
        include_keys: bool,
    ) -> Result<Option<ScopedInventorySnapshot>, StoreOpError> {
        self.scoped_inventory_snapshot_inner(caller, declared, include_keys, true, || Ok(()))
    }

    #[cfg(test)]
    pub(super) fn list_scoped_snapshot_with_hook<F>(
        &self,
        principal_kind: &str,
        principal_id: &str,
        after_grants: F,
    ) -> Result<ScopedListSnapshot, StoreOpError>
    where
        F: FnOnce() -> rusqlite::Result<()>,
    {
        self.scoped_inventory_snapshot_inner(
            ScopedInventoryCaller::Principal {
                kind: principal_kind,
                id: principal_id,
            },
            &DeclaredGrantSet::empty(),
            false,
            false,
            after_grants,
        )?
        .map(|snapshot| snapshot.list)
        .ok_or(StoreOpError::NotFound)
    }

    fn scoped_inventory_snapshot_inner<F>(
        &self,
        caller: ScopedInventoryCaller<'_>,
        declared: &DeclaredGrantSet,
        include_keys: bool,
        include_remote: bool,
        after_grants: F,
    ) -> Result<Option<ScopedInventorySnapshot>, StoreOpError>
    where
        F: FnOnce() -> rusqlite::Result<()>,
    {
        let closed_at_snapshot = self.grant_revoke_barrier().is_closed();
        let now = now_ms();
        let mut snapshot = self
            .store
            .with_read(|conn| {
                let (principal_kind, principal_id) = match caller {
                    ScopedInventoryCaller::Principal { kind, id } => (kind, id.to_owned()),
                    ScopedInventoryCaller::EnrollmentToken(token) => {
                        let Some(id) = enrolled_name(conn, token)? else { return Ok(None) };
                        ("enrolled", id)
                    }
                };
                let schema_version = read_schema_version(conn)?;
                let registered_providers = registered_providers::from_conn(conn)?;
                let mut grants = read_grants_from_conn(
                    conn,
                    Some(principal_kind),
                    Some(&principal_id),
                    schema_version,
                )?;
                let revocations_pending = if closed_at_snapshot || self.grant_revoke_barrier().is_closed() {
                    grant_revoke_barrier::partition_read_grants(
                        conn, (principal_kind, &principal_id), schema_version, &mut grants,
                    )?.iter().any(|grant| matches!(grant.operation, GrantOperation::Read | GrantOperation::List))
                } else {
                    false
                };
                declared.union_into(principal_kind, &principal_id, &mut grants);
                // An install-pending App is absent from scoped inventory. Keep its exact
                // policy_token grants out of coverage and grant tuples too, so creating
                // the grant cannot disclose the App id before publication.
                let pending_policy_tokens = if grants.iter().any(|grant| {
                    grant.selector_kind == SelectorKind::Exact
                        && grant.operation == GrantOperation::PolicyToken
                }) {
                    let sql = format!(
                        "SELECT credential_id FROM credentials WHERE {} = 1",
                        github_app_store::install_pending_column(schema_version)
                    );
                    let mut stmt = conn.prepare(&sql)?;
                    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                    rows.collect::<rusqlite::Result<BTreeSet<_>>>()?
                } else {
                    BTreeSet::new()
                };
                grants.retain(|grant| {
                    grant.selector_kind != SelectorKind::Exact
                        || (!crate::agent_secret::is_deposit_key(&grant.selector)
                            && !is_github_app_companion_id(&grant.selector)
                            && !(grant.operation == GrantOperation::PolicyToken
                                && pending_policy_tokens.contains(&grant.selector)))
                });
                after_grants()?;

                // Resolve coverage without fetching envelopes. A row reached by both
                // an exact and a category grant is fetched only once.
                let mut covered = BTreeMap::<String, BTreeSet<GrantOperation>>::new();
                let mut by_category = BTreeMap::<&str, BTreeSet<GrantOperation>>::new();
                for grant in &grants {
                    if grant.operation == GrantOperation::Deposit {
                        continue;
                    }
                    match grant.selector_kind {
                        SelectorKind::Exact => {
                            covered
                                .entry(grant.selector.clone())
                                .or_default()
                                .insert(grant.operation);
                        }
                        SelectorKind::Category => {
                            by_category
                                .entry(grant.selector.as_str())
                                .or_default()
                                .insert(grant.operation);
                        }
                        SelectorKind::Audience => {}
                    }
                }
                if !by_category.is_empty() {
                    let mut stmt =
                        conn.prepare("SELECT credential_id, category FROM credential_categories")?;
                    let mut categories = stmt.query([])?;
                    while let Some(row) = categories.next()? {
                        let category: String = row.get(1)?;
                        if let Some(operations) = by_category.get(category.as_str()) {
                            let id: String = row.get(0)?;
                            if !crate::agent_secret::is_deposit_key(&id)
                                && !is_github_app_companion_id(&id)
                                && !exact_only_key(&id) {
                                covered
                                    .entry(id)
                                    .or_default()
                                    .extend(operations.iter().copied());
                            }
                        }
                    }
                }
                let read_remote = include_remote && (!covered.is_empty() || !by_category.is_empty());
                let mut rows = Vec::new();
                let mut keys = Vec::new();
                let gateways = if covered.is_empty() {
                    Default::default()
                } else {
                let can_list_identity = covered.values().any(|ops| {
                    ops.contains(&GrantOperation::Read) || ops.contains(&GrantOperation::List)
                });
                let (credential_backings, self_member) = if can_list_identity {
                    (
                        sync::scoped_credential_backings(conn, schema_version)?,
                        federation_store::read_setting(conn, SELF_MEMBER_SETTING)?,
                    )
                } else {
                    (BTreeMap::new(), None)
                };
                let gateways = gateway::scoped_settings(conn, schema_version, |id| {
                    covered.get(id).is_some_and(|ops| ops.contains(&GrantOperation::Read) || ops.contains(&GrantOperation::List))
                })?;
                let mut stmt = conn.prepare(&format!(
                    "SELECT credential_id, record_version, state, envelope, \
                     COALESCE((SELECT group_concat(category, ',') FROM (\
                          SELECT category FROM credential_categories WHERE credential_id = credentials.credential_id ORDER BY category\
                         )), ''), {}, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM credentials WHERE credential_id = ?1 AND {} = 0",
                    provider_ids_column(schema_version), plan_tier_column(schema_version),
                    if schema_version >= 33 { "incarnation" } else { "''" },
                    plan_tier_observed_column(schema_version), plan_tier_since_column(schema_version),
                     if schema_version >= POLICY_ROOT_SCHEMA_VERSION {
                         "github_app_id, github_app_slug, github_app_created_at_ms, github_app_agent"
                     } else if schema_version >= AGENT_POLICY_SCHEMA_VERSION {
                         "github_app_id, github_app_slug, NULL, NULL"
                     } else {
                         "NULL, NULL, NULL, NULL"
                    },
                    if schema_version >= CREDENTIAL_ORG_SCHEMA_VERSION { orgs::ORG_ID_COLUMN } else { "NULL" },
                      metadata::token_ends_at_column(schema_version),
                     metadata::signed_in_at_column(schema_version),
                     metadata::refresh_adapter_column(schema_version),
                     github_app_store::install_pending_column(schema_version),
                ))?;

                for (id, operations) in covered {
                    let candidate = stmt.query_row([&id], |row| {
                        let envelope_bytes = row.get::<_, Vec<u8>>(3)?;
                        #[cfg(test)]
                        SCOPED_ENVELOPE_COPIES.with(|count| count.set(count.get() + 1));
                        Ok((
                            row.get::<_, i64>(1)? as u64,
                            RecordState::from_str(&row.get::<_, String>(2)?),
                            envelope_bytes,
                            split_categories(row.get::<_, String>(4)?),
                            split_provider_ids(row.get::<_, String>(5)?),
                            row.get::<_, Option<String>>(6)?,
                            row.get::<_, String>(7)?,
                            row.get::<_, Option<i64>>(8)?,
                            row.get::<_, Option<i64>>(9)?,
                             row.get::<_, Option<String>>(10)?,
                             row.get::<_, Option<String>>(11)?,
                             row.get::<_, Option<i64>>(12)?,
                             row.get::<_, Option<String>>(13)?,
                             row.get::<_, Option<String>>(14)?,
                             row.get::<_, Option<i64>>(15)?,
                             row.get::<_, Option<i64>>(16)?,
                             row.get::<_, Option<String>>(17)?,
                        ))
                    }).optional()?;
                    let Some((
                        record_version,
                        state,
                        envelope_bytes,
                        categories,
                        provider_ids,
                        plan_tier,
                        incarnation,
                        operator_observed_at_ms,
                        operator_since_ms,
                         github_app_id,
                         github_app_slug,
                         github_app_created_at_ms,
                         github_app_agent,
                         org_id,
                         token_ends_at_ms,
                         signed_in_at_ms,
                         noted_adapter,
                    )) = candidate else {
                        // An exact selector can name a row that is not stored locally.
                        continue;
                    };
                    // `read` and `list` both authorize the row's identity and adapter;
                    // a row reached only by `sign` or `open` stays sealed. Unsealing here
                    // serves metadata only, and no payload leaves this function.
                    //
                    // A row already quarantined as `corrupt` is listed sealed too, with
                    // state `corrupt` and no identity. The vault knows it can't be read,
                    // and unsealing it would fail this whole listing for every row the
                    // caller reaches. A row still stored as readable whose envelope fails
                    // to open does fail the snapshot below: that is corruption nothing has
                    // recorded yet, and it must not be listed as if it were healthy.
                    let disclose_identity = operations.contains(&GrantOperation::Read)
                        || operations.contains(&GrantOperation::List);
                    let github_app = if disclose_identity {
                         github_app_id.zip(github_app_slug).map(|(app_id, slug)| ListedGitHubApp {
                             app_id,
                             slug,
                             attestation: github_app_created_at_ms.zip(github_app_agent)
                                 .map(|(created_at_ms, agent)| GitHubAppAttestation::Vault { created_at_ms, agent }),
                         })
                    } else {
                        None
                    };
                    let is_gateway = if let Some(settings) = gateways.get(&id) {
                        // Settings left from an earlier lifetime of this id can't describe
                        // this row. Omit the row rather than fail every caller's listing:
                        // both were read in this one transaction, so this is stale data,
                        // not a race a retry would cure.
                        if settings.incarnation != incarnation {
                            continue;
                        }
                        true
                    } else {
                        false
                    };
                    let mut state = state;
                    let mut same_key = None;
                    let decoded_record = if state != RecordState::Corrupt
                        && (include_keys || disclose_identity)
                    {
                        let plaintext = envelope::open(
                            &self.key,
                            &envelope_bytes,
                            &RecordBinding {
                                credential_id: &id,
                                record_version,
                            },
                        )
                        .map_err(|error| {
                            rusqlite::Error::FromSqlConversionFailure(
                                3,
                                rusqlite::types::Type::Blob,
                                Box::new(error),
                            )
                        })?;
                        let record = VaultRecord::decode(&plaintext)
                                .map_err(|error| {
                                    rusqlite::Error::FromSqlConversionFailure(
                                        3,
                                        rusqlite::types::Type::Blob,
                                        Box::new(std::io::Error::new(
                                            std::io::ErrorKind::InvalidData,
                                            error.to_string(),
                                        )),
                                    )
                                })?;
                        let auth_method = crate::list_auth_method::list_auth_method_with_gateway(
                            record.kind,
                            record.refresh_adapter.as_deref(),
                            is_gateway,
                        );
                        if include_keys && record.kind.is_vault_held_key() {
                            keys.push((id.clone(), record_version));
                        }
                        if disclose_identity {
                            state = crate::health::state_by_clock(state, metadata::over_from_ms(&record), now);
                        }
                        if disclose_identity && github_app.is_none()
                            && !is_github_app(&id, record.refresh_adapter.as_deref())
                        {
                            if record.is_refreshable()
                                && matches!(state, RecordState::Active | RecordState::NeedsReauth)
                            {
                                same_key = self_member.as_deref().and_then(|home| login_same_key(home, &id));
                            } else if state != RecordState::Retired
                                && record.kind.payload_gettable()
                                && sync_local::credential_syncs(&id, &record, false)
                            {
                                same_key = credential_backings.get(&id).map(|item_id| {
                                    same_key_digest(&[b"ck-list-same-key/item/v1\0", item_id.as_bytes()])
                                });
                            }
                        }
                        let resource = crate::refresh_adapters::mcp::record_resource(&id, &record).map(str::to_owned);
                        let scopes = crate::granted_scopes::for_record(&record);
                        // ChatGPT identity is read from the current access token, just as
                        // get/get_scoped do, so a refresh or replacement cannot leave a
                        // listing showing the previous seat. Other providers retain their
                        // existing sealed-identity projection.
                        let openai_person_id = (record.refresh_adapter.as_deref() == Some("openai"))
                            .then(|| crate::provider_identity::person_id_for_record(&id, &record));
                        let mut identity = record.identity;
                        if let Some(person_id) = openai_person_id {
                            identity.person_id = person_id;
                        }
                        disclose_identity.then_some((identity, record.refresh_adapter, auth_method, record.detected_plan, record.detected_plan_tier_observed_at_ms, resource, scopes))
                    } else {
                        None
                    };
                     let (identity, refresh_adapter, auth_method, detected_plan, detected_observed_at_ms, resource, scopes) = match decoded_record {
                         Some((identity, adapter, auth_method, detected_plan, observed, resource, scopes)) => {
                             (Some(identity), adapter, auth_method, detected_plan, observed, resource, scopes)
                        }
                         None => (None, None, is_gateway.then_some(crate::ListAuthMethod::Gateway), None, None, None, None),
                    };
                    let (plan_tier, plan_tier_source) = crate::plan_detection::effective_plan(
                        identity.as_ref().and(plan_tier), detected_plan.as_ref(),
                    );
                     rows.push(ScopedListRow {
                        same_key,
                         github_app,
                         resource,
                         scopes,
                         signed_in_at_ms: if disclose_identity && state != RecordState::Corrupt { signed_in_at_ms } else { None },
                         shared_copy: false,
                        token_ends_at_ms: if disclose_identity { metadata::shown_end(&id, noted_adapter.as_deref(), token_ends_at_ms) } else { None },
                        plan_tier_since_ms: if plan_tier_source.as_deref() == Some("operator") { operator_since_ms } else { None },
                        provider: RegisteredProvider::service_for_id(&registered_providers, &id).map(str::to_owned),
                        incarnation,
                        plan_tier_observed_at_ms: match plan_tier_source.as_deref() {
                            Some("operator") => operator_observed_at_ms,
                            Some("detected") => detected_observed_at_ms,
                            _ => None,
                        },
                        id,
                        categories,
                        state,
                        record_version,
                        operations: operations.into_iter().collect(),
                        plan_tier,
                        plan_tier_source,
                        org_id: if identity.is_some() { org_id } else { None },
                        identity,
                        refresh_adapter,
                        provider_ids,
                        auth_method,
                    });
                }
                gateways
                };
                if read_remote {
                    rows.extend(scoped_remote_rows(Self::remote_inventory_in_snapshot(conn)?, &grants, &registered_providers));
                    rows.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
                }
                let conditions = if include_remote {
                    conditions::scoped_inventory_conditions(conn, schema_version, &rows)?
                } else {
                    BTreeMap::new()
                };
                Ok(Some(ScopedInventorySnapshot {
                    revocations_pending,
                    principal_id,
                    list: ScopedListSnapshot { rows, grants },
                    key_versions: keys,
                    providers: registered_providers,
                    gateways,
                    conditions,
                    charge_basis: charge_basis_store::charge_basis_inventory(conn, schema_version)?,
                }))
            })
            .map_err(StoreOpError::from)?;
        if let Some(snapshot) = &mut snapshot {
            self.withhold_untrusted_catalog(&mut snapshot.charge_basis);
        }
        Ok(snapshot)
    }

    /// Return one credential's sorted category set.
    ///
    /// For a remote record this is this vault's own set for it, kept in the remote
    /// tables.
    pub fn categories(&self, credential_id: &str) -> Result<Vec<String>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let tables =
                    metadata_tables_for(conn, credential_id)?.unwrap_or(MetadataTables::Local);
                let mut stmt = conn.prepare(&format!(
                    "SELECT category FROM {} WHERE credential_id = ?1 ORDER BY category",
                    tables.categories()
                ))?;
                let categories = stmt
                    .query_map(rusqlite::params![credential_id], |row| {
                        row.get::<_, String>(0)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(categories)
            })
            .map_err(StoreOpError::from)
    }

    /// Apply a normalized category-set transition and append exactly one audit row.
    /// Returns false for a successful no-op.
    pub fn set_categories_audited(
        &self,
        credential_id: &str,
        mode: SetCategoryMode,
        categories: &[String],
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.set_categories_audited_approved(
            credential_id,
            mode,
            categories,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
            SyncChangeReview::Internal,
        )
    }

    pub(crate) fn set_categories_audited_approved(
        &self,
        credential_id: &str,
        mode: SetCategoryMode,
        categories: &[String],
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
        review: SyncChangeReview<'_>,
    ) -> Result<bool, StoreOpError> {
        if credential_id.contains('|') {
            return Err(StoreOpError::InvalidCredentialId);
        }
        let mut requested = BTreeSet::new();
        for category in categories {
            if !crate::catalog::valid_category_name(category) {
                return Err(StoreOpError::InvalidCategoryName);
            }
            requested.insert(category.clone());
        }
        let audit_key = self.audit_key.clone();
        self.fenced_write_or_refuse_approved(approval, |tx| {
            // Operator remote categories belong to this vault. A home-watch row's
            // categories are whatever the home computer last listed for it, so they
            // change only when the home changes its own record and the watch
            // delivers the new list.
            let Some(tables) = metadata_tables_for(tx, credential_id)? else {
                return Ok(Err(StoreOpError::NotFound));
            };
            if let MetadataTables::Remote = tables {
                let home_member = tx.query_row(
                    "SELECT home_member FROM remote_records WHERE credential_id = ?1 AND source = 'home_watch'",
                    [credential_id],
                    |row| row.get::<_, String>(0),
                ).optional()?;
                if let Some(home_member) = home_member {
                    return Ok(Err(StoreOpError::RemoteRecordHomeWatch {
                        credential_id: credential_id.to_string(),
                        home_member,
                    }));
                }
            }
            let mut stmt = tx.prepare(&format!(
                "SELECT category FROM {} WHERE credential_id = ?1 ORDER BY category",
                tables.categories()
            ))?;
            let current = stmt
                .query_map(rusqlite::params![credential_id], |row| {
                    row.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<BTreeSet<_>>>()?;
            drop(stmt);
            let resulting = match mode {
                SetCategoryMode::Set => requested.clone(),
                SetCategoryMode::Add => current.union(&requested).cloned().collect(),
                SetCategoryMode::Remove => current.difference(&requested).cloned().collect(),
            };
            if resulting == current {
                return Ok(Ok(false));
            }
            if tables == MetadataTables::Local && gateway::has_settings(tx, credential_id)? {
                return Ok(Err(StoreOpError::GatewayFixed {
                    rule: crate::gateway::GatewayFixedRule::Category,
                }));
            }
            if tables == MetadataTables::Local {
                if let Err(error) = review.prepare(self, tx, SyncName::Credential(credential_id))? {
                    return Ok(Err(error));
                }
            }
            let sync = (tables == MetadataTables::Local)
                .then(|| self.sync_local_before_tx(tx, SyncName::Credential(credential_id)))
                .transpose()?;
            tx.execute(
                &format!(
                    "DELETE FROM {} WHERE credential_id = ?1",
                    tables.categories()
                ),
                rusqlite::params![credential_id],
            )?;
            for category in &resulting {
                tx.execute(
                    &format!(
                        "INSERT INTO {} (credential_id, category) VALUES (?1, ?2)",
                        tables.categories()
                    ),
                    rusqlite::params![credential_id, category],
                )?;
            }
            if let Some(sync) = sync {
                self.sync_local_finish_tx(tx, sync)?;
            }
            append_audit_tx(
                tx,
                &audit_key,
                &AuditRecord {
                    op: ctx.op,
                    credential_id: Some(format!(
                        "category:{credential_id}|{}",
                        resulting.iter().cloned().collect::<Vec<_>>().join(",")
                    )),
                    payload_hash: None,
                    actor: ctx.actor.to_string(),
                    alarm: ctx.alarm,
                },
            )?;
            // An assignment changes what every category grant naming it reaches, so it
            // advances the same counter a grant mutation does.
            bump_grants_generation_tx(tx)?;
            Ok(Ok(true))
        })
    }

    /// One credential's provider ids in ascending byte order.
    /// Home-watch copies follow the home's ids; operator copies use this vault's ids.
    pub fn provider_ids(&self, credential_id: &str) -> Result<Vec<String>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                if metadata_tables_for(conn, credential_id)? == Some(MetadataTables::Remote) {
                    let mut stmt = conn.prepare(
                        "SELECT provider_id FROM remote_record_provider_ids \
                         WHERE credential_id = ?1 ORDER BY provider_id",
                    )?;
                    let ids = stmt
                        .query_map([credential_id], |row| row.get::<_, String>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    return Ok(ids);
                }
                provider_ids_from_conn(conn, credential_id, read_schema_version(conn)?)
            })
            .map_err(StoreOpError::from)
    }

    /// Apply a provider-id transition and return the resulting set in ascending byte
    /// order, also when it is unchanged or empty.
    ///
    /// Checks run in a fixed order and only the first failure is reported:
    /// `charset` then `length` for each requested id in request order, then
    /// `duplicate`, then the credential's existence, gateway restrictions, and `count`
    /// on the RESULTING set.
    /// The stored-state checks, the mapping write and the audit row share one
    /// transaction, so a refusal changes nothing.
    ///
    /// Only a change is audited, as `providers:<credential-id>|<sorted,list>`. The
    /// credential row is not rewritten: provider ids live beside the record. A local
    /// sync projection reads the envelope if available, but a retired or corrupt row
    /// still admits the metadata change without moving `record_version`.
    pub fn set_providers_audited(
        &self,
        credential_id: &str,
        mode: SetProvidersMode,
        provider_ids: &[String],
        ctx: AuditCtx<'_>,
    ) -> Result<Vec<String>, StoreOpError> {
        self.set_providers_audited_approved(
            credential_id,
            mode,
            provider_ids,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
            SyncChangeReview::Internal,
        )
    }

    pub(crate) fn set_providers_audited_approved(
        &self,
        credential_id: &str,
        mode: SetProvidersMode,
        provider_ids: &[String],
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
        review: SyncChangeReview<'_>,
    ) -> Result<Vec<String>, StoreOpError> {
        crate::provider_ids::check_provider_ids(provider_ids)?;
        self.fenced_write_or_refuse_approved(approval, |tx| {
            if let Err(error) = review.prepare(self, tx, SyncName::Credential(credential_id))? {
                return Ok(Err(error));
            }
            let sync = self.sync_local_before_tx(tx, SyncName::Credential(credential_id))?;
            match self.set_providers_in_tx(tx, credential_id, mode, provider_ids, ctx)? {
                Ok(resulting) => {
                    self.sync_local_finish_tx(tx, sync)?;
                    Ok(Ok(resulting))
                }
                Err(error) => Ok(Err(error)),
            }
        })
    }

    /// Apply a transition after the caller has checked the request's provider ids.
    pub(super) fn set_providers_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
        mode: SetProvidersMode,
        provider_ids: &[String],
        ctx: AuditCtx<'_>,
    ) -> rusqlite::Result<Result<Vec<String>, StoreOpError>> {
        let Some(tables) = metadata_tables_for(tx, credential_id)? else {
            return Ok(Err(StoreOpError::NotFound));
        };
        let mut stmt = tx.prepare(&format!(
            "SELECT provider_id FROM {} WHERE credential_id = ?1",
            tables.provider_ids()
        ))?;
        let current = stmt
            .query_map(rusqlite::params![credential_id], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        drop(stmt);
        let mut over_limit = None;
        let resulting = match mode {
            SetProvidersMode::Remove => {
                let mut resulting = current.clone();
                for id in provider_ids {
                    resulting.remove(id);
                }
                resulting
            }
            SetProvidersMode::Set | SetProvidersMode::Add => {
                let mut resulting = match mode {
                    SetProvidersMode::Set => BTreeSet::new(),
                    _ => current.clone(),
                };
                // Grow the set in request order so the refusal names the first id
                // whose addition crosses the cap (31 stored + `n1 n2` names `n2`).
                for id in provider_ids {
                    resulting.insert(id.clone());
                    if over_limit.is_none()
                        && resulting.len() > crate::provider_ids::MAX_PROVIDER_IDS_PER_CREDENTIAL
                    {
                        over_limit = Some(id.clone());
                    }
                }
                resulting
            }
        };
        if tables == MetadataTables::Local && gateway::has_settings(tx, credential_id)? {
            if resulting != current {
                return Ok(Err(StoreOpError::GatewayFixed {
                    rule: crate::gateway::GatewayFixedRule::ProviderId,
                }));
            }
        } else if mode != SetProvidersMode::Remove {
            if let Err(error) = crate::provider_ids::check_reserved_provider_ids(provider_ids) {
                return Ok(Err(error));
            }
        }
        if let Some(value) = over_limit {
            return Ok(Err(StoreOpError::InvalidProviderId {
                rule: crate::provider_ids::ProviderIdRule::Count,
                value,
            }));
        }
        let resulting: Vec<String> = resulting.into_iter().collect();
        if resulting.iter().eq(current.iter()) {
            return Ok(Ok(resulting));
        }
        tx.execute(
            &format!(
                "DELETE FROM {} WHERE credential_id = ?1",
                tables.provider_ids()
            ),
            rusqlite::params![credential_id],
        )?;
        for id in &resulting {
            tx.execute(
                &format!(
                    "INSERT INTO {} (credential_id, provider_id) VALUES (?1, ?2)",
                    tables.provider_ids()
                ),
                rusqlite::params![credential_id, id],
            )?;
        }
        // Split on the LAST `|` to parse: provider ids cannot contain one, while
        // the credential id before it is not constrained here.
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: ctx.op,
                credential_id: Some(format!("providers:{credential_id}|{}", resulting.join(","))),
                payload_hash: None,
                actor: ctx.actor.to_string(),
                alarm: ctx.alarm,
            },
        )?;
        Ok(Ok(resulting))
    }

    /// Set or clear a plaintext operator assertion without rewriting the envelope.
    /// Only a transition writes an audit row; the target records both old and new tiers.
    pub fn set_plan_audited(
        &self,
        credential_id: &str,
        plan_tier: Option<&str>,
        ctx: AuditCtx<'_>,
    ) -> Result<Option<String>, StoreOpError> {
        self.set_plan_since_audited(credential_id, plan_tier, None, ctx)
    }

    pub fn set_plan_since_audited(
        &self,
        credential_id: &str,
        plan_tier: Option<&str>,
        since_ms: Option<u64>,
        ctx: AuditCtx<'_>,
    ) -> Result<Option<String>, StoreOpError> {
        self.set_plan_since_reviewed(
            credential_id,
            plan_tier,
            since_ms,
            ctx,
            SyncChangeReview::Internal,
            IncarnationFence::NONE,
        )
    }

    pub(crate) fn set_plan_since_reviewed(
        &self,
        credential_id: &str,
        plan_tier: Option<&str>,
        since_ms: Option<u64>,
        ctx: AuditCtx<'_>,
        review: SyncChangeReview<'_>,
        fence: IncarnationFence<'_>,
    ) -> Result<Option<String>, StoreOpError> {
        if plan_tier.is_some_and(|tier| !crate::plan_tier::valid_plan_tier(tier)) {
            return Err(StoreOpError::InvalidPlanTier);
        }
        if since_ms.is_some_and(|since| {
            plan_tier.is_none()
                || !crate::plan_tier::valid_plan_tier_since_ms(since, now_ms() as u64)
        }) {
            return Err(StoreOpError::InvalidPlanTier);
        }
        self.fenced_write_or_refuse(|tx| {
            if let Err(error) = fence.check(tx, credential_id)? {
                return Ok(Err(error));
            }
            // The other computer may have taken the login and its plan already. Repeating
            // delivery confirms the move, but never overwrites the plan it took.
            if let Err(error) = super::login_moves::check_not_leaving(tx, credential_id)? {
                return Ok(Err(error));
            }
            let name = SyncName::Credential(credential_id);
            if let Err(error) = review.prepare(self, tx, name)? {
                return Ok(Err(error));
            }
            let Some(tables) = metadata_tables_for(tx, credential_id)? else {
                return Ok(Err(StoreOpError::NotFound));
            };
            let sync = self.sync_local_before_tx(tx, name)?;
            write_plan_tier_in_tx(
                tx,
                &self.audit_key,
                tables,
                credential_id,
                plan_tier,
                since_ms.map(|time| time as i64),
                ctx,
            )?;
            self.sync_local_finish_tx(tx, sync)?;
            Ok(Ok(plan_tier.map(str::to_owned)))
        })
    }

    pub fn detected_plans(&self) -> Result<DetectedPlanListing, StoreOpError> {
        self.store
            .with_conn(|conn| detected_plans_from_conn(conn, &self.key))
            .map_err(StoreOpError::from)
    }

    /// Open active and needs-reauth metadata without refreshing, quarantining, or
    /// recording use. Unreadable envelopes are omitted; database errors fail the read.
    pub fn home_watch_candidates(&self) -> Result<Vec<HomeWatchCandidate>, StoreOpError> {
        self.store
            .with_conn(|conn| home_watch_candidates_from_conn(conn, &self.key))
            .map_err(StoreOpError::from)
    }

    /// Refill empty category sets, or replace non-empty sets when forced. Enumeration,
    /// category writes, and all audit appends share one fenced transaction.
    pub fn reclassify_audited(
        &self,
        force: bool,
        ctx: AuditCtx<'_>,
    ) -> Result<usize, StoreOpError> {
        self.reclassify_audited_approved(force, ctx, crate::admin_approval::ApprovalGuard::EXEMPT)
    }

    pub(crate) fn reclassify_audited_approved(
        &self,
        force: bool,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<usize, StoreOpError> {
        let audit_key = self.audit_key.clone();
        self.fenced_write_or_refuse_approved(approval, |tx| {
            let plan = reclassification_plan(tx, force)?;
            let inventory = sync::inventory_from_snapshot(tx, &self.key, sync::ConflictDomain::Credential)?;
            let count = plan.iter().filter(|change| inventory.get(&change.id).is_some_and(|row| row.blocks_person_change)).count();
            if count > 0 {
                return Ok(Err(StoreOpError::SyncConflictUnresolved { count }));
            }
            if plan.iter().any(|change| inventory.get(&change.id).is_some_and(|row| row.live.update_needed)) {
                return Ok(Err(StoreOpError::SyncUpdateNeeded));
            }
            // A CATEGORY AN ACTIVE GRANT SELECTS ON IS NOT THE REGISTRY'S TO REMOVE.
            //
            // `--force` deletes each credential's set and reinserts the registry's, so any
            // category the registry does not know is dropped. That includes every category
            // an operator assigned by hand AND every one a migration assigned: on this
            // vault `forge-identity` reaches 22 GitHub App credentials for a consumer that
            // mints tokens hourly, and it exists only as a migration-10 assignment list.
            // Running `--force` would have taken that grant to ZERO REACH, and the symptom
            // is `not_found` on credentials that plainly exist -- the anti-enumeration
            // answer, which by design says nothing about why.
            //
            // So the mass path refuses rather than warns. Collected BEFORE any write and
            // checked inside the same fenced transaction, so a grant created concurrently
            // cannot slip past. `set-category` on one credential is deliberately NOT
            // guarded this way: there the operator named the row and the category, and
            // this is the path that silently touches everything.
            //
            // A member grant selecting on a category is an active grant in the same sense:
            // stripping its category would silently cut another member's vault off.
            let granted_categories: BTreeSet<String> = {
                let mut sql = String::from(
                    "SELECT DISTINCT selector FROM read_grants WHERE selector_kind = 'category'",
                );
                if read_schema_version(tx)? >= MEMBER_GRANTS_SCHEMA_VERSION {
                    sql.push_str(
                        " UNION SELECT DISTINCT selector FROM member_grants \
                         WHERE selector_kind = 'category'",
                    );
                }
                let mut stmt = tx.prepare(&sql)?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                drop(stmt);
                rows.into_iter().collect()
            };
            let changed = plan.len();
            let own_box = if sync::sync_schema_present(tx)? { sync::own_box(tx)? } else { None };
            for CategoryReclassification { id: credential_id, current, defaults } in plan {
                if let Some(own_box) = own_box.as_deref() {
                    let peers = inventory.get(&credential_id).into_iter().flat_map(|row| &row.live.items)
                        .filter(|item| item.owner != own_box)
                        .map(|item| (item.item_id.as_str(), item.version, item.owner.as_str()));
                    sync::rebuild_live_peer_refs(tx, SyncName::Credential(&credential_id), peers)?;
                }
                // Refuse before the first write if this would strip a category some grant
                // is selecting on. The whole call fails, so no credential is left half
                // reclassified and the operator gets one legible reason.
                let stripped: Vec<&String> = current
                    .difference(&defaults)
                    .filter(|category| granted_categories.contains(*category))
                    .collect();
                if let Some(category) = stripped.first() {
                    return Err(rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT),
                        Some(format!(
                            "refusing: reclassify --force would remove category '{category}' \
                             from {credential_id}, and an active grant selects on it. That \
                             category is not in the registry, so --force cannot restore it \
                             and the grant would reach fewer credentials or none. Assign it \
                             with `ck auth set-category <id> --add {category}` or revoke the \
                             grant first."
                        )),
                    ));
                }
                let sync = self.sync_local_before_tx(tx, SyncName::Credential(&credential_id))?;
                tx.execute(
                    "DELETE FROM credential_categories WHERE credential_id = ?1",
                    rusqlite::params![&credential_id],
                )?;
                for category in &defaults {
                    tx.execute(
                        "INSERT INTO credential_categories (credential_id, category) VALUES (?1, ?2)",
                        rusqlite::params![&credential_id, category],
                    )?;
                }
                self.sync_local_finish_tx(tx, sync)?;
                append_audit_tx(
                    tx,
                    &audit_key,
                    &AuditRecord {
                        op: ctx.op,
                        credential_id: Some(format!(
                            "category:{credential_id}|{}",
                            defaults.iter().cloned().collect::<Vec<_>>().join(",")
                        )),
                        payload_hash: None,
                        actor: ctx.actor.to_string(),
                        alarm: ctx.alarm,
                    },
                )?;
            }
            // One call is one mutation however many rows it refilled, and a call that
            // changed nothing is not a mutation at all.
            if changed > 0 {
                bump_grants_generation_tx(tx)?;
            }
            Ok(Ok(changed))
        })
    }

    pub fn reclassify_sync_count_read_only(
        path: &std::path::Path,
        key: &MasterKey,
        force: bool,
    ) -> Result<usize, StoreOpError> {
        let map_err = |error: rusqlite::Error| StoreError::Backend(error.to_string());
        let conn =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(map_err)?;
        let tx = conn.unchecked_transaction().map_err(map_err)?;
        let inventory = sync::inventory_from_snapshot(&tx, key, sync::ConflictDomain::Credential)
            .map_err(map_err)?;
        Ok(reclassification_plan(&tx, force)
            .map_err(map_err)?
            .iter()
            .filter(|change| inventory.contains_key(&change.id))
            .count())
    }
}

struct CategoryReclassification {
    id: String,
    current: BTreeSet<String>,
    defaults: BTreeSet<String>,
}

fn reclassification_plan(
    conn: &rusqlite::Connection,
    force: bool,
) -> rusqlite::Result<Vec<CategoryReclassification>> {
    let mut ids_stmt =
        conn.prepare("SELECT credential_id FROM credentials ORDER BY credential_id")?;
    let ids = ids_stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut categories_stmt = conn.prepare(
        "SELECT category FROM credential_categories WHERE credential_id = ?1 ORDER BY category",
    )?;
    let mut plan = Vec::new();
    for id in ids {
        let mut defaults = crate::catalog::category_defaults(&id);
        if defaults.is_empty() || id.contains('|') || gateway::has_settings(conn, &id)? {
            continue;
        }
        let current = categories_stmt
            .query_map([&id], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        if !force {
            if !current.is_empty() {
                continue;
            }
            crate::settings::MediaKeysForNewKeys::filter_defaults(conn, &mut defaults, None)?;
        }
        let defaults = defaults.into_iter().collect();
        if current != defaults {
            plan.push(CategoryReclassification {
                id,
                current,
                defaults,
            });
        }
    }
    Ok(plan)
}
