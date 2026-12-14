//! Local grant and audit for the CortexKit GitHub App's clone token.

use super::*;

pub const CORTEXKIT_GITHUB_RECORD_ID: &str = "opaque:cortexkit-github";
pub const CORTEXKIT_GITHUB_RELAY_ORIGIN: &str = "https://hooks.cortexkit.io";
const MODULE_ID: &str = "entorhinal";

#[derive(PartialEq, Eq)]
pub struct InstallationTokenRecord {
    version: u64,
    incarnation: String,
}

pub enum InstallationTokenRelease {
    Released,
    NotFound,
    Expired,
}

fn authorized_record(
    conn: &rusqlite::Connection,
    declared: &DeclaredGrantSet,
) -> rusqlite::Result<Option<InstallationTokenRecord>> {
    let mut declared_grants = Vec::new();
    declared.union_into("reserved", MODULE_ID, &mut declared_grants);
    let declared = declared_grants.iter().any(|grant| {
        grant.selector_kind == SelectorKind::Exact
            && grant.selector == CORTEXKIT_GITHUB_RECORD_ID
            && grant.operation == GrantOperation::InstallationToken
    });
    conn.query_row(
        "SELECT record_version, incarnation FROM credentials \
         WHERE credential_id = ?1 AND state = 'active' AND (?4 OR EXISTS ( \
           SELECT 1 FROM read_grants WHERE principal_kind = 'reserved' AND principal_id = ?2 \
             AND selector_kind = 'exact' AND selector = ?1 AND operation = ?3 \
         ))",
        rusqlite::params![
            CORTEXKIT_GITHUB_RECORD_ID,
            MODULE_ID,
            GrantOperation::InstallationToken.as_str(),
            declared,
        ],
        |row| {
            Ok(InstallationTokenRecord {
                version: get_sql_uint(row, 0)?,
                incarnation: row.get(1)?,
            })
        },
    )
    .optional()
}

impl EncryptedStore {
    /// Ensure the fixed grant subject without replacing or reactivating an existing row.
    pub fn ensure_cortexkit_github_record(&self) -> Result<(), StoreOpError> {
        self.fenced_write_or_rollback(|tx| {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1)",
                [CORTEXKIT_GITHUB_RECORD_ID],
                |row| row.get(0),
            )?;
            if exists {
                return Ok(Ok(()));
            }
            let record = VaultRecord::new_static(
                CredentialKind::Opaque,
                "vault",
                CORTEXKIT_GITHUB_RELAY_ORIGIN.as_bytes().to_vec(),
                None,
            );
            self.create_audited_in_tx(
                tx,
                CORTEXKIT_GITHUB_RECORD_ID,
                &record,
                AuditCtx::vault(AuditOp::Put),
                now_ms(),
            )
        })?
    }

    /// The route must already attest `reserved:entorhinal`. Its captured declaration
    /// may carry the one admitted exact grant; enrollment tokens are not authority.
    pub fn prepare_installation_token(
        &self,
        declared: &DeclaredGrantSet,
    ) -> Result<Option<InstallationTokenRecord>, StoreOpError> {
        self.store
            .with_conn(|conn| authorized_record(conn, declared))
            .map_err(StoreOpError::from)
    }

    /// Check the grant, the row's generation and expiry in the same fenced write
    /// as the issue audit. There is deliberately no token argument.
    pub fn release_installation_token(
        &self,
        record: &InstallationTokenRecord,
        declared: &DeclaredGrantSet,
        installation_id: u64,
        repository: &str,
        expires_at_ms: i64,
    ) -> Result<InstallationTokenRelease, StoreOpError> {
        self.fenced_write(|tx| {
            if authorized_record(tx, declared)?.as_ref() != Some(record) {
                return Ok(InstallationTokenRelease::NotFound);
            }
            if expires_at_ms <= now_ms() {
                return Ok(InstallationTokenRelease::Expired);
            }
            append_audit_tx(
                tx,
                &self.audit_key,
                &AuditRecord {
                    op: AuditOp::InstallationToken,
                    credential_id: Some(format!(
                        "{CORTEXKIT_GITHUB_RECORD_ID}|{installation_id}:{repository}"
                    )),
                    payload_hash: None,
                    actor: format!("reserved:{MODULE_ID}"),
                    alarm: None,
                },
            )?;
            Ok(InstallationTokenRelease::Released)
        })
        .map_err(StoreOpError::from)
    }
}
