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
    store: &EncryptedStore,
    declared: &DeclaredGrantSet,
) -> rusqlite::Result<Result<Option<InstallationTokenRecord>, StoreOpError>> {
    use super::grant_revoke_barrier::{reserved_exact_admission, Admission};
    let mut declared_grants = Vec::new();
    declared.union_into("reserved", MODULE_ID, &mut declared_grants);
    let declared = declared_grants.iter().any(|grant| {
        grant.selector_kind == SelectorKind::Exact
            && grant.selector == CORTEXKIT_GITHUB_RECORD_ID
            && grant.operation == GrantOperation::InstallationToken
    });
    if !declared {
        match reserved_exact_admission(
            conn,
            store.grant_revoke_barrier().is_closed(),
            MODULE_ID,
            CORTEXKIT_GITHUB_RECORD_ID,
            GrantOperation::InstallationToken,
        )? {
            Admission::Absent => return Ok(Ok(None)),
            Admission::Pending => return Ok(Err(StoreOpError::GrantRevocationsPending)),
            Admission::Allowed => {}
        }
    }
    conn.query_row(
        "SELECT record_version, incarnation FROM credentials \
         WHERE credential_id = ?1 AND state = 'active'",
        [CORTEXKIT_GITHUB_RECORD_ID],
        |row| {
            Ok(InstallationTokenRecord {
                version: get_sql_uint(row, 0)?,
                incarnation: row.get(1)?,
            })
        },
    )
    .optional()
    .map(Ok)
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
            .with_read(|conn| authorized_record(conn, self, declared))
            .map_err(StoreOpError::from)?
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
            match authorized_record(tx, self, declared)? {
                Err(error) => return Ok(Err(error)),
                Ok(ref current) if current.as_ref() == Some(record) => {}
                Ok(_) => return Ok(Ok(InstallationTokenRelease::NotFound)),
            }
            if expires_at_ms <= now_ms() {
                return Ok(Ok(InstallationTokenRelease::Expired));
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
            Ok(Ok(InstallationTokenRelease::Released))
        })
        .map_err(StoreOpError::from)?
    }
}
