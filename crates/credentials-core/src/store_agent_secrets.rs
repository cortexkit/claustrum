use super::*;
use crate::agent_secret::{self, DEPOSIT_KEY_ID};

#[path = "store_secret_desktop.rs"]
pub(super) mod desktop;
pub use desktop::{
    DesktopApproval, DesktopApprovalBatch, DesktopApprovalCheck, DesktopApprovalOp,
    DesktopBatchCheck, DesktopBatchItem, SignedDesktopApproval,
};

#[path = "store_fonso_label.rs"]
pub(super) mod fonso_label;
#[path = "store_key_deposit.rs"]
mod key_deposit;
#[path = "store_secret_phone.rs"]
pub(super) mod phone;
#[path = "store_secret_shown_listing.rs"]
mod shown_listing;
#[path = "store_secret_shown_revoke.rs"]
mod shown_revoke;
pub(super) use key_deposit::{deposit_tombstone, SECRET_REPLACEMENT_TARGET};
pub use key_deposit::{
    prepare_field_key_fields, prepare_token_key_fields, KeyDeposit, KeyDepositEnvelope,
};
pub use shown_revoke::{ShownRevokeEvidence, ShownRevokeReply, ShownRevokeRequest};
#[path = "store_connect_describe.rs"]
mod connect_describe;
pub use connect_describe::CatalogConnections;
pub(super) use phone::DESKTOP_CONFIRM_SETTING;
pub(super) use phone::{local_programs_enabled, mapping_gates_from_conn};
pub use phone::{
    secret_basic_auth_status_read_only, secret_local_programs_status_read_only,
    secret_multi_host_status_read_only, secret_phone_gate_status_read_only, FleetPageInputs,
    PhoneDeposit, PhoneOperation,
};
#[path = "store_secret_approval.rs"]
mod approval;
#[path = "store_secret_delete_elsewhere.rs"]
pub(super) mod delete_elsewhere;
pub(super) use approval::delete_synced_secret_rows_tx;
pub(super) use approval::end_secret_permissions_tx;
pub(super) use approval::revoke_local_permission;
#[path = "store_flow_entry_approval.rs"]
mod entry_approval;
#[cfg(test)]
pub(super) use entry_approval::approve_openai_automation;
#[path = "store_fleet_agent_cards.rs"]
pub(super) mod fleet_agent_cards;
pub use fleet_agent_cards::{FleetCardMode, FleetCardPolicy, OpenCard};
#[path = "store_secret_removal.rs"]
mod removal;
pub use entry_approval::{
    flow_install_grants_declared, EntryApprovalSelector, FleetFlowApproval,
    FLOW_INSTALL_GRANTS_FEATURE, MAX_CLIENT_FEATURES, MAX_CLIENT_FEATURE_BYTES,
};
#[path = "store_credential_permissions.rs"]
pub(super) mod credential_permissions;
#[path = "store_secret_use.rs"]
mod use_secret;
pub use use_secret::{
    FleetAgentUse, FleetAgentUseAttempt, ForwardedUse, LocalUseOutcome, OwnCardLifetime,
    ReleaseRequest, SealedRelease, SecretUseOutcome, SECRET_RELEASE_RECEIPT_LIFETIME_MS,
};
#[path = "store_secret_operator.rs"]
mod operator;
#[path = "store_secret_ports.rs"]
mod ports;
#[allow(unused_imports)]
pub use operator::*;

fn next_secret_grant_id(tx: &rusqlite::Transaction<'_>, now: i64) -> rusqlite::Result<String> {
    let id =
        agent_secret::request_id(now).map_err(|_| rusqlite_err("grant id generation failed"))?;
    // Credential permission ids have a `cg_` prefix, outside the ULID alphabet.
    let collision: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM secret_grants WHERE grant_id=?1 UNION ALL \
         SELECT 1 FROM secret_flow_grants WHERE grant_id=?1 UNION ALL \
         SELECT 1 FROM flow_entry_grants WHERE grant_id=?1)",
        [&id],
        |r| r.get(0),
    )?;
    if collision {
        return Err(rusqlite_err("grant id collision"));
    }
    Ok(id)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretDepositPublicKey {
    pub key_id: String,
    pub public_key: Vec<u8>,
}

impl EncryptedStore {
    /// Daemon-only bootstrap. Existing unusable keys are never replaced automatically.
    /// Store and audit failures still abort startup; unusable material disables deposits.
    pub fn ensure_secret_deposit_key(&self) -> Result<(), StoreOpError> {
        let audit_key = self.audit_key.clone();
        self.fenced_write(|tx| {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1)",
                [DEPOSIT_KEY_ID], |row| row.get(0),
            )?;
            if exists { return Ok(()); }
            let pem = crate::kem::generate_key().map_err(|_| rusqlite_err("deposit key generation failed"))?;
            let (_, key_id) = crate::kem::public_half(&pem).map_err(|_| rusqlite_err("deposit public key failed"))?;
            let record = VaultRecord::new_static(CredentialKind::KemKey, "vault", pem.into_bytes(), None);
            let blob = self.seal_record(DEPOSIT_KEY_ID, &record).map_err(|_| rusqlite_err("deposit key seal failed"))?;
            tx.execute(
                "INSERT INTO credentials (credential_id, record_version, key_id, envelope, state, updated_at_ms, created_at_ms, created_by) VALUES (?1, 1, ?2, ?3, 'active', ?4, ?4, 'vault')",
                rusqlite::params![DEPOSIT_KEY_ID, self.key_id.to_hex(), blob, now_ms()],
            )?;
            write_token_end_tx(tx, DEPOSIT_KEY_ID, &record)?;
            append_audit_tx(tx, &audit_key, &AuditRecord {
                op: AuditOp::SecretDepositKeyCreate,
                credential_id: Some(DEPOSIT_KEY_ID.to_owned()),
                payload_hash: Some(deposit_key_creation_hash(&key_id)),
                actor: "vault".to_owned(), alarm: None,
            })?;
            Ok(())
        }).map_err(StoreOpError::from)
    }

    fn secret_deposit_record(&self) -> Result<VaultRecord, StoreOpError> {
        self.store
            .with_conn(|conn| Ok(self.secret_deposit_record_conn(conn)))
            .map_err(StoreOpError::from)?
    }

    fn secret_deposit_record_conn(
        &self,
        conn: &rusqlite::Connection,
    ) -> Result<VaultRecord, StoreOpError> {
        let stored = conn
            .query_row(
                "SELECT state, record_version, envelope FROM credentials WHERE credential_id = ?1",
                [DEPOSIT_KEY_ID],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        super::get_sql_uint::<u64>(r, 1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| StoreOpError::Store(e.to_string()))?;
        let Some((state, version, blob)) = stored else {
            return Err(StoreOpError::SecretSetupIncomplete);
        };
        if state != RecordState::Active.as_str() {
            return Err(StoreOpError::SecretSetupIncomplete);
        }
        let bytes = envelope::open(
            &self.key,
            &blob,
            &RecordBinding {
                credential_id: DEPOSIT_KEY_ID,
                record_version: version,
            },
        )
        .map_err(|_| StoreOpError::SecretSetupIncomplete)?;
        let record =
            VaultRecord::decode(&bytes).map_err(|_| StoreOpError::SecretSetupIncomplete)?;
        if record.kind != CredentialKind::KemKey {
            return Err(StoreOpError::SecretSetupIncomplete);
        }
        Ok(record)
    }

    pub fn secret_deposit_public_key(&self) -> Result<SecretDepositPublicKey, StoreOpError> {
        let record = self.secret_deposit_record()?;
        let pem = std::str::from_utf8(record.payload.expose())
            .map_err(|_| StoreOpError::SecretSetupIncomplete)?;
        let (public_key, key_id) =
            crate::kem::public_half(pem).map_err(|_| StoreOpError::SecretSetupIncomplete)?;
        Ok(SecretDepositPublicKey { key_id, public_key })
    }

    /// The deposit receiver is the only consumer of the reserved private key.
    pub fn open_secret_deposit(
        &self,
        sender_public: &[u8],
        enc: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<crate::secret::Secret<Vec<u8>>, StoreOpError> {
        let record = self.secret_deposit_record()?;
        let pem = std::str::from_utf8(record.payload.expose())
            .map_err(|_| StoreOpError::SecretSetupIncomplete)?;
        // Validate the stored key separately so malformed incoming HPKE data stays not_found.
        crate::kem::parse_pkcs8_pem(pem).map_err(|_| StoreOpError::SecretSetupIncomplete)?;
        crate::kem::open_auth(
            pem,
            sender_public,
            enc,
            ciphertext,
            agent_secret::DEPOSIT_INFO,
            aad,
        )
        .map(crate::secret::Secret::new)
        .map_err(|_| StoreOpError::NotFound)
    }
}

pub(super) fn rotate_agent_secrets_tx(
    tx: &rusqlite::Transaction<'_>,
    old_key: &MasterKey,
    new_key: &MasterKey,
    report: &mut KeyRotationReport,
) -> rusqlite::Result<()> {
    let rows = {
        let mut stmt = tx.prepare(
            "SELECT name, kind, incarnation, record_version, envelope, state FROM agent_secrets",
        )?;
        let mapped = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                super::get_sql_uint::<u64>(r, 3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        mapped.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (name, kind, incarnation, version, blob, state) in rows {
        let already_corrupt = state == "corrupt";
        if already_corrupt {
            report.already_corrupt.push(format!("secret|{name}"));
        }
        let id = agent_secret::record_binding(&kind, &incarnation, &name);
        let plaintext = id.as_ref().ok().and_then(|id| {
            envelope::open(
                old_key,
                &blob,
                &RecordBinding {
                    credential_id: id,
                    record_version: version,
                },
            )
            .ok()
        });
        match plaintext {
            Some(body) => {
                let id = id.expect("an opened row has a valid binding");
                let new_blob = envelope::seal(
                    new_key,
                    &body,
                    &RecordBinding {
                        credential_id: &id,
                        record_version: version,
                    },
                )
                .map_err(|_| rusqlite_err("secret re-seal failed"))?;
                tx.execute(
                    "UPDATE agent_secrets SET envelope = ?2, key_id = ?3 WHERE name = ?1",
                    rusqlite::params![name, new_blob, new_key.key_id().to_hex()],
                )?;
            }
            None if !already_corrupt => {
                tx.execute(
                    "UPDATE agent_secrets SET state = 'corrupt' WHERE name = ?1",
                    [&name],
                )?;
                report.newly_quarantined.push(format!("secret|{name}"));
            }
            None => {}
        }
    }
    Ok(())
}

pub(super) fn deposit_key_write_protected(
    conn: &rusqlite::Connection,
    id: &str,
) -> rusqlite::Result<bool> {
    if !agent_secret::is_deposit_key(id) {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1 AND state = 'active')",
        [id],
        |r| r.get(0),
    )
}

fn deposit_key_creation_hash(key_id: &str) -> String {
    let mut payload = Vec::new();
    agent_secret::push_field(&mut payload, key_id.as_bytes());
    sha256_hex_of_bytes(&payload)
}

#[cfg(test)]
#[path = "store_secret_operator_tests.rs"]
mod operator_tests;

#[cfg(test)]
#[path = "store_agent_secret_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "store_cingulate_vault_statements_tests.rs"]
mod cingulate_vault_statements_tests;
