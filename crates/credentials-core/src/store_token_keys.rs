//! Dedicated writes for records whose payload is used to mint a provider token.

use super::*;
use crate::catalog::ProviderCatalog;

pub enum TokenKeyWriteMode<'a> {
    Create,
    Connect {
        catalog: ProviderCatalog<'a>,
        reference: &'a str,
    },
    Replace,
}

/// Generic admin and federation deposits may not write token-key records or ids.
pub fn refuse_token_key_deposit(
    credential_id: &str,
    kind: CredentialKind,
) -> Result<(), StoreOpError> {
    refuse_token_key_deposit_wire(credential_id, kind.as_str())
}

pub(super) fn refuse_token_key_deposit_wire(
    credential_id: &str,
    kind: &str,
) -> Result<(), StoreOpError> {
    if kind == CredentialKind::TokenKey.as_str() || credential_id.starts_with("tokenkey:") {
        return Err(StoreOpError::TokenKeyWriteReserved);
    }
    Ok(())
}

impl EncryptedStore {
    /// Store the provider-validated field set and catalog metadata, returning the
    /// new incarnation. Replace requires an existing token key and never preserves
    /// the old incarnation. Neither write stores a token or a refresh adapter.
    pub fn store_token_key_audited(
        &self,
        id: &str,
        field_set: Vec<u8>,
        provider_ids: &[String],
        categories: &[String],
        mode: TokenKeyWriteMode<'_>,
        actor: &str,
    ) -> Result<String, StoreOpError> {
        if !id.starts_with("tokenkey:") {
            return Err(StoreOpError::TokenKeyWriteReserved);
        }
        validate_deposit_credential_id(id)?;
        crate::provider_ids::check_provider_ids(provider_ids)?;
        crate::provider_ids::check_reserved_provider_ids(provider_ids)?;
        if let Some(value) = provider_ids.get(crate::provider_ids::MAX_PROVIDER_IDS_PER_CREDENTIAL)
        {
            return Err(StoreOpError::InvalidProviderId {
                rule: crate::provider_ids::ProviderIdRule::Count,
                value: value.clone(),
            });
        }
        if !categories
            .iter()
            .all(|c| crate::catalog::valid_category_name(c))
        {
            return Err(StoreOpError::InvalidCategoryName);
        }
        let mut categories = categories.to_vec();
        categories.sort_unstable();
        categories.dedup();
        let mut record =
            VaultRecord::new_static(CredentialKind::TokenKey, "token_key", field_set, None);
        let replace = matches!(mode, TokenKeyWriteMode::Replace);
        let op = if replace {
            AuditOp::Overwrite
        } else {
            AuditOp::Put
        };
        let payload_hash = hex32(&audit::payload_fingerprint(
            &self.audit_key,
            record.payload.expose(),
        ));
        let incarnation = self.fenced_write_or_refuse(|tx| {
            let now = now_ms();
            if replace {
                if let Err(error) = self.replace_token_key_in_tx(tx, id, &mut record, &categories, now)? {
                    return Ok(Err(error));
                }
                tx.execute("DELETE FROM credential_provider_ids WHERE credential_id = ?1", [id])?;
            } else if let Err(error) = self.insert_prepared_record_in_tx(tx, id, &record, now, Some(&categories))? {
                return Ok(Err(error));
            }
            for provider_id in provider_ids {
                tx.execute(
                    "INSERT INTO credential_provider_ids (credential_id, provider_id) VALUES (?1, ?2)",
                    rusqlite::params![id, provider_id],
                )?;
            }
            append_audit_tx(tx, &self.audit_key, &AuditRecord {
                op,
                credential_id: Some(id.to_owned()),
                payload_hash: Some(payload_hash),
                actor: actor.to_owned(),
                alarm: None,
            })?;
            if let TokenKeyWriteMode::Connect { catalog, reference } = mode {
                self.bind_created_flow_entry_in_tx(tx, catalog, id, reference, actor)?;
            }
            let incarnation = tx.query_row(
                "SELECT incarnation FROM credentials WHERE credential_id = ?1",
                [id],
                |row| row.get(0),
            )?;
            Ok(Ok(incarnation))
        })?;
        if replace {
            self.prune_token_key_runtime(id);
        }
        Ok(incarnation)
    }

    fn replace_token_key_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        id: &str,
        record: &mut VaultRecord,
        categories: &[String],
        now: i64,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let current: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((version, blob)) = current else {
            return Ok(Err(StoreOpError::NotFound));
        };
        if !matches!(
            Self::check_replacement_kind(&self.key, id, version, &blob, CredentialKind::TokenKey),
            Ok(Some(_))
        ) {
            return Ok(Err(StoreOpError::NotFound));
        }
        let next_version = version
            .checked_add(1)
            .ok_or_else(|| rusqlite_err("record version overflow"))?;
        record.record_version = next_version as u64;
        let blob = match self.seal_record(id, record) {
            Ok(blob) => blob,
            Err(error) => return Ok(Err(error)),
        };
        tx.execute(
            "UPDATE credentials SET record_version = ?2, key_id = ?3, state = 'active', \
             stale_pending = 0, envelope = ?4, updated_at_ms = ?5, incarnation = lower(hex(randomblob(16))) \
             WHERE credential_id = ?1",
            rusqlite::params![id, next_version, self.key_id.to_hex(), blob, now],
        )?;
        write_token_end_tx(tx, id, record)?;
        clear_intent_tx(tx, id)?;
        delete_local_condition_tx(tx, id)?;
        tx.execute(
            "DELETE FROM credential_categories WHERE credential_id = ?1",
            [id],
        )?;
        for category in categories {
            tx.execute(
                "INSERT INTO credential_categories (credential_id, category) VALUES (?1, ?2)",
                rusqlite::params![id, category],
            )?;
        }
        bump_grants_generation_tx(tx)?;
        Ok(Ok(()))
    }
}
