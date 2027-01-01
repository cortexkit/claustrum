//! Dedicated writes for provider-validated, named key fields.

use super::flow_entries::{FlowPinChange, FlowPinReplacement};
use super::*;
use crate::catalog::{field_key_provider_for_credential, FieldKeyProvider, ProviderCatalog};
use crate::settings::MediaKeysForNewKeys;

pub enum TokenKeyWriteMode<'a> {
    Create {
        media: Option<bool>,
    },
    CreateLocal {
        media: Option<bool>,
    },
    Connect {
        catalog: ProviderCatalog<'a>,
        reference: &'a str,
        media: Option<bool>,
    },
    Replace,
    ReplaceReviewed {
        items: Option<&'a [SyncResolveCandidate]>,
    },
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

pub(super) fn token_key_kind_matches_id(id: &str, kind: CredentialKind) -> bool {
    id.starts_with("tokenkey:") == (kind == CredentialKind::TokenKey)
}

impl EncryptedStore {
    /// Store the provider-validated field set and report the new incarnation, any
    /// media default that was dropped, and the pin changes. A replacement keeps
    /// the record's current categories, but never its old incarnation.
    #[allow(clippy::too_many_arguments)]
    pub fn store_token_key_audited(
        &self,
        id: &str,
        field_set: Vec<u8>,
        provider_ids: &[String],
        categories: &[String],
        mode: TokenKeyWriteMode<'_>,
        actor: &str,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<(String, bool, FlowPinReplacement), StoreOpError> {
        if !id.starts_with("tokenkey:") {
            return Err(StoreOpError::TokenKeyWriteReserved);
        }
        let record =
            VaultRecord::new_static(CredentialKind::TokenKey, "token_key", field_set, None);
        self.store_catalog_fields_audited(
            id,
            record,
            provider_ids,
            categories,
            mode,
            actor,
            approval,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_field_key_audited(
        &self,
        id: &str,
        provider: &FieldKeyProvider,
        field_set: Vec<u8>,
        replace: bool,
        items: Option<&[SyncResolveCandidate]>,
        actor: &str,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<String, StoreOpError> {
        // The API key carries no provider or routing ids. Its catalog namespace
        // identifies the provider, including when a label is present.
        let row = field_key_provider_for_credential(id)
            .filter(|row| row.key == provider.key)
            .ok_or(StoreOpError::NotFound)?;
        let categories = row
            .categories
            .iter()
            .map(|cat| cat.as_str().to_owned())
            .collect::<Vec<_>>();
        let record = VaultRecord::new_static(CredentialKind::ApiKey, "api_key", field_set, None);
        let mode = if replace {
            TokenKeyWriteMode::ReplaceReviewed { items }
        } else {
            TokenKeyWriteMode::Create { media: None }
        };
        self.store_catalog_fields_audited(id, record, &[], &categories, mode, actor, approval)
            .map(|(incarnation, _, _)| incarnation)
    }

    #[allow(clippy::too_many_arguments)]
    fn store_catalog_fields_audited(
        &self,
        id: &str,
        mut record: VaultRecord,
        provider_ids: &[String],
        categories: &[String],
        mode: TokenKeyWriteMode<'_>,
        actor: &str,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<(String, bool, FlowPinReplacement), StoreOpError> {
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
        let replace = matches!(
            mode,
            TokenKeyWriteMode::Replace | TokenKeyWriteMode::ReplaceReviewed { .. }
        );
        let op = if replace {
            AuditOp::Overwrite
        } else {
            AuditOp::Put
        };
        let payload_hash = hex32(&audit::payload_fingerprint(
            &self.audit_key,
            record.payload.expose(),
        ));
        let created = self.fenced_write_or_refuse_approved(approval, |tx| {
            if let TokenKeyWriteMode::Connect { catalog, reference, .. } = mode {
                if self.new_flow_key_connect_ref_bound(tx, catalog, id, record.kind, reference)? {
                    return Ok(Err(StoreOpError::ConnectRefBound));
                }
            }
            if let TokenKeyWriteMode::ReplaceReviewed { items } = mode {
                if let Err(error) = self.prepare_person_sync_change_tx(tx, SyncName::Credential(id), items)? {
                    return Ok(Err(error));
                }
            }
            let now = now_ms();
            let sync = replace.then(|| self.sync_local_before_tx(tx, SyncName::Credential(id))).transpose()?;
            let mut pins = FlowPinReplacement::default();
            let media_dropped = match mode {
                TokenKeyWriteMode::Replace | TokenKeyWriteMode::ReplaceReviewed { .. } => {
                    pins = match self.replace_catalog_field_record_in_tx(tx, id, &mut record, now, actor)? {
                        Ok(pins) => pins,
                        Err(error) => return Ok(Err(error)),
                    };
                    tx.execute("DELETE FROM credential_provider_ids WHERE credential_id = ?1", [id])?;
                    false
                }
                TokenKeyWriteMode::Create { media } | TokenKeyWriteMode::CreateLocal { media } | TokenKeyWriteMode::Connect { media, .. } => {
                    let dropped = MediaKeysForNewKeys::filter_defaults(tx, &mut categories, media)?;
                    if let Err(error) = self.insert_prepared_record_in_tx(tx, id, &record, now, Some(&categories))? {
                        return Ok(Err(error));
                    }
                    // Set the mark before projecting the new record for sync. A
                    // separate setter would let a publisher observe the key first.
                    if matches!(mode, TokenKeyWriteMode::CreateLocal { .. }) {
                        if let Err(error) = self.mark_credential_write_tx(tx, id, &record, AuditCtx::route_admin(op, actor))? {
                            return Ok(Err(error));
                        }
                    }
                    dropped
                }
            };
            for provider_id in provider_ids {
                tx.execute(
                    "INSERT INTO credential_provider_ids (credential_id, provider_id) VALUES (?1, ?2)",
                    rusqlite::params![id, provider_id],
                )?;
            }
            match sync {
                Some(sync) => self.sync_local_finish_tx(tx, sync)?,
                None => self.sync_local_create_tx(tx, SyncName::Credential(id))?,
            }
            append_audit_tx(tx, &self.audit_key, &AuditRecord {
                op,
                credential_id: Some(id.to_owned()),
                payload_hash: Some(payload_hash),
                actor: actor.to_owned(),
                alarm: None,
            })?;
            if let TokenKeyWriteMode::Connect { catalog, reference, .. } = mode {
                self.bind_created_flow_entry_in_tx(tx, catalog, id, reference, actor)?;
            }
            let incarnation = tx.query_row(
                "SELECT incarnation FROM credentials WHERE credential_id = ?1",
                [id],
                |row| row.get(0),
            )?;
            Ok(Ok((incarnation, media_dropped, pins)))
        })?;
        if replace && record.kind == CredentialKind::TokenKey {
            self.prune_token_key_runtime(id);
        }
        Ok(created)
    }

    fn replace_catalog_field_record_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        id: &str,
        record: &mut VaultRecord,
        now: i64,
        actor: &str,
    ) -> rusqlite::Result<Result<FlowPinReplacement, StoreOpError>> {
        let current: Option<(i64, String, Vec<u8>)> = tx
            .query_row(
                "SELECT record_version, incarnation, envelope FROM credentials WHERE credential_id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((version, old_incarnation, blob)) = current else {
            return Ok(Err(StoreOpError::NotFound));
        };
        let Ok(Some(previous)) =
            Self::check_replacement_kind(&self.key, id, version, &blob, record.kind)
        else {
            return Ok(Err(StoreOpError::NotFound));
        };
        let next_version = version
            .checked_add(1)
            .ok_or_else(|| rusqlite_err("record version overflow"))?;
        record.record_version = next_version as u64;
        let blob = match self.seal_record(id, record) {
            Ok(blob) => blob,
            Err(error) => return Ok(Err(error)),
        };
        let new_incarnation: String = tx.query_row(
            "UPDATE credentials SET record_version = ?2, key_id = ?3, state = 'active', \
             stale_pending = 0, envelope = ?4, updated_at_ms = ?5, incarnation = lower(hex(randomblob(16))) \
             WHERE credential_id = ?1 RETURNING incarnation",
            rusqlite::params![id, next_version, self.key_id.to_hex(), blob, now],
            |row| row.get(0),
        )?;
        let pins = self.finish_flow_pin_replacement(
            tx,
            FlowPinChange {
                id,
                old_incarnation: &old_incarnation,
                new_incarnation: &new_incarnation,
                previous: Some(&previous),
                next: record,
                actor,
            },
        )?;
        write_token_end_tx(tx, id, record)?;
        clear_intent_tx(tx, id)?;
        delete_local_condition_tx(tx, id)?;
        bump_grants_generation_tx(tx)?;
        Ok(Ok(pins))
    }
}
