use super::RestoreError;
use crate::{
    recovery::restore_context::RestoreRunContext,
    store::{
        append_audit_tx, audit, charge_basis_store, gateway, hex32, metadata, now_ms,
        restore_items::{
            module_items::{reread_restore_module_item, PreparedRestoreModuleItem},
            saved_secrets::{
                reread_restore_saved_secret, PreparedRestoreSavedSecret, RestoreLocalPrograms,
            },
            RestoreItemRow,
        },
        restore_keys::{
            reread_restore_key, PreparedRestoreKey, PreparedRestoreSignIn, RestoreKeyMetadata,
            RestoreKeyRow,
        },
        restore_source::RestoreSourceSnapshot,
        sync::live::{insert_credential_label_tx, insert_credential_provider_ids_tx},
        AuditCtx, AuditOp, AuditRecord, EncryptedStore, SyncName, VaultRecord,
    },
};
use rusqlite::Transaction;
use zeroize::Zeroizing;

/// Writes only the rows accepted by the classifier in this transaction.
pub(super) struct RestoreWriter<'a, 'tx> {
    store: &'a EncryptedStore,
    tx: &'a Transaction<'tx>,
    ctx: AuditCtx<'a>,
    pub(super) inserted: bool,
}

fn storage<T, E>(result: Result<T, E>) -> Result<T, RestoreError> {
    result.map_err(|_| RestoreError::Storage)
}

impl<'a, 'tx> RestoreWriter<'a, 'tx> {
    pub(super) fn new(store: &'a EncryptedStore, tx: &'a Transaction<'tx>, actor: &'a str) -> Self {
        Self {
            store,
            tx,
            ctx: AuditCtx::route_admin(AuditOp::RestoreItem, actor),
            inserted: false,
        }
    }

    pub(super) fn key(
        &mut self,
        source: &RestoreSourceSnapshot<'_>,
        checked: PreparedRestoreKey<'_>,
    ) -> Result<(), RestoreError> {
        let (id, kind) = (checked.id, checked.kind);
        drop(checked);
        #[cfg(test)]
        if self.inserted {
            let hook = self
                .store
                .restore_test_hooks
                .before_later_key_reread
                .lock()
                .unwrap()
                .take();
            if let Some(hook) = hook {
                hook(self.tx, id);
            }
        }
        let RestoreKeyRow::Candidate(candidate) = reread_restore_key(source, id)? else {
            return Err(RestoreError::Storage);
        };
        if candidate.kind != kind {
            return Err(RestoreError::Storage);
        }
        let PreparedRestoreKey {
            record,
            metadata: fields,
            ..
        } = storage(candidate.prepare())?;
        let store = self.store;
        let tx = self.tx;
        storage(storage(store.insert_prepared_record_in_tx(
            tx,
            id,
            &record,
            now_ms(),
            Some(&fields.groups),
        ))?)?;

        self.write_credential_labels(id, &fields)?;
        if let Some(settings) = fields.gateway.as_ref() {
            let headers = Zeroizing::new(storage(serde_json::to_string(&settings.headers))?);
            storage(gateway::insert_gateway_settings_tx(
                tx, id, settings, &headers,
            ))?;
        }
        self.write_credential_plan(id, &fields)?;
        if let Some(payment) = fields.payment.as_ref() {
            storage(charge_basis_store::write_charge_setting_tx(
                tx,
                id,
                Some(payment.basis),
                payment.allowance.as_ref(),
            ))?;
        }
        if fields.this_computer_only {
            storage(storage(
                store.mark_credential_write_tx(tx, id, &record, self.ctx),
            )?)?;
        }
        // The first outgoing value must see the mark and all of the metadata above.
        storage(store.sync_local_create_tx(tx, SyncName::Credential(id)))?;
        self.audit_credential(id, &record)?;
        if let Some(settings) = fields.gateway.as_ref() {
            storage(store.audit_gateway_create_tx(tx, id, settings, self.ctx))?;
        }
        self.inserted = true;
        Ok(())
    }

    pub(super) fn sign_in(
        &mut self,
        source: &RestoreSourceSnapshot<'_>,
        checked: PreparedRestoreSignIn<'_>,
        now: i64,
    ) -> Result<(), RestoreError> {
        let id = checked.id;
        let expected = (
            checked.sign_in_id,
            super::super::replacement::login_fingerprint(&self.store.audit_key, &checked.record),
        );
        let RestoreKeyRow::SignIn(candidate) = reread_restore_key(source, id)? else {
            return Err(RestoreError::Storage);
        };
        let login = storage(candidate.prepare(now))?;
        let tx = self.tx;
        // The classifier checked both fences under this same transaction. The
        // insertion helper knows neither the source id nor the source token.
        if login.sign_in_id != expected.0
            || super::super::replacement::login_fingerprint(&self.store.audit_key, &login.record)
                != expected.1
        {
            return Err(RestoreError::Storage);
        }
        storage(storage(self.store.insert_prepared_record_in_tx(
            tx,
            id,
            &login.record,
            now,
            Some(&login.metadata.groups),
        ))?)?;
        // Keep the source sign-in ID so a later move notice can recognize this login
        // despite its new row incarnation. Do not copy move records or permissions.
        let updated = storage(tx.execute(
            "UPDATE credentials SET signed_in_at_ms = ?2, sign_in_id = ?3 WHERE credential_id = ?1",
            rusqlite::params![id, login.signed_in_at_ms, login.sign_in_id],
        ))?;
        if updated != 1 {
            return Err(RestoreError::Storage);
        }
        self.write_credential_labels(id, &login.metadata)?;
        self.write_credential_plan(id, &login.metadata)?;
        self.audit_credential(id, &login.record)?;
        self.inserted = true;
        Ok(())
    }

    fn write_credential_labels(
        &self,
        id: &str,
        fields: &RestoreKeyMetadata,
    ) -> Result<(), RestoreError> {
        if let Some(label) = fields.label.as_deref() {
            storage(insert_credential_label_tx(self.tx, id, label))?;
        }
        storage(insert_credential_provider_ids_tx(
            self.tx,
            id,
            &fields.provider_ids,
        ))
    }

    fn write_credential_plan(
        &self,
        id: &str,
        fields: &RestoreKeyMetadata,
    ) -> Result<(), RestoreError> {
        if let Some(plan) = fields.plan.as_ref() {
            storage(metadata::write_plan_row_tx(
                self.tx,
                metadata::MetadataTables::Local,
                id,
                None,
                (Some(&plan.plan_tier), plan.since_ms),
                storage(crate::store::read_schema_version(self.tx))?,
            ))?;
        }
        Ok(())
    }

    fn audit_credential(&self, id: &str, record: &VaultRecord) -> Result<(), RestoreError> {
        storage(append_audit_tx(
            self.tx,
            &self.store.audit_key,
            &AuditRecord {
                op: self.ctx.op,
                credential_id: Some(id.to_owned()),
                payload_hash: Some(hex32(&audit::payload_fingerprint(
                    &self.store.audit_key,
                    record.payload.expose(),
                ))),
                actor: self.ctx.actor.to_owned(),
                alarm: self.ctx.alarm,
            },
        ))
        .map(|_| ())
    }

    pub(super) fn saved_secret(
        &mut self,
        source: &RestoreSourceSnapshot<'_>,
        local_programs: &RestoreLocalPrograms<'_>,
        checked: PreparedRestoreSavedSecret<'_>,
    ) -> Result<(), RestoreError> {
        let name = checked.name;
        drop(checked);
        let RestoreItemRow::Candidate(candidate) =
            reread_restore_saved_secret(source, local_programs, name)?
        else {
            return Err(RestoreError::Storage);
        };
        let secret = candidate.into_prepared();
        storage(self.store.insert_prepared_secret_tx(
            self.tx,
            name,
            &secret.scope,
            &secret.material,
            secret.this_computer_only,
            self.ctx,
        ))?;
        self.inserted = true;
        Ok(())
    }

    pub(super) fn module_item(
        &mut self,
        source: &RestoreSourceSnapshot<'_>,
        context: &RestoreRunContext,
        checked: PreparedRestoreModuleItem<'_>,
    ) -> Result<(), RestoreError> {
        let PreparedRestoreModuleItem { owner, name, value } = checked;
        drop(value);
        let RestoreItemRow::Candidate(candidate) =
            reread_restore_module_item(source, context, &owner, name)?
        else {
            return Err(RestoreError::Storage);
        };
        let item = candidate.into_prepared();
        storage(self.store.insert_prepared_module_secret_tx(
            self.tx,
            &item.owner,
            name,
            &item.value,
            AuditCtx {
                alarm: None,
                ..self.ctx
            },
        ))?;
        self.inserted = true;
        Ok(())
    }
}
