use super::RestoreError;
use crate::{
    recovery::restore_context::RestoreRunContext,
    store::{
        append_audit_tx, audit, charge_basis_store, gateway, hex32, metadata, now_ms,
        restore_items::{
            module_items::{reread_restore_module_item, PreparedRestoreModuleItem},
            saved_secrets::{reread_restore_saved_secret, PreparedRestoreSavedSecret},
            RestoreItemRow,
        },
        restore_keys::{reread_restore_key, PreparedRestoreKey, RestoreKeyRow},
        restore_source::RestoreSourceSnapshot,
        sync::live::{insert_credential_label_tx, insert_credential_provider_ids_tx},
        AuditCtx, AuditOp, AuditRecord, EncryptedStore, SyncName,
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

        if let Some(label) = fields.label.as_deref() {
            storage(insert_credential_label_tx(tx, id, label))?;
        }
        storage(insert_credential_provider_ids_tx(
            tx,
            id,
            &fields.provider_ids,
        ))?;
        if let Some(settings) = fields.gateway.as_ref() {
            let headers = Zeroizing::new(storage(serde_json::to_string(&settings.headers))?);
            storage(gateway::insert_gateway_settings_tx(
                tx, id, settings, &headers,
            ))?;
        }
        if let Some(plan) = fields.plan {
            storage(metadata::write_plan_row_tx(
                tx,
                metadata::MetadataTables::Local,
                id,
                None,
                (Some(&plan.plan_tier), plan.since_ms),
                storage(crate::store::read_schema_version(tx))?,
            ))?;
        }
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
        storage(append_audit_tx(
            tx,
            &store.audit_key,
            &AuditRecord {
                op: self.ctx.op,
                credential_id: Some(id.to_owned()),
                payload_hash: Some(hex32(&audit::payload_fingerprint(
                    &store.audit_key,
                    record.payload.expose(),
                ))),
                actor: self.ctx.actor.to_owned(),
                alarm: self.ctx.alarm,
            },
        ))?;
        if let Some(settings) = fields.gateway.as_ref() {
            storage(store.audit_gateway_create_tx(tx, id, settings, self.ctx))?;
        }
        self.inserted = true;
        Ok(())
    }

    pub(super) fn saved_secret(
        &mut self,
        source: &RestoreSourceSnapshot<'_>,
        checked: PreparedRestoreSavedSecret<'_>,
    ) -> Result<(), RestoreError> {
        let name = checked.name;
        drop(checked);
        let RestoreItemRow::Candidate(candidate) = reread_restore_saved_secret(source, name)?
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
