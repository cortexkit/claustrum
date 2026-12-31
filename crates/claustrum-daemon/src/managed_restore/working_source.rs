use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{
        listed_key_id, read_wrap_file, restore_context::RestoreRunContext, RecoveryKey, WrapRead,
    },
    store::{RestoreError, RestoreMode, RestoreReport},
    usable::{open_store_read_only, read_db_key_id_read_only},
};

use super::{destination::Destination, refusal::Refusal, scratch::VerifiedCopy};

/// Core's source inputs, usable only within the verified copy's visitor.
pub(super) struct WorkingSource<'copy> {
    descriptor: StorageDescriptor,
    wrap: WrapRead,
    copy: &'copy VerifiedCopy,
}

impl<'copy> WorkingSource<'copy> {
    pub(super) fn prepare(copy: &'copy VerifiedCopy) -> Result<Self, Refusal> {
        let path = copy
            .database()
            .to_str()
            .ok_or_else(Refusal::unsuitable_scratch_parent)?;
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite { path: path.into() },
        };

        // This connection takes no lease and closes before reading the wrap. If the key id
        // cannot be read, let core diagnose the schema and database before it checks the wrap.
        let key_id = open_store_read_only(copy.database())
            .ok()
            .and_then(|conn| read_db_key_id_read_only(&conn));
        let wrap = match key_id {
            Some(id) => read_wrap_file(copy.root(), id).map_err(Refusal::wrap_read_io)?,
            None => WrapRead::Absent,
        };
        Ok(Self {
            descriptor,
            wrap,
            copy,
        })
    }

    pub(super) fn listed_recovery_key_id(&self) -> Option<String> {
        // The handoff's digests were verified before making this copy. The listed
        // key ID is a hint, not proof that the key opens the backup.
        let reader = open_store_read_only(self.copy.database()).ok()?;
        listed_key_id(&reader)
    }

    pub(super) fn restore(
        &self,
        destination: &Destination<'_>,
        recovery_key: &RecoveryKey,
        context: &RestoreRunContext,
        mode: RestoreMode,
    ) -> Result<RestoreReport, RestoreError> {
        destination.store().restore_running_vault(
            &self.descriptor,
            &self.wrap,
            recovery_key,
            context,
            mode,
        )
    }
}

#[cfg(test)]
#[path = "working_source_tests.rs"]
mod tests;
