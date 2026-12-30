//! Authenticate and migrate only the disposable working copy for a running restore.

use super::{
    audit_store::{open_existing_audit_key_read_only, verify_audit_cursor},
    migrations::read_recorded_schema_version,
    newest_migration_version, table_exists, EncryptedStore,
};
use crate::{
    recovery::{RecoveryKey, WrapOpenError, WrapRead},
    usable::read_db_key_id_hex,
    KeyId, MasterKey,
};
use cortexkit_store::{
    acquire_store_lease, SqliteOpenOptions, SqliteStore, StorageBackend, StorageDescriptor,
};
use rusqlite::{Connection, Error, ErrorCode, OpenFlags};
use std::{fmt, path::Path};

// v0.5.0 is the first release that wrote a recovery wrap.
const OLDEST_SOURCE_SCHEMA: u32 = 64;

/// Redacted reasons the disposable copy could not be used for restore.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreSourceError {
    WrapAbsent,
    WrapInvalid,
    WrongRecoveryKey,
    WrapStale,
    WrapForAnotherStore,
    SameVault,
    SchemaTooOld,
    SchemaTooNew,
    DatabaseDamaged,
    AuditKeyUnreadable,
    AuditChainBroken,
    StoreUnreadable,
    LeaseUnavailable,
    FenceResetFailed,
    MigrationFailed,
}

impl fmt::Display for RestoreSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use RestoreSourceError::*;

        f.write_str(match self {
            WrapAbsent => "source recovery wrap is missing",
            WrapInvalid => "source recovery wrap is invalid",
            WrongRecoveryKey => "the recovery key did not authenticate the source wrap",
            WrapStale => "source recovery wrap is stale",
            WrapForAnotherStore => "the recovery wrap belongs to another vault",
            SameVault => "source and destination have the same vault key id",
            SchemaTooOld => "source schema is below the supported range",
            SchemaTooNew => "source schema is above the supported range",
            DatabaseDamaged => "source database failed its integrity check",
            AuditKeyUnreadable => "source audit key could not be opened",
            AuditChainBroken => "source audit chain did not verify",
            StoreUnreadable => "source store could not be read",
            LeaseUnavailable => "source working copy lease could not be acquired",
            FenceResetFailed => "source working copy fence could not be reset",
            MigrationFailed => "source working copy could not be migrated",
        })
    }
}

impl std::error::Error for RestoreSourceError {}

/// Internal visitor inputs. The read-only connection cannot quarantine source rows.
pub(super) struct RestoreSourceSnapshot<'a> {
    pub(super) conn: &'a Connection,
    pub(super) key: &'a MasterKey,
}

impl EncryptedStore {
    /// The caller supplies a private disposable copy of the validated backup database,
    /// not the validated database itself. Only the copy may be locked or changed.
    pub(super) fn with_restore_source<T>(
        &self,
        descriptor: &StorageDescriptor,
        wrap: &WrapRead,
        recovery_key: &RecoveryKey,
        this_computer: bool,
        visit: impl FnOnce(RestoreSourceSnapshot<'_>) -> T,
    ) -> Result<T, RestoreSourceError> {
        use RestoreSourceError::*;

        let StorageBackend::Sqlite { path } = &descriptor.backend else {
            return Err(StoreUnreadable);
        };
        let path = Path::new(path);
        if !path.is_file() {
            return Err(StoreUnreadable);
        }
        let lease = acquire_store_lease(descriptor).map_err(|_| LeaseUnavailable)?;
        // A backup can share the live vault's key only when the caller has verified
        // that it was made on this computer. The key ID alone does not establish that.
        let excluded_source_key = (!this_computer).then(|| self.key_id());
        let key = verify_before_migration(path, excluded_source_key, wrap, recovery_key)?;

        let sqlite = lease
            .open_live(SqliteOpenOptions::default())
            .map_err(|_| StoreUnreadable)?;
        reset_working_copy_fence(&sqlite)?;
        Self::migrate_with_key(&sqlite, &key).map_err(|_| MigrationFailed)?;
        let source = Self::open_for_recovery(sqlite, key).map_err(|_| StoreUnreadable)?;

        let mut reader = open_read_only(path)?;
        #[cfg(test)]
        {
            let hook = self
                .restore_test_hooks
                .configure_source_reader
                .lock()
                .unwrap()
                .take();
            if let Some(hook) = hook {
                hook(&mut reader);
            }
        }
        let snapshot = reader.transaction().map_err(read_error)?;
        verify_database_integrity(&snapshot)?;
        verify_chain(&snapshot, &source.audit_key)?;
        // The verification reads pin the same snapshot used for every visit and reread,
        // including any reread inside the destination's write transaction.
        Ok(visit(RestoreSourceSnapshot {
            conn: &snapshot,
            key: &source.key,
        }))
    }
}

fn verify_before_migration(
    path: &Path,
    excluded_source_key: Option<KeyId>,
    wrap: &WrapRead,
    recovery_key: &RecoveryKey,
) -> Result<MasterKey, RestoreSourceError> {
    use RestoreSourceError::*;

    let mut reader = open_read_only(path)?;
    let snapshot = reader.transaction().map_err(read_error)?;
    let schema = read_recorded_schema_version(&snapshot).map_err(read_error)?;
    if schema < i64::from(OLDEST_SOURCE_SCHEMA) {
        return Err(SchemaTooOld);
    }
    if schema > i64::from(newest_migration_version()) {
        return Err(SchemaTooNew);
    }
    let source_key_id = read_db_key_id_hex(&snapshot)
        .map_err(read_error)?
        .and_then(|hex| KeyId::from_hex(&hex))
        .ok_or(AuditKeyUnreadable)?;
    if excluded_source_key == Some(source_key_id) {
        return Err(SameVault);
    }
    let wrap = match wrap {
        WrapRead::Absent => return Err(WrapAbsent),
        WrapRead::Invalid => return Err(WrapInvalid),
        WrapRead::Present(wrap) => wrap,
    };
    let key = wrap.open(recovery_key).map_err(|error| match error {
        WrapOpenError::Authentication => WrongRecoveryKey,
        WrapOpenError::Stale => WrapStale,
    })?;
    if key.key_id() != source_key_id {
        return Err(WrapForAnotherStore);
    }

    verify_database_integrity(&snapshot)?;
    let audit_key =
        open_existing_audit_key_read_only(&snapshot, &key).map_err(|_| AuditKeyUnreadable)?;
    verify_chain(&snapshot, &audit_key)?;
    Ok(key)
}

fn open_read_only(path: &Path) -> Result<Connection, RestoreSourceError> {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(read_error)
}

fn read_error(error: Error) -> RestoreSourceError {
    match error.sqlite_error_code() {
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => {
            RestoreSourceError::DatabaseDamaged
        }
        _ => RestoreSourceError::StoreUnreadable,
    }
}

fn verify_database_integrity(conn: &Connection) -> Result<(), RestoreSourceError> {
    let result: String = conn
        .query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))
        .map_err(read_error)?;
    if result == "ok" {
        Ok(())
    } else {
        Err(RestoreSourceError::DatabaseDamaged)
    }
}

fn verify_chain(conn: &Connection, audit_key: &[u8; 32]) -> Result<(), RestoreSourceError> {
    match verify_audit_cursor(conn, audit_key) {
        Ok(None) => Ok(()),
        Ok(Some(_)) | Err(Error::FromSqlConversionFailure(..) | Error::InvalidColumnType(..)) => {
            Err(RestoreSourceError::AuditChainBroken)
        }
        Err(error) => Err(read_error(error)),
    }
}

fn reset_working_copy_fence(sqlite: &SqliteStore) -> Result<(), RestoreSourceError> {
    // The inherited epoch describes another lease lifetime. A fenced delete would
    // honor that epoch and be refused, so reset it under the working copy's own lease.
    sqlite
        .with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            if table_exists(&tx, "cortexkit_fence")? {
                tx.execute("DELETE FROM cortexkit_fence", [])?;
                // A successful statement does not guarantee that the old rows are gone.
                if tx.query_row("SELECT EXISTS(SELECT 1 FROM cortexkit_fence)", [], |row| {
                    row.get::<_, bool>(0)
                })? {
                    return Err(Error::InvalidQuery);
                }
            }
            tx.commit()
        })
        .map_err(|_| RestoreSourceError::FenceResetFailed)
}

#[cfg(test)]
#[path = "store_restore_source_tests.rs"]
mod tests;
