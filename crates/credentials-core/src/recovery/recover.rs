//! Read-only checks on a copied vault, before anything is installed or repaired.

use super::{
    confirmed_recovery_key_matches, has_pending_recovery_key, has_recovery_key,
    read_pending_recovery_key, read_wrap_file, RecoveryChange, RecoveryKey, RecoveryRowError,
    WrapFile, WrapOpenError, WrapRead,
};
use crate::{store::EncryptedStore, usable::read_db_key_id_read_only, MasterKey};
use cortexkit_store::{
    acquire_store_lease, StorageBackend, StorageDescriptor, StoreError, StoreLease,
};
use rusqlite::{Connection, OpenFlags};
use std::path::Path;
use subtle::ConstantTimeEq;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreflightError {
    DaemonRunning,
    StoreUnreadable,
    WrapMissing,
    WrapUnreadable,
    InputInvalid,
    WrapStale,
}

/// A checked wrap and a store connection that cannot outlive the writer lease.
pub struct RecoveryPreflight {
    conn: Connection,
    wrap: WrapFile,
    lease: StoreLease,
}

pub struct AuthenticatedRecovery {
    pub master_key: MasterKey,
    pub confirmed_exists: bool,
    pub confirmed_matches: bool,
    pub pending_exists: bool,
    pub matching_pending_change: Option<RecoveryChange>,
    pub lease: StoreLease,
}

impl RecoveryPreflight {
    /// Find and structurally check the wrap before asking for any recovery input.
    pub fn open(descriptor: &StorageDescriptor) -> Result<Self, PreflightError> {
        use PreflightError::*;

        let StorageBackend::Sqlite { path } = &descriptor.backend else {
            return Err(StoreUnreadable);
        };
        let store_path = Path::new(path);
        let data_dir = store_path.parent().ok_or(StoreUnreadable)?;
        if !store_path.is_file() {
            return Err(StoreUnreadable);
        }
        let vfs = if cfg!(unix) {
            "unix-none"
        } else if cfg!(windows) {
            "win32-none"
        } else {
            return Err(StoreUnreadable);
        };
        let lease = acquire_store_lease(descriptor).map_err(|error| match error {
            StoreError::Lease(_) => DaemonRunning,
            _ => StoreUnreadable,
        })?;

        // A normal WAL reader can create or change sidecar files. Exclusive mode
        // keeps the WAL index in memory; the writer lease makes the lock-free VFS
        // safe by excluding other vault writers for the connection's lifetime.
        let conn =
            Connection::open_with_flags_and_vfs(store_path, OpenFlags::SQLITE_OPEN_READ_ONLY, vfs)
                .map_err(|_| StoreUnreadable)?;
        conn.pragma_update(None, "locking_mode", "EXCLUSIVE")
            .map_err(|_| StoreUnreadable)?;
        let key_id = read_db_key_id_read_only(&conn).ok_or(StoreUnreadable)?;
        let wrap = match read_wrap_file(data_dir, key_id).map_err(|_| WrapUnreadable)? {
            WrapRead::Absent | WrapRead::Invalid => return Err(WrapMissing),
            WrapRead::Present(wrap) => wrap,
        };
        Ok(Self { conn, wrap, lease })
    }

    /// Authenticate the key, then inspect recovery state without healing or migrating.
    pub fn authenticate(self, key: &RecoveryKey) -> Result<AuthenticatedRecovery, PreflightError> {
        use PreflightError::*;

        let master_key = self.wrap.open(key).map_err(|error| match error {
            WrapOpenError::Authentication => InputInvalid,
            WrapOpenError::Stale => WrapStale,
        })?;
        let conn = &self.conn;
        EncryptedStore::authenticate_audit_key_read_only(conn, &master_key)
            .map_err(|_| StoreUnreadable)?;
        let confirmed_exists = has_recovery_key(conn).map_err(|_| StoreUnreadable)?;
        let pending_exists = has_pending_recovery_key(conn).map_err(|_| StoreUnreadable)?;
        let confirmed_matches = match confirmed_recovery_key_matches(conn, &master_key, key) {
            Ok(matches) => matches,
            Err(RecoveryRowError::Unreadable) => false,
            Err(_) => return Err(StoreUnreadable),
        };
        let matching_pending_change = match read_pending_recovery_key(conn, &master_key) {
            Ok(pending) => pending
                .filter(|pending| bool::from(pending.key.expose().ct_eq(key.expose())))
                .map(|pending| pending.change),
            Err(RecoveryRowError::Unreadable) => None,
            Err(_) => return Err(StoreUnreadable),
        };
        drop(self.conn);
        Ok(AuthenticatedRecovery {
            master_key,
            confirmed_exists,
            confirmed_matches,
            pending_exists,
            matching_pending_change,
            lease: self.lease,
        })
    }
}
