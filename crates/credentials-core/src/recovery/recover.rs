//! Authenticate a copied vault and commit recovery before installing custody.

use super::{
    confirmed_recovery_key_matches, has_pending_recovery_key, has_recovery_key,
    read_pending_recovery_key, read_wrap_file, recovery_key_id, status::listed_key_id,
    wrap_file::OpenedWith, write_wrap_file, RecoveryAudit, RecoveryChange, RecoveryChangeActor,
    RecoveryFiles, RecoveryKey, RecoveryRowError, WrapOpenError, WrapRead,
};
use crate::{
    resolver::{
        install_recovered, read_store_key_state, scoped_recovery_store_state,
        select_scoped_recovery, Custody, KeySlot, MasterKeyStore, RecoveryCustody,
        RecoveryCustodyError, StoreKeyState,
    },
    store::{keys_with_live_handles, restore_resurrection, EncryptedStore, RestoreResurrection},
    usable::read_db_key_id_read_only,
    KeyId, MasterKey,
};
use cortexkit_lease::LeaseError;
use cortexkit_store::{
    acquire_store_lease, SqliteOpenOptions, StorageBackend, StorageDescriptor, StoreError,
    StoreLease,
};
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreflightError {
    DaemonRunning,
    /// The writer lease can't be taken because the vault's folder can't be written to. It
    /// holds the system's reason.
    FolderNotWritable(String),
    StoreUnreadable,
    StoreNeverKeyed,
    WrapMissing,
    WrapUnreadable,
    /// The entered recovery key is valid, but doesn't open this vault's wrap.
    WrongKey(WrongRecoveryKey),
    WrapStale,
}

/// The public ids around a recovery key that doesn't open the vault.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WrongRecoveryKey {
    pub entered: String,
    /// The key that the store lists. It can be the entered one: after an older store was put
    /// back, the wrap still belongs to a newer key until the vault starts.
    pub listed: Option<String>,
}

/// Checked recovery files and a store connection that cannot outlive the writer lease.
pub struct RecoveryPreflight {
    conn: Connection,
    wrap: RecoveryFiles,
    lease: StoreLease,
    data_dir: PathBuf,
}

pub struct AuthenticatedRecovery {
    master_key: MasterKey,
    entered_key: RecoveryKey,
    opened_with: OpenedWith,
    confirmed_exists: bool,
    pub confirmed_matches: bool,
    pub pending_exists: bool,
    matching_pending_change: Option<RecoveryChange>,
    /// The access that this copy of the vault grants, or `None` when it can't be read. If the
    /// copy is a backup, it includes what the person took away after the backup.
    pub access: Option<CopiedAccess>,
    lease: StoreLease,
    data_dir: PathBuf,
}

/// What programs can use with this copy of the vault, for the person to check.
pub struct CopiedAccess {
    pub counts: RestoreResurrection,
    /// The keys that have live handles.
    pub keys_with_handles: Vec<String>,
}

/// A kept key adopted from the authenticated wrap, not from either database row.
pub struct RecoveryAdoption {
    pub id: String,
    pub replaced_earlier: bool,
}

impl RecoveryPreflight {
    /// An existing sealed store is required before scoped recovery can ask for words.
    pub fn check_scoped_store(custody: &Custody) -> Result<(), PreflightError> {
        Self::require_keyed(
            scoped_recovery_store_state(custody).map_err(|_| PreflightError::StoreUnreadable)?,
        )
    }

    fn require_keyed(state: StoreKeyState) -> Result<(), PreflightError> {
        match state {
            StoreKeyState::Keyed => Ok(()),
            StoreKeyState::NeverKeyed => Err(PreflightError::StoreNeverKeyed),
            StoreKeyState::Unverified => Err(PreflightError::StoreUnreadable),
        }
    }

    /// Find and structurally check the wrap before asking for any recovery input.
    pub fn open(descriptor: &StorageDescriptor) -> Result<Self, PreflightError> {
        Self::open_inner(descriptor, false)
    }

    /// Recheck that the store is keyed under the same lease that will cover recovery.
    pub fn open_scoped(descriptor: &StorageDescriptor) -> Result<Self, PreflightError> {
        Self::open_inner(descriptor, true)
    }

    fn open_inner(descriptor: &StorageDescriptor, scoped: bool) -> Result<Self, PreflightError> {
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
            StoreError::Lease(LeaseError::Held { .. }) => DaemonRunning,
            StoreError::Lease(LeaseError::Io(reason)) => FolderNotWritable(reason.to_string()),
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
        if scoped {
            Self::require_keyed(read_store_key_state(&conn).map_err(|_| StoreUnreadable)?)?;
        }
        let key_id = read_db_key_id_read_only(&conn).ok_or(StoreUnreadable)?;
        let wrap = match read_wrap_file(data_dir, key_id).map_err(|_| WrapUnreadable)? {
            WrapRead::Absent | WrapRead::Invalid => return Err(WrapMissing),
            WrapRead::Present(wrap) => wrap,
        };
        Ok(Self {
            conn,
            wrap,
            lease,
            data_dir: data_dir.to_owned(),
        })
    }

    /// Authenticate the key, then inspect recovery state without healing or migrating.
    pub fn authenticate(self, key: RecoveryKey) -> Result<AuthenticatedRecovery, PreflightError> {
        use PreflightError::*;

        let (master_key, opened_with) =
            self.wrap
                .open_with_source(&key)
                .map_err(|error| match error {
                    WrapOpenError::Authentication => WrongKey(WrongRecoveryKey {
                        entered: recovery_key_id(&key),
                        listed: listed_key_id(&self.conn),
                    }),
                    WrapOpenError::Stale => WrapStale,
                })?;
        let conn = &self.conn;
        EncryptedStore::authenticate_audit_key_read_only(conn, &master_key)
            .map_err(|_| StoreUnreadable)?;
        let confirmed_exists = has_recovery_key(conn).map_err(|_| StoreUnreadable)?;
        let pending_exists = has_pending_recovery_key(conn).map_err(|_| StoreUnreadable)?;
        let confirmed_matches = match confirmed_recovery_key_matches(conn, &master_key, &key) {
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
        let access = restore_resurrection(conn)
            .ok()
            .zip(keys_with_live_handles(conn).ok())
            .map(|(counts, keys_with_handles)| CopiedAccess {
                counts,
                keys_with_handles,
            });
        drop(self.conn);
        Ok(AuthenticatedRecovery {
            master_key,
            entered_key: key,
            opened_with,
            confirmed_exists,
            confirmed_matches,
            pending_exists,
            matching_pending_change,
            access,
            lease: self.lease,
            data_dir: self.data_dir,
        })
    }
}

impl AuthenticatedRecovery {
    pub fn key_id(&self) -> KeyId {
        self.master_key.key_id()
    }

    /// Recovery through a lock file still needs to publish the own wrap, even
    /// if the vault already holds the entered key.
    pub fn opened_with_own_wrap(&self) -> bool {
        matches!(self.opened_with, OpenedWith::OwnWrap)
    }

    pub fn scoped_custody(
        &self,
        custody: &Custody,
    ) -> Result<RecoveryCustody, RecoveryCustodyError> {
        self.check_scoped_custody(custody)?;
        select_scoped_recovery(custody, &self.master_key)
    }

    /// Exercise scoped recovery without touching native stores on the test machine.
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    pub fn scoped_password_custody_for_test(
        &self,
        custody: &Custody,
    ) -> Result<RecoveryCustody, RecoveryCustodyError> {
        self.check_scoped_custody(custody)?;
        crate::resolver::select_scoped_recovery_from(
            custody,
            &self.master_key,
            vec![crate::resolver::KeySource::Password],
        )
    }

    fn check_scoped_custody(&self, custody: &Custody) -> Result<(), RecoveryCustodyError> {
        if custody.scope().is_none() {
            return Err(RecoveryCustodyError::CustodyChanged);
        }
        custody
            .recheck(&self.data_dir)
            .map_err(|_| RecoveryCustodyError::CustodyChanged)
    }

    /// Recheck both slots before reporting that a scoped vault is already recovered.
    pub fn verify_scoped_current(
        &self,
        recovery: &RecoveryCustody,
    ) -> Result<(), RecoveryCustodyError> {
        let custody = recovery
            .custody
            .as_ref()
            .ok_or(RecoveryCustodyError::CustodyChanged)?;
        self.check_scoped_custody(custody)?;
        recovery.verify_scoped_current(custody, &self.master_key)
    }

    /// Record the attempt under the preflight lease and publish the own wrap if needed.
    /// The returned store keeps the lease held while the caller installs custody.
    pub fn commit(
        self,
    ) -> Result<(EncryptedStore, MasterKey, Option<RecoveryAdoption>), PreflightError> {
        let unreadable = |_| PreflightError::StoreUnreadable;
        let sqlite = self
            .lease
            .open_live(SqliteOpenOptions::default())
            .map_err(unreadable)?;
        EncryptedStore::migrate_with_key(&sqlite, &self.master_key).map_err(unreadable)?;
        let adoption = if self.confirmed_matches {
            None
        } else {
            let id = recovery_key_id(&self.entered_key);
            let replaced_earlier = sqlite
                .with_conn(|conn| was_superseded(conn, &id))
                .map_err(unreadable)?;
            Some(RecoveryAdoption {
                id,
                replaced_earlier,
            })
        };
        let store_key = MasterKey::from_bytes(*self.master_key.as_bytes());
        let store =
            EncryptedStore::open(sqlite, store_key).map_err(|_| PreflightError::StoreUnreadable)?;
        store
            .with_recovery_transaction(|tx| {
                tx.append_audit(RecoveryAudit::Used)?;
                tx.discard_pending()?;
                tx.reset_fleet_records(crate::store::now_ms())?;
                tx.discard_approver_key()?;
                if adoption.is_some() {
                    let change = self
                        .matching_pending_change
                        .unwrap_or(if self.confirmed_exists {
                            RecoveryChange::Replaced
                        } else {
                            RecoveryChange::Created
                        });
                    tx.keep_key(change, RecoveryChangeActor::OfflineCli, &self.entered_key)?;
                }
                Ok(())
            })
            .map_err(recovery_commit_error)?;
        if matches!(self.opened_with, OpenedWith::LockFile) {
            // Healing would mistake a wrap left by the copied store's old key for a rollback.
            write_wrap_file(&self.data_dir, &self.entered_key, &self.master_key)
                .map_err(|_| PreflightError::StoreUnreadable)?;
        }
        Ok((store, self.master_key, adoption))
    }
}

fn recovery_commit_error(error: RecoveryRowError) -> PreflightError {
    if matches!(error, RecoveryRowError::FleetRevokeIntegrity) {
        tracing::warn!(
            category = "store_integrity",
            "recovery could not validate pending revoke evidence"
        );
    }
    PreflightError::StoreUnreadable
}

fn was_superseded(conn: &Connection, id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT COALESCE(MAX(CASE WHEN payload_hash != ?1 THEN seq END)
                          > MIN(CASE WHEN payload_hash = ?1 THEN seq END), 0)
           FROM audit_log
          WHERE op IN ('recovery_key_created', 'recovery_key_replaced', 'recovery_key_imported')",
        [id],
        |row| row.get(0),
    )
}

impl RecoveryCustody {
    /// Install only into the missing Current slot, then verify the installed key by id.
    /// The caller must still hold the lease used for the custody preflight.
    pub fn install_current(&self, key: &MasterKey) -> Result<(), RecoveryCustodyError> {
        if let Some(custody) = self.custody.as_ref().filter(|_| self.is_scoped()) {
            return self.install_scoped(custody, key);
        }
        if let Some(new_password) = &self.new_password {
            return install_recovered(
                &self.config.data_dir,
                new_password,
                key,
                self.custody.as_ref(),
            );
        }
        self.install_with_backend(key, self.config.source.backend().as_ref())
    }

    /// Exercise the same install and read-back checks with a test custody backend.
    #[cfg(feature = "test-support")]
    pub fn install_current_for_test(
        &self,
        key: &MasterKey,
        backend: &dyn MasterKeyStore,
    ) -> Result<(), RecoveryCustodyError> {
        self.install_with_backend(key, backend)
    }

    fn install_with_backend(
        &self,
        key: &MasterKey,
        backend: &dyn MasterKeyStore,
    ) -> Result<(), RecoveryCustodyError> {
        use RecoveryCustodyError::{CustodyChanged, Unavailable};

        if self.current_matches {
            return Ok(());
        }
        let dir = &self.config.data_dir;
        let check = || {
            if let Some(custody) = &self.custody {
                custody.recheck(dir).map_err(|_| CustodyChanged)?;
            }
            crate::resolver::require_legacy_recovery_source(dir).map_err(|_| Unavailable)
        };
        check()?;
        backend
            .store_slot(dir, KeySlot::Current, key)
            .map_err(|_| Unavailable)?;
        check()?;
        match backend
            .load_slot(dir, KeySlot::Current)
            .map_err(|_| Unavailable)?
        {
            Some(stored) if stored.key_id() == key.key_id() => Ok(()),
            _ => Err(Unavailable),
        }
    }
}

#[cfg(test)]
#[path = "recover_guard_tests.rs"]
pub(crate) mod guard_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::open_ready_sqlite;
    use crate::{
        contract::{MODULE_ID, STORAGE_NAMESPACE},
        recovery::read_recovery_key,
        resolver::{preflight_recovery_custody, KeySource, MasterKeyError},
        test_support::TestTempDir,
    };
    use cortexkit_store::Isolation;
    use std::cell::Cell;

    struct RejectWrites(Cell<usize>);

    impl MasterKeyStore for RejectWrites {
        fn load_slot(&self, _: &Path, _: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
            panic!("a verified Current slot needs no read-back")
        }

        fn store_slot(&self, _: &Path, _: KeySlot, _: &MasterKey) -> Result<(), MasterKeyError> {
            self.0.set(self.0.get() + 1);
            Err(MasterKeyError::KeyStoreUnwritable(
                "mock rejects writes".into(),
            ))
        }

        fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
            panic!("recovery never clears custody slots")
        }
    }

    #[test]
    fn recovery_write_adopting_with_matching_current_never_calls_store_slot() {
        let root = TestTempDir::new("recover-write-matching-current");
        let root = root.canonicalize().unwrap();
        let data = root.join("vault");
        let key_path = root.join("master.key");
        let db_path = data.join("store.db");
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: db_path.to_str().unwrap().into(),
            },
        };
        let master = MasterKey::from_bytes([0x61; 32]);
        let master_id = master.key_id();
        let backend = KeySource::OperatorPath {
            path: key_path.clone(),
        }
        .backend();
        let sqlite = open_ready_sqlite(&descriptor).unwrap();
        backend
            .store_slot(&data, KeySlot::Current, &master)
            .unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = EncryptedStore::open(sqlite, master).unwrap();
        let entered = RecoveryKey::new([0x43; 32]);
        let entered_id = recovery_key_id(&entered);
        store.publish_recovery_wrap(&data, &entered).unwrap();
        drop(store);

        let verified = RecoveryPreflight::open(&descriptor)
            .unwrap()
            .authenticate(entered)
            .unwrap();
        let custody = preflight_recovery_custody(&data, Some(&key_path), master_id).unwrap();
        assert!(custody.current_matches);
        assert!(!verified.confirmed_matches);
        let (store, master, adoption) = verified.commit().unwrap();
        assert_eq!(adoption.unwrap().id, entered_id);
        let read_only_custody = RejectWrites(Cell::new(0));
        custody
            .install_with_backend(&master, &read_only_custody)
            .unwrap();
        assert_eq!(read_only_custody.0.get(), 0);
        drop(store);

        let conn = Connection::open(db_path).unwrap();
        let kept = read_recovery_key(&conn, &master).unwrap().unwrap();
        assert_eq!(recovery_key_id(&kept), entered_id);
    }
}
