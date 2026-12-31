#![cfg(feature = "test-support")]

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    key::KeyId,
    recovery::{
        has_pending_recovery_key, has_recovery_key, inject_wrap_file_fault, lock_entry::LockEntry,
        lock_file::write_lock_file, read_own_wrap_file, read_recovery_key, write_wrap_file,
        RecoveryChange, RecoveryChangeActor, RecoveryHealError, RecoveryKey, RecoveryRotationError,
        WrapFileFault, WrapRead,
    },
    resolver::{self, KeySlot, KeySource, ResolverConfig},
    store::{EncryptedStore, AUDIT_KEY_SECRET_NAME},
    test_support::TestTempDir,
    usable::open_store_read_only,
    MasterKey,
};
use rusqlite::Connection;
use std::{fs, path::PathBuf};

struct Vault {
    config: ResolverConfig,
    db: StorageDescriptor,
    _root: TestTempDir,
}

impl Vault {
    fn new(name: &str) -> (Self, EncryptedStore, MasterKey) {
        let root = TestTempDir::new(format!("ck-recovery-rotate-{name}-{}", std::process::id()));
        let dir = root.canonicalize().unwrap();
        let config = ResolverConfig {
            data_dir: dir.join("data"),
            source: KeySource::OperatorPath {
                path: dir.join("master.key"),
            },
        };
        let master = resolver::bootstrap(&config).unwrap();
        let db = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: config
                    .data_dir
                    .join("store.db")
                    .to_string_lossy()
                    .into_owned(),
            },
        };
        let vault = Self {
            config,
            db,
            _root: root,
        };
        let sqlite = credentials_core::test_support::open_ready_sqlite(&vault.db).unwrap();
        EncryptedStore::migrate(&sqlite).unwrap();
        let opened = resolver::resolve_for_db(&vault.config, master.key_id()).unwrap();
        let store = EncryptedStore::open(sqlite, opened).unwrap();
        (vault, store, master)
    }

    fn read_only(&self) -> Connection {
        open_store_read_only(&self.config.data_dir.join("store.db")).unwrap()
    }

    fn db_id(&self) -> KeyId {
        let hex: String = self
            .read_only()
            .query_row(
                "SELECT key_id FROM vault_secrets WHERE name = ?1",
                [AUDIT_KEY_SECRET_NAME],
                |row| row.get(0),
            )
            .unwrap();
        KeyId::from_hex(&hex).unwrap()
    }

    fn reopen(&self) -> EncryptedStore {
        let sqlite = open_sqlite(&self.db).unwrap();
        let id = EncryptedStore::read_db_key_id(&sqlite).unwrap().unwrap();
        let resolved = resolver::resolve_for_db(&self.config, id).unwrap();
        EncryptedStore::open(sqlite, resolved).unwrap()
    }

    fn slot(&self, slot: KeySlot) -> Option<KeyId> {
        self.config
            .source
            .backend()
            .load_slot(&self.config.data_dir, slot)
            .unwrap()
            .map(|key| key.key_id())
    }

    fn keep(&self, store: &EncryptedStore, master: &MasterKey, key: &RecoveryKey) {
        store
            .stage_recovery_key(RecoveryChange::Created, key)
            .unwrap();
        write_wrap_file(&self.config.data_dir, key, master).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }

    fn corrupt(&self, name: &str) {
        let conn = Connection::open(self.config.data_dir.join("store.db")).unwrap();
        assert_eq!(
            conn.execute(
                "UPDATE vault_secrets SET envelope = x'00' WHERE name = ?1",
                [name],
            )
            .unwrap(),
            1
        );
    }

    fn assert_wrap(&self, id: KeyId, key: &RecoveryKey) {
        let WrapRead::Present(file) = read_own_wrap_file(&self.config.data_dir, id).unwrap() else {
            panic!("expected a wrap for {id:?}");
        };
        assert_eq!(file.open(key).unwrap().key_id(), id);
    }

    fn wrap_path(&self, id: KeyId) -> PathBuf {
        self.config
            .data_dir
            .join("recovery")
            .join(format!("master-key.{}.wrapped", id.to_hex()))
    }

    fn assert_refused(
        &self,
        store: &mut EncryptedStore,
        pending: bool,
        heal_error: RecoveryHealError,
    ) {
        let paths = [
            self.config.data_dir.join("store.db"),
            self.config.data_dir.join("store.db-wal"),
            self._root.join("master.key"),
            self._root.join("master.key.next"),
            self.wrap_path(store.key_id()),
        ];
        let snapshot = || {
            paths.each_ref().map(|path| match fs::read(path) {
                Ok(bytes) => Some(bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => panic!("could not snapshot {path:?}: {error}"),
            })
        };
        let before = snapshot();
        let mut healed = None;
        let error = store
            .rotate_master_key_offline(
                &self.config,
                MasterKey::generate().unwrap(),
                |error| healed = Some(error),
                || panic!("refusal reached staging"),
            )
            .unwrap_err();
        assert!(
            matches!(error, RecoveryRotationError::KeyUnreadable { pending: actual } if actual == pending)
        );
        assert_eq!(healed, Some(heal_error));
        assert!(
            snapshot() == before,
            "refusal changed the database, a slot, or the wrap"
        );
    }
}

#[test]
fn rotation_without_recovery_creates_no_recovery_artifacts() {
    let (vault, mut store, _) = Vault::new("no-key");
    let next = MasterKey::generate().unwrap();
    let next_id = next.key_id();
    store
        .rotate_master_key_offline(&vault.config, next, unexpected_heal_error, || Ok(()))
        .unwrap();
    assert_eq!(vault.db_id(), next_id);
    assert_eq!(vault.slot(KeySlot::Current), Some(next_id));
    assert_eq!(vault.slot(KeySlot::Next), None);
    assert!(!vault.config.data_dir.join("recovery").exists());
    assert!(!has_recovery_key(&vault.read_only()).unwrap());
    assert!(!has_pending_recovery_key(&vault.read_only()).unwrap());
}

#[test]
fn rotation_reseals_the_kept_key_and_retains_only_the_two_relevant_wraps() {
    let (vault, mut store, master) = Vault::new("reseal");
    let kept = RecoveryKey::new([0x21; 32]);
    vault.keep(&store, &master, &kept);
    let old_id = master.key_id();
    let old_wrap = fs::read(vault.wrap_path(old_id)).unwrap();
    let stale = MasterKey::generate().unwrap();
    write_wrap_file(&vault.config.data_dir, &kept, &stale).unwrap();
    let unrelated = vault.config.data_dir.join("recovery").join("README.txt");
    fs::write(&unrelated, b"unrelated").unwrap();
    let next = MasterKey::generate().unwrap();
    let next_id = next.key_id();
    let account = "01K00000000000000000000080";
    let lock = LockEntry::build(account, &kept, None, None)
        .unwrap()
        .validate(account)
        .unwrap();
    let lock_path =
        |id: KeyId| unrelated.with_file_name(format!("master-key.{}.locked", id.to_hex()));
    for key in [&stale, &master, &next] {
        write_lock_file(&vault.config.data_dir, &lock, key).unwrap();
    }

    let outcome = store
        .rotate_master_key_offline(&vault.config, next, unexpected_heal_error, || {
            assert_eq!(vault.slot(KeySlot::Next), Some(next_id));
            assert_eq!(vault.db_id(), old_id);
            assert!(!vault.wrap_path(next_id).exists());
            assert!(vault.wrap_path(stale.key_id()).exists());
            Ok(())
        })
        .unwrap();
    assert!(!outcome.wrap_cleanup_failed);
    assert_eq!(vault.db_id(), next_id);
    assert_eq!(vault.slot(KeySlot::Current), Some(next_id));
    assert_eq!(vault.slot(KeySlot::Next), None);
    assert_eq!(fs::read(vault.wrap_path(old_id)).unwrap(), old_wrap);
    assert!(!vault.wrap_path(stale.key_id()).exists());
    assert!(!lock_path(stale.key_id()).exists());
    assert!(lock_path(old_id).is_file());
    assert!(lock_path(next_id).is_file());
    assert_eq!(fs::read(unrelated).unwrap(), b"unrelated");

    let WrapRead::Present(new_wrap) = read_own_wrap_file(&vault.config.data_dir, next_id).unwrap()
    else {
        panic!("expected a wrap for the rotated key");
    };
    let recovered = new_wrap.open(&kept).unwrap();
    let recovered_kept = read_recovery_key(&vault.read_only(), &recovered)
        .unwrap()
        .unwrap();
    assert!(recovered_kept.expose() == kept.expose());
    assert!(read_recovery_key(&vault.read_only(), &master).is_err());
    store.verify_audit_chain().unwrap();
    drop(store);
    vault.reopen().verify_audit_chain().unwrap();
}

fn unexpected_heal_error(error: RecoveryHealError) {
    panic!("unexpected recovery heal error: {error}");
}

#[test]
fn unreadable_confirmed_key_refuses_without_changing_the_store_or_slots() {
    let (vault, mut store, master) = Vault::new("unreadable-kept");
    vault.keep(&store, &master, &RecoveryKey::new([0x22; 32]));
    let stale = MasterKey::generate().unwrap();
    resolver::stage_next(&vault.config, &stale).unwrap();
    vault.corrupt("recovery_key");
    vault.assert_refused(&mut store, false, RecoveryHealError::UnopenableConfirmed);
}

#[test]
fn unreadable_confirmed_key_prevents_promoting_the_database_key_from_next() {
    let (vault, mut store, master) = Vault::new("unpromoted");
    let kept = RecoveryKey::new([0x23; 32]);
    vault.keep(&store, &master, &kept);
    let next = MasterKey::generate().unwrap();
    let next_id = next.key_id();
    // Commit the rotation but leave the database's key in Next, not Current.
    resolver::stage_next(&vault.config, &next).unwrap();
    write_wrap_file(&vault.config.data_dir, &kept, &next).unwrap();
    store.rotate_master_key_with_report(next).unwrap();
    vault.corrupt("recovery_key");
    drop(store);

    let mut store = vault.reopen();
    assert_eq!(store.key_id(), next_id);
    assert_eq!(vault.slot(KeySlot::Current), Some(master.key_id()));
    assert_eq!(vault.slot(KeySlot::Next), Some(next_id));
    vault.assert_refused(&mut store, false, RecoveryHealError::UnopenableConfirmed);
}

#[test]
fn rotation_heals_pending_recovery_using_the_database_key_in_next() {
    let (vault, mut store, master) = Vault::new("heal-from-next");
    let kept = RecoveryKey::new([0x30; 32]);
    vault.keep(&store, &master, &kept);
    let unpromoted = MasterKey::generate().unwrap();
    resolver::stage_next(&vault.config, &unpromoted).unwrap();
    write_wrap_file(&vault.config.data_dir, &kept, &unpromoted).unwrap();
    let unpromoted_id = unpromoted.key_id();
    store.rotate_master_key_with_report(unpromoted).unwrap();

    let pending = RecoveryKey::new([0x31; 32]);
    store
        .stage_recovery_key(RecoveryChange::Replaced, &pending)
        .unwrap();
    let resolved = resolver::resolve_for_db(&vault.config, unpromoted_id).unwrap();
    write_wrap_file(&vault.config.data_dir, &pending, &resolved).unwrap();
    drop(store);

    let mut store = vault.reopen();
    let new_key = MasterKey::generate().unwrap();
    let new_id = new_key.key_id();
    store
        .rotate_master_key_offline(&vault.config, new_key, unexpected_heal_error, || {
            assert!(!has_pending_recovery_key(&vault.read_only()).unwrap());
            assert_eq!(vault.slot(KeySlot::Current), Some(unpromoted_id));
            assert_eq!(vault.slot(KeySlot::Next), Some(new_id));
            Ok(())
        })
        .unwrap();
    vault.assert_wrap(new_id, &pending);
    assert_eq!(vault.db_id(), new_id);
    assert_eq!(vault.slot(KeySlot::Current), Some(new_id));
    assert_eq!(vault.slot(KeySlot::Next), None);
}

#[test]
fn pending_key_that_survives_heal_blocks_rotation_even_if_it_opens() {
    let (vault, mut store, master) = Vault::new("pending-inconclusive");
    vault.keep(&store, &master, &RecoveryKey::new([0x24; 32]));
    let pending = RecoveryKey::new([0x25; 32]);
    store
        .stage_recovery_key(RecoveryChange::Replaced, &pending)
        .unwrap();
    write_wrap_file(&vault.config.data_dir, &pending, &master).unwrap();
    let _fault = inject_wrap_file_fault(&vault.config.data_dir, WrapFileFault::Read);
    vault.assert_refused(&mut store, true, RecoveryHealError::Io);
}

#[test]
fn unreadable_pending_key_takes_precedence_over_the_confirmed_row() {
    let (vault, mut store, master) = Vault::new("unreadable-pending");
    vault.keep(&store, &master, &RecoveryKey::new([0x26; 32]));
    store
        .stage_recovery_key(RecoveryChange::Replaced, &RecoveryKey::new([0x27; 32]))
        .unwrap();
    vault.corrupt("recovery_key_pending");
    vault.corrupt("recovery_key");
    vault.assert_refused(&mut store, true, RecoveryHealError::UnopenablePending);
}

#[test]
fn failure_to_publish_the_new_wrap_keeps_the_database_on_the_old_key() {
    let (vault, mut store, master) = Vault::new("publish-error");
    let kept = RecoveryKey::new([0x28; 32]);
    vault.keep(&store, &master, &kept);
    let next = MasterKey::generate().unwrap();
    let next_id = next.key_id();
    let _fault =
        inject_wrap_file_fault(&vault.config.data_dir, WrapFileFault::ParentSyncAfterRename);
    let error = store
        .rotate_master_key_offline(&vault.config, next, unexpected_heal_error, || Ok(()))
        .unwrap_err();
    assert!(matches!(error, RecoveryRotationError::Publish(_)));
    assert_eq!(store.key_id(), master.key_id());
    assert_eq!(vault.db_id(), master.key_id());
    assert_eq!(vault.slot(KeySlot::Current), Some(master.key_id()));
    assert_eq!(vault.slot(KeySlot::Next), Some(next_id));
    // Even when rename made the new wrap visible, a copy of the old database
    // still has its own wrap and the original sealed recovery key.
    vault.assert_wrap(next_id, &kept);
    vault.assert_wrap(master.key_id(), &kept);
    let after = read_recovery_key(&vault.read_only(), &master)
        .unwrap()
        .unwrap();
    assert!(after.expose() == kept.expose());
}

#[test]
fn the_new_wrap_precedes_the_fenced_rotation_and_reseal_rolls_back_with_it() {
    let (vault, mut store, master) = Vault::new("commit-error");
    let kept = RecoveryKey::new([0x29; 32]);
    vault.keep(&store, &master, &kept);
    let conn = Connection::open(vault.config.data_dir.join("store.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER reject_rotate_audit BEFORE INSERT ON audit_log \
         WHEN NEW.op = 'rotate_master_key' BEGIN SELECT RAISE(ABORT, 'reject rotate'); END;",
    )
    .unwrap();
    let next = MasterKey::generate().unwrap();
    let next_id = next.key_id();
    let error = store
        .rotate_master_key_offline(&vault.config, next, unexpected_heal_error, || Ok(()))
        .unwrap_err();
    assert!(matches!(error, RecoveryRotationError::Store(_)), "{error}");
    assert!(error.to_string().contains("reject rotate"));
    assert_eq!(vault.db_id(), master.key_id());
    assert_eq!(vault.slot(KeySlot::Current), Some(master.key_id()));
    assert_eq!(vault.slot(KeySlot::Next), Some(next_id));
    vault.assert_wrap(next_id, &kept);
    let after = read_recovery_key(&vault.read_only(), &master)
        .unwrap()
        .unwrap();
    assert!(after.expose() == kept.expose());
    store.verify_audit_chain().unwrap();
}
