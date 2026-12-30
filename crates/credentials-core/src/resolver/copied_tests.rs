use super::*;
use crate::{
    recovery::{write_wrap_file, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{
        memory_stores::{descriptor, names, seal, Fails, Stores},
        source_record::record_source,
        KeySlot, MasterKey, MasterKeyStore,
    },
    store::AUDIT_KEY_SECRET_NAME,
    test_support::{open_ready_sqlite, TestTempDir},
};
use cortexkit_store::acquire_store_lease;
use rusqlite::{config::DbConfig, params};
use std::{path::PathBuf, time::SystemTime};

const OWN: u8 = 12;
const OTHER: u8 = 34;

struct Copy {
    root: TestTempDir,
    dir: PathBuf,
}

impl Copy {
    fn new(source: &KeySource) -> Self {
        let copy = Self::empty();
        let original = copy.root.join("original");
        fs::create_dir(&original).unwrap();
        seal(&original, OWN);
        fs::copy(original.join("store.db"), copy.db()).unwrap();
        record_source(&copy.dir, source).unwrap();
        copy
    }

    fn empty() -> Self {
        let root = TestTempDir::new("copied-vault");
        let dir = root.canonicalize().unwrap().join("copy #");
        fs::create_dir(&dir).unwrap();
        Self { root, dir }
    }

    fn db(&self) -> PathBuf {
        self.dir.join("store.db")
    }

    fn check(&self, platform: &str, backends: Backends) -> Result<CopiedVault, CopiedVaultError> {
        self.check_with_override(platform, backends, None)
    }

    fn check_with_override(
        &self,
        platform: &str,
        backends: Backends,
        env: Option<&Path>,
    ) -> Result<CopiedVault, CopiedVaultError> {
        check(&self.dir, env, platform, backends, |_, _| {
            assert_eq!(platform, "macos");
            Ok(KeySource::Keychain)
        })
    }

    fn memory(&self, source: &KeySource, platform: &str) -> Result<CopiedVault, CopiedVaultError> {
        let stores = Stores::new(&[]);
        stores.put(source, &self.dir, KeySlot::Current, OWN);
        self.check(platform, &|source| stores.backend(source))
    }
}

#[derive(PartialEq, Eq)]
struct FileState {
    path: PathBuf,
    mode: u32,
    modified: SystemTime,
    contents: Contents,
}

#[derive(PartialEq, Eq)]
enum Contents {
    Directory,
    Bytes(Vec<u8>),
    #[cfg(windows)]
    LockedLease(u64),
}

fn files(root: &Path) -> Vec<FileState> {
    fn walk(path: PathBuf, result: &mut Vec<FileState>) {
        let meta = path.metadata().unwrap();
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode()
        };
        #[cfg(not(unix))]
        let mode = u32::from(meta.permissions().readonly());
        let contents = if meta.is_dir() {
            for name in names(&path) {
                walk(path.join(name), result);
            }
            Contents::Directory
        } else {
            match fs::read(&path) {
                Ok(bytes) => Contents::Bytes(bytes),
                // Windows denies reads of the writer's locked range. Compare length and
                // metadata here. After release, the next writer must get the very next
                // lease number, proving the check did not claim a turn of its own.
                #[cfg(windows)]
                Err(e)
                    if e.raw_os_error() == Some(33)
                        && path.extension().is_some_and(|x| x == "lease") =>
                {
                    Contents::LockedLease(meta.len())
                }
                Err(e) => panic!("cannot snapshot {:?}: {e}", path.file_name()),
            }
        };
        result.push(FileState {
            path,
            mode,
            modified: meta.modified().unwrap(),
            contents,
        });
    }
    let mut result = Vec::new();
    // Use the fixture's canonical path even when the system temp directory is a symlink.
    walk(root.canonicalize().unwrap(), &mut result);
    result
}

fn closed(state: ClosedState, recovery_key: bool) -> Result<CopiedVault, CopiedVaultError> {
    Ok(CopiedVault::Closed {
        state,
        recovery_key,
    })
}

#[test]
fn stopped_copy_opens_without_files_leases_or_slot_changes() {
    let source = KeySource::SecretService;
    let copy = Copy::new(&source);
    assert_eq!(names(&copy.dir), ["key-source", "store.db"]);
    let stores = Stores::new(&[]);
    let before = files(&copy.root);

    assert_eq!(
        copy.check("linux", &|s| stores.backend(s)),
        closed(ClosedState::KeyMissing, false)
    );
    stores.put(&source, &copy.dir, KeySlot::Current, OTHER);
    assert_eq!(
        copy.check("linux", &|s| stores.backend(s)),
        closed(ClosedState::KeyMissing, false)
    );
    stores.put(&source, &copy.dir, KeySlot::Next, OWN);
    let keys = stores.keys.borrow().clone();
    stores.asked.borrow_mut().clear();
    assert_eq!(
        copy.check("linux", &|s| stores.backend(s)),
        Ok(CopiedVault::Opens)
    );
    assert_eq!(stores.asked.borrow().len(), 2, "one read of each slot");
    assert!(*stores.keys.borrow() == keys, "the check changed key slots");
    assert!(files(&copy.root) == before, "the check changed files");
}

#[test]
fn a_held_writer_lease_refuses_without_reading_keys_or_changing_files() {
    let copy = Copy::new(&KeySource::SecretService);
    let lease = acquire_store_lease(&descriptor(&copy.dir)).unwrap();
    let epoch = lease.epoch();
    let before = files(&copy.root);
    let alias = copy.root.join("original").join("..");
    assert!(
        files(&alias) == before,
        "same directory, different spelling"
    );
    for path in [copy.db(), copy.dir.join("key-source")] {
        let expected = fs::read(&path).unwrap();
        assert!(before.iter().any(|entry| {
            entry.path == path && matches!(&entry.contents, Contents::Bytes(b) if b == &expected)
        }));
    }
    assert_eq!(
        copy.check("linux", &|_| panic!("a writer is present")),
        Err(CopiedVaultError::WriterActive)
    );
    assert!(files(&copy.root) == before, "the check changed files");
    drop(lease);
    assert_eq!(
        acquire_store_lease(&descriptor(&copy.dir)).unwrap().epoch(),
        epoch + 1
    );
}

#[test]
fn operator_override_obeys_recorded_custody_and_does_not_create_it() {
    let copy = Copy::empty();
    seal(&copy.dir, OWN);
    let path = copy.root.join("operator.key");
    let source = KeySource::OperatorPath { path: path.clone() };
    source
        .backend()
        .store_slot(
            &copy.dir,
            KeySlot::Current,
            &MasterKey::from_bytes([OWN; 32]),
        )
        .unwrap();
    let before = files(&copy.root);
    assert_eq!(
        copy.check("linux", &|_| panic!("no recorded or explicit custody")),
        Err(CopiedVaultError::KeySourceUnusable)
    );
    assert_eq!(
        copy.check_with_override("linux", &KeySource::backend, Some(&path)),
        Ok(CopiedVault::Opens)
    );
    assert!(files(&copy.root) == before, "the override changed files");

    record_source(&copy.dir, &source).unwrap();
    let before = files(&copy.root);
    assert_eq!(
        copy.check_with_override(
            "linux",
            &|_| panic!("conflicting custody"),
            Some(&copy.root.join("another.key"))
        ),
        Err(CopiedVaultError::KeySourceUnusable)
    );
    assert_eq!(
        copy.check("linux", &KeySource::backend),
        Ok(CopiedVault::Opens)
    );
    assert!(files(&copy.root) == before, "the check changed files");
}

#[test]
fn missing_store_or_anchor_and_malformed_metadata_are_inconclusive() {
    let copy = Copy::empty();
    let no_key_lookup = |_: &KeySource| -> Box<dyn MasterKeyStore> {
        panic!("the check must refuse before reading a key")
    };
    let before = files(&copy.root);
    assert_eq!(
        copy.check("linux", &no_key_lookup),
        Err(CopiedVaultError::StoreMissing)
    );
    assert!(files(&copy.root) == before, "the check changed files");

    let copy = Copy::new(&KeySource::SecretService);
    fs::write(copy.dir.join("key-source"), b"invalid record").unwrap();
    assert_eq!(
        copy.check("linux", &no_key_lookup),
        Err(CopiedVaultError::KeySourceUnusable)
    );
    fs::remove_file(copy.dir.join("key-source")).unwrap();
    record_source(&copy.dir, &KeySource::SecretService).unwrap();

    let conn = Connection::open(copy.db()).unwrap();
    conn.execute(
        "UPDATE vault_secrets SET key_id = 'not a key id' WHERE name = ?1",
        [AUDIT_KEY_SECRET_NAME],
    )
    .unwrap();
    drop(conn);
    assert_eq!(
        copy.check("linux", &no_key_lookup),
        Err(CopiedVaultError::AuditAnchorInvalid)
    );

    let conn = Connection::open(copy.db()).unwrap();
    conn.execute(
        "DELETE FROM vault_secrets WHERE name = ?1",
        [AUDIT_KEY_SECRET_NAME],
    )
    .unwrap();
    drop(conn);
    let before = files(&copy.root);
    assert_eq!(
        copy.check("linux", &no_key_lookup),
        Err(CopiedVaultError::AuditAnchorInvalid)
    );
    assert!(files(&copy.root) == before, "the check changed files");
}

#[test]
fn schema_floor_current_schema_and_future_versions_are_not_truncated() {
    let source = KeySource::SecretService;
    let copy = Copy::new(&source);
    let stores = Stores::new(&[]);
    stores.put(&source, &copy.dir, KeySlot::Current, OWN);
    let current = i64::from(newest_migration_version());
    for (version, result) in [
        (89, Err(CopiedVaultError::SchemaUnsupported)),
        (90, Ok(CopiedVault::Opens)),
        (current, Ok(CopiedVault::Opens)),
        (current + 1, Err(CopiedVaultError::SchemaUnsupported)),
        (
            current + (1 << 32),
            Err(CopiedVaultError::SchemaUnsupported),
        ),
    ] {
        let conn = Connection::open(copy.db()).unwrap();
        conn.execute(
            "DELETE FROM cortexkit_schema_version WHERE namespace = 'credentials'",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO cortexkit_schema_version (namespace, version, applied_at_unix) VALUES ('credentials', ?1, 0)", [version]).unwrap();
        drop(conn);
        let before = files(&copy.root);
        assert_eq!(
            copy.check("linux", &|s| stores.backend(s)),
            result,
            "schema {version}"
        );
        assert!(files(&copy.root) == before, "the check changed files");
    }
}

fn tamper_audit_key(conn: &Connection) {
    let mut envelope: Vec<u8> = conn
        .query_row(
            "SELECT envelope FROM vault_secrets WHERE name = ?1",
            [AUDIT_KEY_SECRET_NAME],
            |row| row.get(0),
        )
        .unwrap();
    // Keep the key id, envelope format and length intact; only authentication can
    // tell that the changed tag isn't the tag the writer sealed.
    *envelope.last_mut().unwrap() ^= 1;
    conn.execute(
        "UPDATE vault_secrets SET envelope = ?1 WHERE name = ?2",
        params![envelope, AUDIT_KEY_SECRET_NAME],
    )
    .unwrap();
}

#[test]
fn matching_key_id_does_not_open_a_tampered_audit_key() {
    let source = KeySource::SecretService;
    let copy = Copy::new(&source);
    let conn = Connection::open(copy.db()).unwrap();
    tamper_audit_key(&conn);
    drop(conn);
    let before = files(&copy.root);
    assert_eq!(
        copy.memory(&source, "linux"),
        Err(CopiedVaultError::AuditAuthenticationFailed)
    );
    assert!(files(&copy.root) == before, "the check changed files");
}

#[test]
fn a_stopped_copy_with_a_wal_checks_the_latest_audit_key_in_place() {
    let source = KeySource::SecretService;
    let copy = Copy::new(&source);
    assert_eq!(copy.memory(&source, "linux"), Ok(CopiedVault::Opens));
    let main_file = fs::read(copy.db()).unwrap();
    let conn = Connection::open(copy.db()).unwrap();
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .unwrap();
    tamper_audit_key(&conn);
    drop(conn);
    assert!(
        fs::read(copy.db()).unwrap() == main_file,
        "the tamper must be only in the WAL"
    );
    assert!(copy.dir.join("store.db-wal").metadata().unwrap().len() > 0);
    let before = files(&copy.root);
    assert_eq!(
        copy.memory(&source, "linux"),
        Err(CopiedVaultError::AuditAuthenticationFailed)
    );
    assert!(
        files(&copy.root) == before,
        "the reader changed the WAL or its index"
    );

    fs::remove_file(copy.dir.join("store.db-shm")).unwrap();
    let before = files(&copy.root);
    assert_eq!(
        copy.memory(&source, "linux"),
        Err(CopiedVaultError::StoreUnreadable)
    );
    assert!(files(&copy.root) == before, "the reader created a file");
}

#[test]
fn recovery_requires_a_readable_structural_wrap_bound_to_the_audit_key_id() {
    let copy = Copy::new(&KeySource::SecretService);
    let rec = RecoveryKey::new([44; 32]);
    let key = MasterKey::from_bytes([OWN; 32]);
    let sqlite = open_ready_sqlite(&descriptor(&copy.dir)).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([OWN; 32])).unwrap();
    store
        .stage_recovery_key(RecoveryChange::Created, &rec)
        .unwrap();
    store.publish_recovery_wrap(&copy.dir, &rec).unwrap();
    store
        .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
        .unwrap();
    drop(store);

    let check_recovery = |expected| {
        let stores = Stores::new(&[]);
        let before = files(&copy.root);
        assert_eq!(copy.check("linux", &|s| stores.backend(s)), expected);
        assert!(files(&copy.root) == before, "the check changed files");
    };
    let recovery = copy.dir.join("recovery");
    let matching = recovery.join(format!("master-key.{}.wrapped", key.key_id().to_hex()));
    check_recovery(closed(ClosedState::KeyMissing, true));

    let other = MasterKey::from_bytes([OTHER; 32]);
    let other_path = recovery.join(format!("master-key.{}.wrapped", other.key_id().to_hex()));
    let lease = acquire_store_lease(&descriptor(&copy.dir)).unwrap();
    write_wrap_file(&copy.dir, &rec, &other).unwrap();
    drop(lease);
    fs::remove_file(&matching).unwrap();
    check_recovery(closed(ClosedState::KeyMissing, false)); // The row and another wrap are not enough.
    fs::copy(other_path, &matching).unwrap();
    check_recovery(closed(ClosedState::KeyMissing, false)); // A matching filename is not enough.
    fs::write(&matching, b"invalid wrap").unwrap();
    check_recovery(closed(ClosedState::KeyMissing, false));
    fs::remove_file(&matching).unwrap();
    fs::create_dir(&matching).unwrap();
    check_recovery(Err(CopiedVaultError::RecoveryUnreadable));
}

#[cfg(target_os = "linux")]
#[test]
fn a_real_locked_password_file_needs_a_password_but_a_missing_one_does_not() {
    use crate::{
        resolver::{install_recovered, NewPassword, PasswordStore, VaultPassword},
        secret::Secret,
    };

    let copy = Copy::new(&KeySource::Password);
    assert_eq!(
        copy.check("linux", &KeySource::backend),
        closed(ClosedState::KeyMissing, false)
    );
    let entered = VaultPassword::entered(&Secret::new(
        "synthetic password for a copied vault".to_owned(),
    ));
    let new = NewPassword::derive(&entered).unwrap();
    let lease = acquire_store_lease(&descriptor(&copy.dir)).unwrap();
    install_recovered(&copy.dir, &new, &MasterKey::from_bytes([OWN; 32]), None).unwrap();
    drop(lease);
    assert_eq!(
        copy.check("linux", &KeySource::backend),
        Ok(CopiedVault::Opens)
    );
    PasswordStore::system().restart_computer_for_test(&copy.dir);
    let before = files(&copy.root);
    assert_eq!(
        copy.check("linux", &KeySource::backend),
        closed(ClosedState::PasswordNeeded, false)
    );
    assert!(files(&copy.root) == before, "the check changed files");
}

#[test]
fn macos_checks_key_bytes_once_and_keeps_a_locked_keychain_distinct_from_absence() {
    struct Locked;
    impl MasterKeyStore for Locked {
        fn load_slot(&self, _: &Path, _: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
            Err(MasterKeyError::VaultLocked)
        }
        fn has_entry(&self, _: &Path, _: KeySlot) -> Result<bool, MasterKeyError> {
            panic!("presence does not verify a key")
        }
        fn store_slot(&self, _: &Path, _: KeySlot, _: &MasterKey) -> Result<(), MasterKeyError> {
            panic!("must not write keys")
        }
        fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
            panic!("must not clear keys")
        }
    }

    let copy = Copy::new(&KeySource::Keychain);
    assert_eq!(
        copy.check("macos", &|_| Box::new(Locked)),
        closed(ClosedState::KeyStoreUnavailable, false)
    );
    let stores = Stores::new(&[]);
    assert_eq!(
        copy.check("macos", &|s| stores.backend(s)),
        closed(ClosedState::KeyMissing, false)
    );
    stores.put(&KeySource::Keychain, &copy.dir, KeySlot::Current, OWN);
    stores.asked.borrow_mut().clear();
    fs::remove_file(copy.dir.join("key-source")).unwrap();
    assert_eq!(
        copy.check("macos", &|s| stores.backend(s)),
        Ok(CopiedVault::Opens)
    );
    assert_eq!(
        stores.asked.borrow().len(),
        1,
        "the matching slot is read once"
    );
}

#[test]
fn a_different_owner_stops_the_check_before_any_key_lookup() {
    let copy = Copy::new(&KeySource::CredentialManager);
    assert_eq!(
        copy.memory(&KeySource::CredentialManager, "windows"),
        Ok(CopiedVault::Opens)
    );
    let db = Connection::open(copy.db()).unwrap();
    assert_eq!(
        db.execute("UPDATE cortexkit_owner SET module_id='another'", [])
            .unwrap(),
        1
    );
    drop(db);
    assert_eq!(
        copy.check("windows", &|_| panic!("wrong store")),
        Err(CopiedVaultError::StoreUnreadable)
    );
}

#[test]
fn a_linux_credential_that_cannot_open_here_still_allows_recovery() {
    let source = KeySource::SystemCredential;
    let copy = Copy::new(&source);
    let stores = Stores::new(&[(source.name(), Fails::Load)]);
    let lease = acquire_store_lease(&descriptor(&copy.dir)).unwrap();
    write_wrap_file(
        &copy.dir,
        &RecoveryKey::new([44; 32]),
        &MasterKey::from_bytes([OWN; 32]),
    )
    .unwrap();
    drop(lease);
    let before = files(&copy.root);
    assert_eq!(
        copy.check("linux", &|s| stores.backend(s)),
        closed(ClosedState::KeyStoreUnavailable, true)
    );
    assert!(files(&copy.root) == before);
}

#[test]
fn uncertain_key_reads_do_not_pass_as_a_missing_key_or_password_needed() {
    let source = KeySource::SystemCredential;
    let copy = Copy::new(&source);
    for (platform, fault) in [
        ("linux", Fails::Load),
        ("linux", Fails::Locked),
        ("macos", Fails::Never),
    ] {
        let stores = Stores::new(&[(source.name(), fault)]);
        assert_eq!(
            copy.check(platform, &|s| stores.backend(s)),
            Err(CopiedVaultError::KeySourceUnusable)
        );
    }
}
