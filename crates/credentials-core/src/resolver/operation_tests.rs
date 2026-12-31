use super::*;
use crate::test_support::TestTempDir;
use std::{cell::RefCell, fs};

const FIRST: KeyScope = KeyScope::from_bytes([1; 16]);
const OTHER: KeyScope = KeyScope::from_bytes([2; 16]);
const ID: &str = "0123456789abcdef0123456789abcdef";
const NEW_ID: &str = "fedcba9876543210fedcba9876543210";

struct Vault {
    home: TestTempDir,
    config: ResolverConfig,
}

impl Vault {
    fn new(label: &str) -> Self {
        let home = TestTempDir::new(format!("scoped-slots-{label}-{}", std::process::id()));
        let data_dir = home.canonicalize().unwrap().join("cortexkit/claustrum");
        fs::create_dir_all(&data_dir).unwrap();
        let config = ResolverConfig {
            data_dir,
            source: KeySource::SystemCredential,
        };
        Self { home, config }
    }

    fn source(&self, scope: KeyScope) {
        fs::write(
            self.config.data_dir.join("key-source"),
            encode_key_source_v2(scope, Some(&self.config.source)).unwrap(),
        )
        .unwrap();
    }

    fn name(&self, id: &str, scope: KeyScope) {
        let path = self.home.join("cortexkit/vault-key-name");
        fs::write(
            &path,
            KeyNameRecord {
                machine_id: id.parse().unwrap(),
                scope,
            }
            .encode(),
        )
        .unwrap();
        cortexkit_lease::protect_file(&path).unwrap();
    }

    fn machine(&self, id: &str) {
        fs::write(self.home.join("cortexkit/machine-id"), id).unwrap();
    }

    fn read(&self) -> Custody {
        Custody::read(&self.config.data_dir, &self.home)
    }
}

struct Script<'a> {
    calls: &'a RefCell<Vec<KeySlot>>,
    current: Box<dyn Fn() -> Result<Option<MasterKey>, MasterKeyError> + 'a>,
}

impl MasterKeyStore for Script<'_> {
    fn load_slot(&self, _: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        self.calls.borrow_mut().push(slot);
        match slot {
            KeySlot::Current => (self.current)(),
            KeySlot::Next => Ok(Some(MasterKey::from_bytes([7; 32]))),
        }
    }

    fn store_slot(&self, _: &Path, _: KeySlot, _: &MasterKey) -> Result<(), MasterKeyError> {
        panic!("a read-only operation must not write a slot")
    }

    fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
        panic!("a read-only operation must not clear a slot")
    }
}

fn damaged_current() -> Result<Option<MasterKey>, MasterKeyError> {
    Err(MasterKeyError::InvalidKeyMaterial("damaged Current".into()))
}

fn changed<T>(result: Result<T, MasterKeyError>) {
    assert!(
        matches!(result, Err(MasterKeyError::KeySourceInvalid(reason)) if reason.contains("custody changed"))
    );
}

#[test]
fn scoped_slot_calls_stop_when_either_authority_changes_the_scope() {
    for (case, change) in [
        (
            "source",
            (|vault: &Vault| vault.source(OTHER)) as fn(&Vault),
        ),
        ("name", |vault: &Vault| vault.name(ID, OTHER)),
        ("id", |vault: &Vault| vault.machine(NEW_ID)),
    ] {
        let vault = Vault::new(case);
        vault.source(FIRST);
        vault.machine(ID);
        vault.name(NEW_ID, OTHER);
        let calls = RefCell::new(Vec::new());
        let backend = CheckedStore {
            custody: vault.read(),
            inner: Box::new(Script {
                calls: &calls,
                current: Box::new(damaged_current),
            }),
        };
        assert_eq!(backend.custody.scope(), Some(FIRST));
        change(&vault);
        let dir = &vault.config.data_dir;
        changed(backend.load_slot(dir, KeySlot::Current));
        changed(backend.has_entry(dir, KeySlot::Next));
        changed(backend.store_slot(dir, KeySlot::Next, &MasterKey::from_bytes([7; 32])));
        changed(backend.clear_slot(dir, KeySlot::Current));
        assert!(calls.borrow().is_empty(), "{case}");
    }
}

#[test]
fn scoped_slot_fallback_stops_on_custody_change_even_if_current_could_open() {
    let expected_key = || MasterKey::from_bytes([7; 32]);
    for case in [
        "unchanged",
        "same scope name",
        "scope",
        "bytes",
        "kind",
        "matching current",
    ] {
        let vault = Vault::new(case);
        vault.source(FIRST);
        vault.machine(ID);
        vault.name(NEW_ID, FIRST);
        let calls = RefCell::new(Vec::new());
        let backend = CheckedStore {
            custody: vault.read(),
            inner: Box::new(Script {
                calls: &calls,
                current: Box::new(|| {
                    let path = vault.config.data_dir.join("key-source");
                    match case {
                        "unchanged" => {}
                        "same scope name" => vault.machine(NEW_ID),
                        "scope" => vault.source(OTHER),
                        "bytes" => {
                            fs::write(path, encode_key_source_v2(FIRST, None).unwrap()).unwrap()
                        }
                        "kind" => {
                            fs::remove_file(&path).unwrap();
                            fs::create_dir(path).unwrap();
                        }
                        "matching current" => {
                            vault.source(OTHER);
                            return Ok(Some(expected_key()));
                        }
                        _ => unreachable!(),
                    }
                    damaged_current()
                }),
            }),
        };
        let id = expected_key().key_id();
        let result = resolve_db_slots(&vault.config, id, &backend, || {
            backend.custody.recheck(&vault.config.data_dir)
        });
        if matches!(case, "unchanged" | "same scope name") {
            assert_eq!(result.unwrap().key_id(), id, "{case}");
            assert_eq!(*calls.borrow(), [KeySlot::Current, KeySlot::Next], "{case}");
        } else {
            changed(result);
            assert_eq!(*calls.borrow(), [KeySlot::Current], "{case}");
        }
    }
}

#[test]
fn legacy_migration_is_allowed_but_a_new_matching_key_name_is_not() {
    let vault = Vault::new("migration");
    let custody = vault.read();
    let dir = &vault.config.data_dir;
    let record = dir.join("key-source");
    fs::write(dir.join("store.db"), []).unwrap();
    custody.record_resolved_key_source(&vault.config).unwrap();
    assert_eq!(
        fs::read(&record).unwrap(),
        b"version:1\nsystem-credential\n"
    );
    custody.recheck(dir).unwrap();
    let another_probe = custody.clone();
    vault.name(ID, FIRST);
    vault.machine(ID);
    changed(custody.record_resolved_key_source(&vault.config));
    vault.machine(NEW_ID);
    changed(another_probe.recheck(dir));
    vault.read().recheck(dir).unwrap();
    assert_eq!(fs::read(record).unwrap(), b"version:1\nsystem-credential\n");
}

#[test]
fn a_delayed_legacy_record_publication_does_not_replace_new_custody() {
    let vault = Vault::new("delayed-publication");
    let dir = &vault.config.data_dir;
    let custody = vault.read();
    changed(source_record::record_source_checked(
        dir,
        &vault.config.source,
        || {
            if fs::read_dir(dir).unwrap().next().is_some() {
                vault.source(OTHER);
            }
            custody.recheck(dir)
        },
    ));
    assert_eq!(
        fs::read(dir.join("key-source")).unwrap(),
        encode_key_source_v2(OTHER, Some(&vault.config.source)).unwrap()
    );
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
}

#[test]
fn scoped_slot_names_are_only_available_for_the_selected_backend() {
    let vault = Vault::new("other-backend");
    vault.source(FIRST);
    let custody = vault.read();
    assert!(custody.slot_names(&vault.config.source).is_ok());
    assert!(matches!(
        custody.slot_names(&KeySource::Password),
        Err(MasterKeyError::KeySourceInvalid(reason)) if reason.contains("not the selected key source")
    ));
    assert_eq!(fs::read_dir(&vault.config.data_dir).unwrap().count(), 1);
}

#[test]
fn scoped_custody_guards_operator_overrides_and_pending_normal_operations() {
    let vault = Vault::new("normal-guards");
    vault.source(FIRST);
    assert!(vault
        .read()
        .check_operation(false, CustodyOperation::Normal, true)
        .is_ok());
    assert!(matches!(
        vault
            .read()
            .check_operation(true, CustodyOperation::Normal, true),
        Err(MasterKeyError::KeySourceConflict { .. })
    ));
    fs::write(
        vault.config.data_dir.join("key-source"),
        encode_key_source_v2(FIRST, None).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        vault.read().check_operation(false, CustodyOperation::Normal, true),
        Err(MasterKeyError::KeySourceInvalid(reason)) if reason.contains("finish setup")
    ));
}

#[test]
fn key_status_can_report_pending_without_asking_for_a_selected_backend() {
    let vault = Vault::new("pending-status");
    let marker = vault.config.data_dir.join("key-source");
    let pending = encode_key_source_v2(FIRST, None).unwrap();
    fs::write(&marker, &pending).unwrap();
    assert!(matches!(vault.read().key_status(None), Ok(None)));
    assert!(matches!(
        vault.read().look_before_start(None),
        Ok(closed::StartLook::NotSetUp)
    ));
    assert_eq!(fs::read(marker).unwrap(), pending);
    assert!(!vault
        .config
        .data_dir
        .with_file_name("claustrum-key")
        .exists());
}

#[cfg(target_os = "linux")]
#[test]
fn selected_startup_does_not_treat_a_dangling_store_link_as_unfinished_setup() {
    let mut vault = Vault::new("dangling-selected");
    vault.config.source = KeySource::Password;
    vault.source(FIRST);
    let dir = &vault.config.data_dir;
    let target = dir.join("missing-store");
    std::os::unix::fs::symlink(&target, dir.join("store.db")).unwrap();
    assert!(matches!(
        vault.read().resolve_for_startup(&vault.config, None),
        Err(MasterKeyError::NotBootstrapped)
    ));
    assert!(!target.exists());
    assert!(!dir.with_file_name("claustrum-key").exists());
}

#[test]
fn custody_cannot_be_reused_in_another_folder_with_the_same_scope_and_bytes() {
    let first = Vault::new("recheck-first");
    let other = Vault::new("recheck-other");
    first.source(FIRST);
    other.source(FIRST);
    let custody = first.read();
    custody.recheck(&first.config.data_dir).unwrap();
    assert!(matches!(
        custody.recheck(&other.config.data_dir),
        Err(MasterKeyError::KeySourceInvalid(reason)) if reason.contains("another vault folder")
    ));
}

#[test]
fn source_only_slot_names_do_not_accept_a_selected_v2_record() {
    let vault = Vault::new("source-only");
    let dir = &vault.config.data_dir;
    assert!(SlotNames::default().service(dir).is_ok());
    vault.source(FIRST);
    assert!(matches!(
        SlotNames::default().service(dir),
        Err(MasterKeyError::KeySourceInvalid(_))
    ));
}

#[cfg(unix)]
#[test]
fn legacy_bootstrap_refuses_scoped_custody_before_touching_the_folder() {
    use std::os::unix::fs::PermissionsExt;
    let vault = Vault::new("legacy-bootstrap");
    let dir = &vault.config.data_dir;
    vault.source(FIRST);
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        vault.read().bootstrap_legacy(&vault.config),
        Err(MasterKeyError::KeySourceInvalid(_))
    ));
    assert_eq!(
        fs::metadata(dir).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
}

#[test]
fn key_source_invalid_from_a_slot_ends_resolution_and_healing() {
    let vault = Vault::new("slot-error");
    vault.source(FIRST);
    let calls = RefCell::new(Vec::new());
    let backend = Script {
        calls: &calls,
        current: Box::new(|| Err(MasterKeyError::KeySourceInvalid("custody refused".into()))),
    };
    let id = MasterKey::from_bytes([7; 32]).key_id();
    let resolved = resolve_db_slots(&vault.config, id, &backend, || Ok(()));
    assert!(
        matches!(resolved, Err(MasterKeyError::KeySourceInvalid(reason)) if reason == "custody refused")
    );
    assert_eq!(*calls.borrow(), [KeySlot::Current]);
    calls.borrow_mut().clear();
    let healed = heal_rotation_slots(&vault.config, id, &backend);
    assert!(
        matches!(healed, Err(MasterKeyError::KeySourceInvalid(reason)) if reason == "custody refused")
    );
    assert_eq!(*calls.borrow(), [KeySlot::Current]);
}

#[test]
fn rotation_rechecks_custody_after_staging_before_publishing_a_wrap() {
    use crate::{
        recovery::{
            read_own_wrap_file, rotate_prepared, RecoveryKey, RecoveryRotationError, WrapRead,
        },
        store::EncryptedStore,
        test_support::open_ready_sqlite,
    };
    let mut vault = Vault::new("after-stage");
    vault.config.source = KeySource::OperatorPath {
        path: vault.home.join("current.key"),
    };
    let dir = &vault.config.data_dir;
    let custody = vault.read();
    let old = custody.bootstrap_legacy(&vault.config).unwrap();
    let old_id = old.key_id();
    let sqlite = open_ready_sqlite(&super::super::memory_stores::descriptor(dir)).unwrap();
    let mut store = EncryptedStore::open(sqlite, old).unwrap();
    let next = MasterKey::from_bytes([7; 32]);
    let next_id = next.key_id();
    let record = dir.join("key-source");
    let new_record = encode_key_source_v2(FIRST, None).unwrap();
    let result = rotate_prepared(
        &vault.config,
        Some(&custody),
        &mut store,
        next,
        Some(RecoveryKey::new([9; 32])),
        || fs::write(&record, &new_record),
    );
    assert!(matches!(
        result,
        Err(RecoveryRotationError::Custody(
            MasterKeyError::KeySourceInvalid(_)
        ))
    ));
    assert_eq!(store.key_id(), old_id);
    assert!(matches!(
        read_own_wrap_file(dir, next_id).unwrap(),
        WrapRead::Absent
    ));
    assert_eq!(fs::read(&record).unwrap(), new_record);
    // Both slot files are still readable: the staged key was neither promoted nor cleared.
    let backend = vault.config.source.backend();
    fs::remove_file(record).unwrap();
    assert_eq!(
        backend
            .load_slot(dir, KeySlot::Current)
            .unwrap()
            .unwrap()
            .key_id(),
        old_id
    );
    assert_eq!(
        backend
            .load_slot(dir, KeySlot::Next)
            .unwrap()
            .unwrap()
            .key_id(),
        next_id
    );
}

#[test]
fn a_closed_or_copied_vault_with_only_a_lock_file_is_recoverable() {
    use crate::{
        recovery::{lock_entry::LockEntry, lock_file::write_lock_file, RecoveryKey},
        store::EncryptedStore,
        test_support::open_ready_sqlite,
    };

    let vault = Vault::new("closed-beside-lock");
    let dir = &vault.config.data_dir;
    let path = vault.home.join("missing.key");
    let source = KeySource::OperatorPath { path: path.clone() };
    super::super::source_record::record_source(dir, &source).unwrap();
    let sqlite = open_ready_sqlite(&super::super::memory_stores::descriptor(dir)).unwrap();
    let master = MasterKey::from_bytes([2; 32]);
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes(*master.as_bytes())).unwrap();
    let account = "01K00000000000000000000080";
    let entry = LockEntry::build(account, &RecoveryKey::new([3; 32]), None, None)
        .unwrap()
        .validate(account)
        .unwrap();
    write_lock_file(dir, &entry, &master).unwrap();
    drop(store);

    let StartLook::Closed(closed, _) = super::super::look_before_start(dir, Some(&path)).unwrap()
    else {
        panic!("expected a closed vault");
    };
    assert_eq!(closed.advice(false).0, "key_file_recoverable");
    assert_eq!(
        super::super::check_copied_vault(dir).unwrap(),
        super::super::CopiedVault::Closed {
            state: ClosedState::KeyMissing,
            recovery_key: true,
        },
    );
}
