use super::*;
use crate::{
    resolver::{
        encode_key_source_v2,
        memory_stores::{descriptor, names, seal, Fails, Stores},
        resolve_for_db_with, KeyScope, ResolverConfig,
    },
    test_support::TestTempDir,
    MasterKey,
};
use cortexkit_store::acquire_store_lease;
use std::fs;

const DATE: &str = "2026-12-23";

fn lease(vault: &Path) -> StoreLease {
    acquire_store_lease(&descriptor(vault)).unwrap()
}

fn vault(root: &Path, source: &KeySource) -> PathBuf {
    let vault = root.join("claustrum");
    fs::create_dir(&vault).unwrap();
    seal(&vault, 1);
    source_record::record_source(&vault, source).unwrap();
    vault
}

fn opens(stores: &Stores, vault: &Path) -> bool {
    let source = source_record::read_key_source(vault).unwrap().unwrap();
    let backend = stores.backend(&source);
    let config = ResolverConfig {
        data_dir: vault.into(),
        source,
    };
    let id = source_record::store_key_id(vault).unwrap().unwrap();
    resolve_for_db_with(&config, id, backend.as_ref()).is_ok()
}

/// Move a file or folder as a person would.
fn move_to(from: impl AsRef<Path>, to: impl AsRef<Path>) {
    fs::rename(from, to).unwrap();
}

#[test]
fn a_vault_set_aside_opens_in_its_new_folder_and_leaves_no_key_behind() {
    for (platform, source) in [
        ("linux", KeySource::SecretService),
        ("linux", KeySource::SystemCredential),
        ("macos", KeySource::Keychain),
        ("windows", KeySource::CredentialManager),
    ] {
        let root = TestTempDir::new("aside-opens");
        let vault = vault(&root, &source);
        // Names taken by an earlier vault, or by its key alone, are not used again.
        fs::create_dir(root.join("claustrum.aside-2026-12-23")).unwrap();
        fs::create_dir(root.join("claustrum.aside-2026-12-23-2-key")).unwrap();
        let stores = Stores::new(&[]);
        stores.put(&source, &vault, KeySlot::Next, 9);
        stores.put(&source, &vault, KeySlot::Current, 1);
        let backends = |source: &KeySource| stores.backend(source);
        let custody = Custody::read(&vault, &root);
        let aside = set_vault_aside_with(&custody, DATE, lease(&vault), false, platform, &backends)
            .unwrap();
        assert_eq!(aside, root.join("claustrum.aside-2026-12-23-3"));
        assert!(!vault.exists());
        assert!(opens(&stores, &aside));
        let ids = key_ids(stores.backend(&source).as_ref(), &aside).unwrap();
        assert_eq!(ids.len(), 2);
        assert!(stores.keys.borrow().keys().all(|key| key.1 == aside));
    }
}

#[test]
fn a_vault_with_a_key_file_moves_and_its_file_stays() {
    let root = TestTempDir::new("aside-file");
    let file = KeySource::OperatorPath {
        path: root.canonicalize().unwrap().join("operator.key"),
    };
    let vault = vault(&root, &file);
    let key = crate::MasterKey::from_bytes([1; 32]);
    file.backend()
        .store_slot(&vault, KeySlot::Current, &key)
        .unwrap();
    let stores = Stores::new(&[]);
    let backends = |source: &KeySource| stores.backend(source);
    let custody = Custody::read(&vault, &root);
    let aside =
        set_vault_aside_with(&custody, DATE, lease(&vault), false, "linux", &backends).unwrap();
    let source = source_record::read_key_source(&aside).unwrap().unwrap();
    assert_eq!(source, file);
    assert!(source
        .backend()
        .load_slot(&aside, KeySlot::Current)
        .unwrap()
        .is_some());
}

#[test]
fn a_vault_stays_when_its_key_cannot_move_with_it() {
    let source = KeySource::SystemCredential;
    for fails in [Fails::Load, Fails::Store, Fails::AfterStore, Fails::Forgets] {
        let root = TestTempDir::new("aside-stays");
        let vault = vault(&root, &source);
        let before = names(&vault);
        let mut stores = Stores::new(&[]);
        stores.put(&source, &vault, KeySlot::Current, 1);
        stores.fails.insert("system-credential", fails.clone());
        let backends = |source: &KeySource| stores.backend(source);
        let custody = Custody::read(&vault, &root);
        let result = set_vault_aside_with(&custody, DATE, lease(&vault), false, "linux", &backends);
        assert!(result.is_err(), "{fails:?}");
        assert_eq!(names(&root), ["claustrum"], "{fails:?}");
        // The lease file is made by the lease itself.
        assert!(before.iter().all(|name| names(&vault).contains(name)));
        assert_eq!(stores.keys.borrow().len(), 1);
    }

    // An empty vault loses nothing with a key that no longer opens.
    let root = TestTempDir::new("aside-empty-unreadable");
    let vault = vault(&root, &source);
    let stores = Stores::new(&[("system-credential", Fails::Load)]);
    let backends = |source: &KeySource| stores.backend(source);
    let custody = Custody::read(&vault, &root);
    let aside =
        set_vault_aside_with(&custody, DATE, lease(&vault), true, "linux", &backends).unwrap();
    assert!(aside.join("store.db").is_file() && !vault.exists());
}

struct ChangeOnCopy {
    inner: Box<dyn MasterKeyStore>,
    record: PathBuf,
    replacement: Vec<u8>,
}

impl MasterKeyStore for ChangeOnCopy {
    fn load_slot(&self, dir: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        self.inner.load_slot(dir, slot)
    }

    fn store_slot(&self, dir: &Path, slot: KeySlot, key: &MasterKey) -> Result<(), MasterKeyError> {
        self.inner.store_slot(dir, slot, key)?;
        if slot == KeySlot::Next {
            // Both source slots have been read. Only the destination is checked during readback.
            fs::write(&self.record, &self.replacement).unwrap();
        }
        Ok(())
    }

    fn clear_slot(&self, dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError> {
        self.inner.clear_slot(dir, slot)
    }
}

#[test]
fn a_vault_whose_custody_changes_during_key_copy_stays_and_the_copy_is_removed() {
    let root = TestTempDir::new("aside-custody-change");
    let source = KeySource::Keychain;
    let vault = vault(&root, &source);
    let db = vault.join("store.db");
    let before = fs::read(&db).unwrap();
    let record = vault.join("key-source");
    let replacement = encode_key_source_v2(KeyScope::from_bytes([1; 16]), Some(&source)).unwrap();
    let stores = Stores::new(&[]);
    let current = stores.put(&source, &vault, KeySlot::Current, 1);
    let next = stores.put(&source, &vault, KeySlot::Next, 2);
    let backends = |source: &KeySource| -> Box<dyn MasterKeyStore> {
        Box::new(ChangeOnCopy {
            inner: stores.backend(source),
            record: record.clone(),
            replacement: replacement.clone(),
        })
    };
    let custody = Custody::read(&vault, &root);

    // The macOS path copies only the native slots, not a Linux password file.
    let result = set_vault_aside_with(&custody, DATE, lease(&vault), false, "macos", &backends);

    assert!(
        matches!(
            result,
            Err(MasterKeyError::KeySourceInvalid(ref reason)) if reason.contains("custody changed")
        ),
        "{result:?}"
    );
    assert_eq!(names(&root), ["claustrum"]);
    assert_eq!(fs::read(&db).unwrap(), before);
    assert_eq!(fs::read(record).unwrap(), replacement);
    assert_eq!(
        key_ids(stores.backend(&source).as_ref(), &vault).unwrap(),
        [current, next]
    );
    assert_eq!(
        stores.keys.borrow().len(),
        2,
        "the copied slots were not removed"
    );
}

#[test]
fn a_conflicting_record_in_the_aside_keeps_both_key_copies() {
    let root = TestTempDir::new("aside-conflicting-record");
    let source = KeySource::Keychain;
    let vault = vault(&root, &source);
    let aside = aside_folder(&vault, DATE);
    let record = aside.join("key-source");
    let replacement = b"version:1\nsecret-service\n";
    let stores = Stores::new(&[]);
    let current = stores.put(&source, &vault, KeySlot::Current, 1);
    let next = stores.put(&source, &vault, KeySlot::Next, 2);
    let backends = |source: &KeySource| -> Box<dyn MasterKeyStore> {
        Box::new(ChangeOnCopy {
            inner: stores.backend(source),
            record: record.clone(),
            replacement: replacement.to_vec(),
        })
    };

    let result = set_key_aside_with(&Custody::read(&vault, &root), DATE, "macos", &backends);

    assert!(
        matches!(result, Err(MasterKeyError::KeySourceConflict { .. })),
        "{result:?}"
    );
    assert_eq!(fs::read(&record).unwrap(), replacement);
    for folder in [&vault, &aside] {
        assert_eq!(
            key_ids(stores.backend(&source).as_ref(), folder).unwrap(),
            [current, next]
        );
    }
}

#[test]
fn a_shut_keyring_does_not_hold_a_vault_that_does_not_use_it() {
    let root = TestTempDir::new("aside-shut-keyring");
    let source = KeySource::SystemCredential;
    let vault = vault(&root, &source);
    let stores = Stores::new(&[("secret-service", Fails::Load)]);
    stores.put(&source, &vault, KeySlot::Current, 1);
    let backends = |source: &KeySource| stores.backend(source);
    let custody = Custody::read(&vault, &root);
    let aside =
        set_vault_aside_with(&custody, DATE, lease(&vault), false, "linux", &backends).unwrap();
    assert!(opens(&stores, &aside));
}

#[test]
fn the_move_honors_a_backend_recorded_since_the_first_read() {
    let root = TestTempDir::new("aside-newly-recorded-backend");
    let vault = vault(&root, &KeySource::SystemCredential);
    let record = vault.join("key-source");
    fs::remove_file(&record).unwrap();
    let custody = Custody::read(&vault, &root);
    let stores = Stores::new(&[("secret-service", Fails::Load)]);
    let backends = |source: &KeySource| stores.backend(source);
    source_record::record_source(&vault, &KeySource::SecretService).unwrap();

    let result = set_vault_aside_with(&custody, DATE, lease(&vault), false, "linux", &backends);

    assert!(
        matches!(result, Err(MasterKeyError::NativeStoreUnavailable { .. })),
        "{result:?}"
    );
    assert!(vault.join("store.db").is_file());
    assert_eq!(names(&root), ["claustrum"]);
}

#[test]
fn a_move_stopped_before_the_old_key_was_removed_is_finished_later() {
    let root = TestTempDir::new("aside-stopped");
    let source = KeySource::SecretService;
    let vault = vault(&root, &source);
    let mut stores = Stores::new(&[("secret-service", Fails::Clear)]);
    stores.put(&source, &vault, KeySlot::Current, 1);
    let custody = Custody::read(&vault, &root);
    let aside = {
        let backends = |source: &KeySource| stores.backend(source);
        set_vault_aside_with(&custody, DATE, lease(&vault), false, "linux", &backends).unwrap()
    };
    stores.put(&source, &vault, KeySlot::Current, 1);
    stores.fails.clear();
    let backends = |source: &KeySource| stores.backend(source);
    finish_setting_aside_with(&custody, "linux", &backends).unwrap();
    assert!(stores.keys.borrow().keys().all(|key| key.1 == aside));
    assert!(opens(&stores, &aside));
    assert!(!vault.exists());

    // A key that no folder set aside has stays where it is.
    stores.put(&source, &vault, KeySlot::Current, 7);
    finish_setting_aside_with(&custody, "linux", &backends).unwrap();
    assert_eq!(stores.keys.borrow().len(), 2);
}

#[test]
fn clearing_the_original_keys_requires_the_copy_check_for_each_slot() {
    let root = TestTempDir::new("aside-check-before-clear");
    let vault = vault(&root, &KeySource::Keychain);
    let custody = Custody::read(&vault, &root);
    let stores = Stores::new(&[]);
    stores.put(&KeySource::Keychain, &vault, KeySlot::Current, 1);
    let next = stores.put(&KeySource::Keychain, &vault, KeySlot::Next, 2);
    let backend = stores.backend(&KeySource::Keychain);

    let result = clear(
        &custody,
        &[KeySource::Keychain],
        &|source| stores.backend(source),
        || {
            // Simulate the copy check failing after the first original slot is cleared.
            if backend.load_slot(&vault, KeySlot::Current)?.is_none() {
                return Err(MasterKeyError::KeySourceInvalid("the copy changed".into()));
            }
            Ok(())
        },
    );

    assert!(
        matches!(result, Err(MasterKeyError::KeySourceInvalid(reason)) if reason == "the copy changed")
    );
    assert!(backend
        .load_slot(&vault, KeySlot::Current)
        .unwrap()
        .is_none());
    assert_eq!(
        backend
            .load_slot(&vault, KeySlot::Next)
            .unwrap()
            .unwrap()
            .key_id(),
        next
    );
}

#[test]
fn a_key_without_its_vault_is_kept_for_the_new_folder() {
    let root = TestTempDir::new("aside-key-only");
    let source = KeySource::SystemCredential;
    let vault = vault(&root, &source);
    let stores = Stores::new(&[]);
    stores.put(&source, &vault, KeySlot::Current, 1);
    // Somebody moved the vault by hand, and its key stayed behind.
    let moved = root.join("moved");
    move_to(&vault, &moved);
    let backends = |source: &KeySource| stores.backend(source);
    let custody = Custody::read(&vault, &root);
    let aside = set_key_aside_with(&custody, DATE, "linux", &backends).unwrap();
    assert!(!vault.exists());
    assert_eq!(names(&aside), ["key-source"]);
    // Once its files are in that folder, the vault opens there.
    move_to(moved.join("store.db"), aside.join("store.db"));
    assert!(opens(&stores, &aside));
    assert_eq!(stores.keys.borrow().len(), 1);
}

fn matching_name(home: &Path) {
    let root = home.join("cortexkit");
    fs::create_dir_all(&root).unwrap();
    let id = "0123456789abcdef0123456789abcdef";
    fs::write(root.join("machine-id"), id).unwrap();
    let record = root.join("vault-key-name");
    fs::write(
        &record,
        super::super::KeyNameRecord {
            machine_id: id.parse().unwrap(),
            scope: super::super::KeyScope::from_bytes([1; 16]),
        }
        .encode(),
    )
    .unwrap();
    cortexkit_lease::protect_file(&record).unwrap();
}

#[test]
fn scoped_cleanup_never_opens_a_backend_even_when_the_folder_is_missing() {
    let root = TestTempDir::new("aside-scoped");
    let vault = root.join("cortexkit/claustrum");
    let aside = vault.with_file_name(format!("claustrum.aside-{DATE}"));
    fs::create_dir_all(&aside).unwrap();
    let backend = |_: &KeySource| panic!("cleanup must not open a scoped or legacy backend");
    let stale = Custody::read(&vault, &root);
    matching_name(&root);
    assert!(matches!(
        finish_setting_aside_with(&stale, "linux", &backend),
        Err(MasterKeyError::KeySourceInvalid(_))
    ));
    for folder_exists in [false, true] {
        if folder_exists {
            fs::create_dir(&vault).unwrap();
            fs::write(vault.join("key-source"), b"version:9\n").unwrap();
        }
        let custody = Custody::read(&vault, &root);
        assert!(custody.scope().is_some());
        finish_setting_aside_with(&custody, "linux", &backend).unwrap();
        assert_eq!(vault.exists(), folder_exists);
    }
}

#[cfg(unix)]
#[test]
fn an_unscoped_cleanup_does_not_use_a_scoped_aside_as_proof_of_a_copy() {
    let root = TestTempDir::new("aside-scoped-copy");
    let vault = root.join("other");
    let aside = vault.with_file_name(format!("other.aside-{DATE}"));
    fs::create_dir(&aside).unwrap();
    matching_name(&root);
    std::os::unix::fs::symlink(&aside, root.join("cortexkit/claustrum")).unwrap();
    let custody = Custody::read(&vault, &root);
    assert_eq!(custody.scope(), None);
    assert!(custody.for_folder(&aside).scope().is_some());
    finish_setting_aside_with(&custody, "linux", &|_| {
        panic!("a scoped aside does not prove that a legacy key was copied")
    })
    .unwrap();
    assert!(!vault.exists());
}
