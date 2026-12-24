use super::*;
use crate::{resolver::bootstrap_with_backend, store::EncryptedStore, test_support::TestTempDir};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use std::{cell::RefCell, collections::HashMap, fs, rc::Rc};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fails {
    Never,
    Store,
    /// The value is written, and the write is reported as failed.
    AfterStore,
    Load,
    OtherValue,
    Clear,
}

/// Key stores in memory, one map for each source, as on one computer.
#[derive(Clone)]
struct Stores {
    keys: Rc<RefCell<HashMap<(&'static str, PathBuf, bool), [u8; 32]>>>,
    fails: HashMap<&'static str, Fails>,
    /// Every folder a store was asked about.
    asked: Rc<RefCell<Vec<PathBuf>>>,
}

struct Memory {
    source: &'static str,
    fails: Fails,
    stores: Stores,
}

fn no() -> MasterKeyError {
    MasterKeyError::KeyStoreUnwritable("not here".into())
}

impl Memory {
    fn key(&self, dir: &Path, slot: KeySlot) -> (&'static str, PathBuf, bool) {
        self.stores.asked.borrow_mut().push(dir.into());
        (self.source, dir.into(), slot == KeySlot::Next)
    }
}

impl MasterKeyStore for Memory {
    fn load_slot(&self, dir: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        let key = self.key(dir, slot);
        match self.fails {
            Fails::Load => Err(no()),
            Fails::OtherValue => Ok(Some(MasterKey::from_bytes([0; 32]))),
            _ => {
                let keys = self.stores.keys.borrow();
                Ok(keys.get(&key).map(|bytes| MasterKey::from_bytes(*bytes)))
            }
        }
    }
    fn store_slot(&self, dir: &Path, slot: KeySlot, key: &MasterKey) -> Result<(), MasterKeyError> {
        let place = self.key(dir, slot);
        if self.fails == Fails::Store {
            return Err(no());
        }
        self.stores.keys.borrow_mut().insert(place, *key.as_bytes());
        match self.fails {
            Fails::AfterStore => Err(no()),
            _ => Ok(()),
        }
    }
    fn clear_slot(&self, dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError> {
        let place = self.key(dir, slot);
        self.stores.keys.borrow_mut().remove(&place);
        match self.fails {
            Fails::Clear => Err(no()),
            _ => Ok(()),
        }
    }
}

impl Stores {
    fn new(fails: &[(&'static str, Fails)]) -> Self {
        Self {
            keys: Rc::default(),
            fails: fails.iter().copied().collect(),
            asked: Rc::default(),
        }
    }

    fn backend(&self, source: &KeySource) -> Box<dyn MasterKeyStore> {
        Box::new(Memory {
            source: source.name(),
            fails: self
                .fails
                .get(source.name())
                .copied()
                .unwrap_or(Fails::Never),
            stores: self.clone(),
        })
    }

    fn put(&self, source: &KeySource, dir: &Path, slot: KeySlot, byte: u8) -> KeyId {
        let key = MasterKey::from_bytes([byte; 32]);
        self.backend(source).store_slot(dir, slot, &key).unwrap();
        key.key_id()
    }

    fn choose(&self, dir: &Path, platform: &str) -> Result<KeyChoice, MasterKeyError> {
        choose(dir, None, None, platform, &|source| self.backend(source))
    }
}

fn names(root: &Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names
}

fn seal(data_dir: &Path, byte: u8) {
    let store = open_sqlite(&StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    EncryptedStore::migrate(&store).unwrap();
    EncryptedStore::open(store, MasterKey::from_bytes([byte; 32])).unwrap();
}

#[test]
fn a_new_vault_takes_the_first_way_that_really_works() {
    use Fails::*;
    let root = TestTempDir::new("choice-order");
    let vault = root.join("data/cortexkit/claustrum");
    for (keyring, system, expected) in [
        (Never, Never, Some("secret-service")),
        (Store, Never, Some("system-credential")),
        (AfterStore, Never, Some("system-credential")),
        (Load, Never, Some("system-credential")),
        (OtherValue, Never, Some("system-credential")),
        (Clear, Never, Some("system-credential")),
        (Never, Store, Some("secret-service")),
        (Store, Store, None),
        (Load, OtherValue, None),
    ] {
        let stores = Stores::new(&[("secret-service", keyring), ("system-credential", system)]);
        let choice = stores.choose(&vault, "linux").unwrap();
        assert_eq!(choice.source.as_ref().map(KeySource::name), expected);
        assert!(!choice.existing);
        let refused = match expected {
            Some("secret-service") => 0,
            Some(_) => 1,
            None => 2,
        };
        assert_eq!(choice.refused.len(), refused);
        // The trial has a name of its own, and nothing of it stays, failed or not.
        assert!(stores.asked.borrow().iter().all(|asked| *asked != vault));
        assert!(stores.keys.borrow().is_empty(), "{keyring:?} {system:?}");
        assert!(names(&root).is_empty());
    }
}

#[test]
fn a_trial_leaves_folders_alone_that_were_there() {
    let root = TestTempDir::new("choice-parents");
    fs::create_dir(root.join("data")).unwrap();
    let stores = Stores::new(&[]);
    let vault = root.join("data/cortexkit/claustrum");
    stores.choose(&vault, "linux").unwrap();
    assert_eq!(names(&root), ["data"]);
    assert!(names(&root.join("data")).is_empty());
    fs::create_dir_all(&vault).unwrap();
    stores.choose(&vault, "linux").unwrap();
    assert_eq!(names(&root.join("data/cortexkit")), ["claustrum"]);
    assert!(names(&vault).is_empty());
}

#[test]
fn macos_and_windows_have_one_way_and_report_its_fault() {
    let root = TestTempDir::new("choice-one-way");
    for (platform, name) in [("macos", "keychain"), ("windows", "credential-manager")] {
        let choice = Stores::new(&[]).choose(&root.join("vault"), platform);
        assert_eq!(choice.unwrap().source.unwrap().name(), name);
        let broken = Stores::new(&[(name, Fails::Store)]);
        let error = broken.choose(&root.join("vault"), platform).unwrap_err();
        assert!(matches!(error, MasterKeyError::KeyStoreUnwritable(_)));
    }
}

#[test]
fn a_vault_that_has_a_key_keeps_its_way() {
    let root = TestTempDir::new("choice-keeps");
    let vault = root.join("vault");
    fs::create_dir(&vault).unwrap();
    seal(&vault, 1);
    source_record::record_source(&vault, &KeySource::SystemCredential).unwrap();
    // The keyring works now, and the system can't open the key: still no other way.
    for fails in [Fails::Never, Fails::Load] {
        let stores = Stores::new(&[("system-credential", fails)]);
        let choice = stores.choose(&vault, "linux").unwrap();
        assert_eq!(choice.source, Some(KeySource::SystemCredential));
        assert!(choice.existing);
        assert!(stores.keys.borrow().is_empty());
    }

    // A record that a stopped setup left without a key names the way for the new one.
    let unfinished = root.join("unfinished");
    fs::create_dir(&unfinished).unwrap();
    source_record::record_source(&unfinished, &KeySource::SystemCredential).unwrap();
    let choice = Stores::new(&[]).choose(&unfinished, "linux").unwrap();
    assert_eq!(choice.source, Some(KeySource::SystemCredential));
    assert!(!choice.existing);
}

#[test]
fn a_sealed_store_without_a_record_never_gets_a_new_key() {
    let root = TestTempDir::new("choice-sealed");
    let vault = root.join("the vault");
    fs::create_dir(&vault).unwrap();
    seal(&vault, 1);
    let stores = Stores::new(&[]);
    for platform in ["linux", "windows", "macos"] {
        let error = stores.choose(&vault, platform).unwrap_err();
        assert!(matches!(error, MasterKeyError::StoreAlreadySealed(_)));
        let message = error.to_string();
        assert!(
            message.contains("ck auth recover --data-dir '"),
            "{message}"
        );
    }

    let native = native_source_for(std::env::consts::OS);
    let config = ResolverConfig {
        data_dir: vault.clone(),
        source: native.clone(),
    };
    let bootstrap = || bootstrap_with_backend(&config, stores.backend(&native).as_ref());
    assert!(matches!(
        bootstrap(),
        Err(MasterKeyError::StoreAlreadySealed(_))
    ));
    assert!(stores.keys.borrow().is_empty());
    assert!(!vault.join("key-source").exists());

    // The key of another vault doesn't count as this vault's.
    stores.put(&native, &vault, KeySlot::Current, 2);
    assert!(matches!(
        bootstrap(),
        Err(MasterKeyError::StoreAlreadySealed(_))
    ));
    assert_eq!(stores.keys.borrow().len(), 1);
    stores.put(&native, &vault, KeySlot::Current, 1);
    assert!(matches!(
        bootstrap(),
        Err(MasterKeyError::KeyAlreadyProvisioned(_))
    ));
}

#[test]
fn a_setup_stopped_before_its_record_is_finished_by_the_next_one() {
    let root = TestTempDir::new("choice-unrecorded");
    let vault = root.join("vault");
    fs::create_dir(&vault).unwrap();
    let native = native_source_for(std::env::consts::OS);
    let stores = Stores::new(&[]);
    stores.put(&native, &vault, KeySlot::Current, 1);
    let choice = stores.choose(&vault, std::env::consts::OS).unwrap();
    assert!(choice.existing);
    let config = ResolverConfig {
        data_dir: vault.clone(),
        source: native.clone(),
    };
    assert!(matches!(
        bootstrap_with_backend(&config, stores.backend(&native).as_ref()),
        Err(MasterKeyError::KeyAlreadyProvisioned(_))
    ));
    assert_eq!(
        source_record::read_key_source(&vault).unwrap(),
        Some(native)
    );
}

#[test]
fn recovery_puts_the_key_where_a_new_vault_would_have_it() {
    use RecoveryCustodyError::{Occupied, Unavailable};
    let root = TestTempDir::new("choice-recovery");
    let vault = root.join("vault");
    fs::create_dir(&vault).unwrap();
    let id = MasterKey::from_bytes([1; 32]).key_id();
    let find = |stores: &Stores, id| {
        let backends = |source: &KeySource| stores.backend(source);
        recovery_source(&vault, id, sources_for("linux"), &backends)
    };
    let keyring_shut = [("secret-service", Fails::Load)];
    let (keyring, system) = (KeySource::SecretService, KeySource::SystemCredential);

    assert_eq!(
        find(&Stores::new(&[]), Some(id)),
        Ok((keyring.clone(), false))
    );
    let stores = Stores::new(&keyring_shut);
    assert_eq!(find(&stores, Some(id)), Ok((system.clone(), false)));
    // It can be read but not written: the trial finds that out before anything changes.
    let stores = Stores::new(&[("secret-service", Fails::Store)]);
    assert_eq!(find(&stores, Some(id)), Ok((system.clone(), false)));
    let stores = Stores::new(&[
        ("secret-service", Fails::Load),
        ("system-credential", Fails::Store),
    ]);
    assert_eq!(find(&stores, Some(id)), Err(Unavailable));

    // Recovered earlier over SSH: the key stays there although the keyring is open now.
    let stores = Stores::new(&[]);
    stores.put(&system, &vault, KeySlot::Current, 1);
    assert_eq!(find(&stores, Some(id)), Ok((system.clone(), true)));
    // Before the download nobody knows whose key it is.
    assert_eq!(find(&stores, None), Err(Occupied));
    for (source, slot) in [
        (&keyring, KeySlot::Current),
        (&keyring, KeySlot::Next),
        (&system, KeySlot::Current),
        (&system, KeySlot::Next),
    ] {
        let stores = Stores::new(&[]);
        stores.put(source, &vault, slot, 2);
        assert_eq!(find(&stores, Some(id)), Err(Occupied));
    }
}
