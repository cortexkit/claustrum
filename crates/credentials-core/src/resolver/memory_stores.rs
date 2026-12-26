//! Key stores in memory that fail on request, and vaults to go with them. For tests.

use super::{KeyId, KeySlot, KeySource, MasterKey, MasterKeyError, MasterKeyStore};
use crate::store::EncryptedStore;
use crate::test_support::open_ready_sqlite;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use std::{
    cell::RefCell,
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    rc::Rc,
};

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Fails {
    Never,
    Store,
    /// The value is written, and the write is reported as failed.
    AfterStore,
    /// The write is reported as done, but the value isn't kept.
    Forgets,
    Load,
    /// Only for this folder, as a key file from another computer.
    LoadFor(PathBuf),
    OtherValue,
    Clear,
    /// Every slot has a key that waits for its password.
    Locked,
}

/// The source, the vault's folder, and whether it is the Next slot.
type Place = (&'static str, PathBuf, bool);

/// Key stores in memory, one map for each source, as on one computer.
#[derive(Clone)]
pub(super) struct Stores {
    pub(super) keys: Rc<RefCell<HashMap<Place, [u8; 32]>>>,
    pub(super) fails: HashMap<&'static str, Fails>,
    /// Every folder a store was asked about.
    pub(super) asked: Rc<RefCell<Vec<PathBuf>>>,
}

struct Memory {
    source: &'static str,
    fails: Fails,
    stores: Stores,
}

fn no() -> MasterKeyError {
    MasterKeyError::NativeStoreUnavailable {
        backend: "system-credential",
        reason: "not here".into(),
    }
}

impl Memory {
    fn key(&self, dir: &Path, slot: KeySlot) -> Place {
        self.stores.asked.borrow_mut().push(dir.into());
        (self.source, dir.into(), slot == KeySlot::Next)
    }
}

impl MasterKeyStore for Memory {
    fn load_slot(&self, dir: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        let key = self.key(dir, slot);
        match &self.fails {
            Fails::Load => Err(no()),
            Fails::LoadFor(folder) if folder == dir => Err(no()),
            Fails::Locked => Err(MasterKeyError::PasswordNeeded),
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
        if self.fails == Fails::Forgets {
            return Ok(());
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
    pub(super) fn new(fails: &[(&'static str, Fails)]) -> Self {
        Self {
            keys: Rc::default(),
            fails: fails.iter().cloned().collect(),
            asked: Rc::default(),
        }
    }

    pub(super) fn backend(&self, source: &KeySource) -> Box<dyn MasterKeyStore> {
        Box::new(Memory {
            source: source.name(),
            fails: self
                .fails
                .get(source.name())
                .cloned()
                .unwrap_or(Fails::Never),
            stores: self.clone(),
        })
    }

    pub(super) fn put(&self, source: &KeySource, dir: &Path, slot: KeySlot, byte: u8) -> KeyId {
        let key = MasterKey::from_bytes([byte; 32]);
        self.backend(source).store_slot(dir, slot, &key).unwrap();
        key.key_id()
    }
}

pub(super) fn names(root: &Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names
}

pub(super) fn descriptor(data_dir: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

pub(super) fn seal(data_dir: &Path, byte: u8) {
    let store = open_ready_sqlite(&descriptor(data_dir)).unwrap();
    EncryptedStore::migrate(&store).unwrap();
    EncryptedStore::open(store, MasterKey::from_bytes([byte; 32])).unwrap();
}
