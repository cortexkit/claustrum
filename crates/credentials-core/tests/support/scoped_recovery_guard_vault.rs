use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use std::{
    collections::BTreeMap, ffi::OsString, fs, io, path::Path, path::PathBuf, time::SystemTime,
};

use super::vault_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{encode_key_source_v2, Custody, KeyNameRecord, KeyScope, KeySource},
    store::EncryptedStore,
    test_support::{open_ready_sqlite, TestTempDir},
    MasterKey,
};

const SCOPE: KeyScope = KeyScope::from_bytes([0x61; 16]);
const MACHINE: &str = "0123456789abcdef0123456789abcdef";

pub(crate) fn master() -> MasterKey {
    MasterKey::from_bytes([0x45; 32])
}

pub(crate) fn words() -> RecoveryKey {
    RecoveryKey::new([0x43; 32])
}

pub(crate) struct Vault {
    _root: TestTempDir,
    pub(crate) home: PathBuf,
    pub(crate) dir: PathBuf,
}

impl Vault {
    pub(crate) fn new(label: &str) -> Self {
        let root = TestTempDir::new(label);
        let home = root.canonicalize().unwrap();
        let dir = home.join("cortexkit/claustrum");
        fs::create_dir_all(&dir).unwrap();
        let name = dir.with_file_name("vault-key-name");
        let record = KeyNameRecord {
            machine_id: MACHINE.parse().unwrap(),
            scope: SCOPE,
        };
        fs::write(&name, record.encode()).unwrap();
        cortexkit_lease::protect_file(&name).unwrap();
        fs::write(dir.with_file_name("machine-id"), format!("{MACHINE}\n")).unwrap();
        let vault = Self {
            _root: root,
            home,
            dir,
        };
        vault.write_source(None);
        let sqlite = open_ready_sqlite(&vault.descriptor()).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master()).unwrap();
        let store = EncryptedStore::open(sqlite, master()).unwrap();
        store
            .stage_recovery_key(RecoveryChange::Created, &words())
            .unwrap();
        store.publish_recovery_wrap(&vault.dir, &words()).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        vault
    }

    pub(crate) fn write_source(&self, source: Option<&KeySource>) {
        fs::write(
            self.dir.join("key-source"),
            encode_key_source_v2(SCOPE, source).unwrap(),
        )
        .unwrap();
    }

    pub(crate) fn custody(&self) -> Custody {
        let custody = Custody::read(&self.dir, &self.home);
        assert_eq!(custody.scope(), Some(SCOPE));
        custody.validate_recovery(false).unwrap();
        custody
    }

    pub(crate) fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.dir.join("store.db").to_str().unwrap().into(),
            },
        }
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        let keys = self.dir.with_file_name("claustrum-key");
        let key_files = match fs::read_dir(&keys) {
            Ok(entries) => Some(
                entries
                    .map(|entry| {
                        let entry = entry.unwrap();
                        (entry.file_name(), FileState::read(&entry.path()).unwrap())
                    })
                    .collect(),
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => panic!("could not inspect {}: {error}", keys.display()),
        };
        Snapshot {
            files: [
                self.dir.join("key-source"),
                self.dir.with_file_name("vault-key-name"),
                self.dir.join("store.db"),
            ]
            .map(|path| FileState::read(&path)),
            key_files,
        }
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct Snapshot {
    files: [Option<FileState>; 3],
    key_files: Option<BTreeMap<OsString, FileState>>,
}

#[derive(PartialEq, Eq)]
pub(crate) struct FileState {
    bytes: Vec<u8>,
    modified: SystemTime,
    permissions: fs::Permissions,
}

impl FileState {
    pub(crate) fn read(path: &Path) -> Option<Self> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
            Err(error) => panic!("could not inspect {}: {error}", path.display()),
        };
        assert!(metadata.is_file());
        Some(Self {
            bytes: fs::read(path).unwrap(),
            modified: metadata.modified().unwrap(),
            permissions: metadata.permissions(),
        })
    }
}
