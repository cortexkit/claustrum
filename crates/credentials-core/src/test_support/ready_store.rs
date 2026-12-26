//! A ready-made empty store for tests.
//!
//! Every schema step is a commit of its own that waits for the disk, so building a new
//! store step by step costs a test hundreds of milliseconds, and seconds when many tests
//! build one at once. Each test process therefore runs the steps once, keeps the finished
//! file's bytes in memory, and starts every new test store from a copy.
//!
//! Tests about the schema steps themselves call `cortexkit_store::open_sqlite` directly.

use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;

use cortexkit_store::{
    acquire_store_lease, open_sqlite, Isolation, SqliteOpenOptions, SqliteStore, StorageBackend,
    StorageDescriptor, StoreError,
};

use super::TestTempDir;
use crate::store::EncryptedStore;

/// Open the store `descriptor` names like [`open_sqlite`]. If its file doesn't exist yet,
/// it starts as a copy of the ready-made store, so all schema steps are already done.
///
/// The copy is written while holding the store's own lease, and the store's normal open
/// then records the owner and sets the file permissions. An existing file is opened as it
/// is, and a descriptor that names no absolute path goes straight to [`open_sqlite`].
pub fn open_ready_sqlite(descriptor: &StorageDescriptor) -> Result<SqliteStore, StoreError> {
    let StorageBackend::Sqlite { path } = &descriptor.backend else {
        return open_sqlite(descriptor);
    };
    let path = Path::new(path);
    if !path.is_absolute() || path.exists() {
        return open_sqlite(descriptor);
    }
    let lease = acquire_store_lease(descriptor)?;
    write_new_private_file(path, ready_store()).map_err(StoreError::Io)?;
    lease.open_live(SqliteOpenOptions::default())
}

/// Give the vault in `data_dir`, which `ck auth bootstrap` has just made, a ready-made
/// store. Bootstrap leaves a store without any schema step, so otherwise the next command
/// runs them all, and does so again for each vault a test makes.
///
/// Tests about a vault's first commands don't call this. It can't go before bootstrap,
/// which refuses to make a key for a vault that already has a schema.
pub fn write_ready_store(data_dir: &Path) {
    let path = data_dir.join("store.db");
    let made = rusqlite::Connection::open(&path).expect("open the store bootstrap made");
    let used: bool = made
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'credentials')",
            [],
            |row| row.get(0),
        )
        .expect("read the store bootstrap made");
    assert!(!used, "the vault's store already has its schema");
    drop(made);
    for name in ["store.db", "store.db-wal", "store.db-shm"] {
        match std::fs::remove_file(data_dir.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("remove {name}: {error}"),
        }
    }
    let store = open_ready_sqlite(&StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    })
    .expect("put a ready-made store in the vault's folder");
    drop(store);
}

/// The bytes of an empty store with every schema step done.
fn ready_store() -> &'static [u8] {
    static READY: OnceLock<Vec<u8>> = OnceLock::new();
    READY.get_or_init(|| {
        let dir = TestTempDir::new("ready-store");
        let path = dir.join("store.db");
        let store = open_sqlite(&StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        })
        .expect("open the ready-made store");
        EncryptedStore::migrate(&store).expect("run every schema step on the ready-made store");
        // Some tests open a store under a module name of their own. Without an owner here,
        // each copy records its own when it is first opened, as a new file does.
        store
            .with_conn(|conn| conn.execute_batch("DROP TABLE cortexkit_owner"))
            .expect("leave the owner to each copy");
        // Closing the last connection moves the write-ahead log into the main file.
        drop(store);
        assert!(
            !dir.join("store.db-wal").exists(),
            "the ready-made store still has a write-ahead log, so its main file is incomplete"
        );
        std::fs::read(&path).expect("read the ready-made store")
    })
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(bytes)
}
