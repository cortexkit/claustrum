//! A store copied from the ready-made one must be the store the schema steps would build.

use std::collections::BTreeMap;
use std::path::Path;

use cortexkit_store::{open_sqlite, Isolation, Migration, StorageBackend, StorageDescriptor};
use rusqlite::types::Value;

use super::*;
use crate::test_support::{open_ready_sqlite, TestTempDir};

fn descriptor(dir: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("vault/store.db").to_string_lossy().into_owned(),
        },
    }
}

fn built_step_by_step() -> (TestTempDir, SqliteStore) {
    let dir = TestTempDir::new("built-store");
    let store = open_sqlite(&descriptor(&dir)).unwrap();
    assert_eq!(store.with_conn(read_schema_version).unwrap(), 0);
    EncryptedStore::migrate(&store).unwrap();
    (dir, store)
}

fn ready() -> (TestTempDir, SqliteStore) {
    let dir = TestTempDir::new("copied-store");
    let store = open_ready_sqlite(&descriptor(&dir)).unwrap();
    assert_eq!(
        store.with_conn(read_schema_version).unwrap(),
        newest_migration_version()
    );
    EncryptedStore::migrate(&store).unwrap();
    (dir, store)
}

#[derive(Debug, PartialEq)]
struct Contents {
    schema: Vec<[Value; 4]>,
    settings: Vec<Value>,
    rows: BTreeMap<String, Vec<String>>,
}

/// Everything a store holds, including SQLite's and the store library's own tables. Only
/// the times at which the schema steps ran are left out, because they always differ.
fn contents(store: &SqliteStore) -> Contents {
    store
        .with_conn(|conn| {
            let schema = conn
                .prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name")?
                .query_map([], |row| {
                    Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])
                })?
                .collect::<rusqlite::Result<Vec<[Value; 4]>>>()?;
            let settings = [
                "application_id",
                "auto_vacuum",
                "encoding",
                "foreign_keys",
                "journal_mode",
                "page_size",
                "synchronous",
                "user_version",
            ]
            .into_iter()
            .map(|name| conn.pragma_query_value(None, name, |row| row.get(0)))
            .collect::<rusqlite::Result<Vec<Value>>>()?;
            let mut rows = BTreeMap::new();
            for [kind, name, ..] in &schema {
                let (Value::Text(kind), Value::Text(name)) = (kind, name) else {
                    panic!("schema object without a name: {kind:?} {name:?}");
                };
                if kind != "table" {
                    continue;
                }
                let mut query = conn.prepare(&format!("SELECT * FROM \"{name}\""))?;
                let columns: Vec<String> = query.column_names().map(Into::into).collect();
                let mut table = query
                    .query_map([], |row| {
                        let mut values = Vec::new();
                        for (at, column) in columns.iter().enumerate() {
                            if name == "cortexkit_schema_version" && column == "applied_at_unix" {
                                continue;
                            }
                            values.push((column.as_str(), row.get::<_, Value>(at)?));
                        }
                        Ok(format!("{values:?}"))
                    })?
                    .collect::<rusqlite::Result<Vec<String>>>()?;
                table.sort();
                rows.insert(name.clone(), table);
            }
            Ok(Contents {
                schema,
                settings,
                rows,
            })
        })
        .unwrap()
}

#[test]
fn a_ready_store_equals_a_store_built_step_by_step() {
    let (_built_dir, built) = built_step_by_step();
    let (_other_dir, other) = built_step_by_step();
    let built = contents(&built);
    // Two stores built on their own differ if a schema step writes a random value, a time
    // or a path. Copies would all share that one value, so such a step can't be copied.
    assert_eq!(
        built,
        contents(&other),
        "a schema step writes a value that differs in each store, which the ready-made \
         store would give to every test"
    );
    let (_ready_dir, ready) = ready();
    assert_eq!(built, contents(&ready));
}

#[test]
fn deleting_plaintext_from_a_retained_vault_page_clears_its_bytes() {
    let (dir, store) = built_step_by_step();
    let path = dir.path().join("vault/store.db");
    let marker = "vault-delete-test-plaintext-settings-value";
    let checkpoint = |store: SqliteStore| {
        let busy = store
            .with_conn(|conn| {
                conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    row.get::<_, i64>(0)
                })
            })
            .unwrap();
        assert_eq!(busy, 0);
    };
    let contains_marker = || {
        std::fs::read(&path)
            .unwrap()
            .windows(marker.len())
            .any(|bytes| bytes == marker.as_bytes())
    };
    store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO settings (name, value, updated_at_ms)
                 VALUES ('delete-test', ?1, 1), ('delete-test-neighbor', 'kept', 1)",
                [marker],
            )
        })
        .unwrap();
    checkpoint(store);
    assert!(
        contains_marker(),
        "the value must be in the main database before deletion"
    );

    let store = open_sqlite(&descriptor(&dir)).unwrap();
    assert_eq!(
        store
            .with_conn(|conn| conn.execute("DELETE FROM settings WHERE name = 'delete-test'", []))
            .unwrap(),
        1
    );
    checkpoint(store);
    assert!(
        !contains_marker(),
        "the retained page still contains the deleted value"
    );
}

#[test]
fn a_step_that_writes_a_value_of_its_own_into_each_store_is_noticed() {
    let with_an_id = || {
        let (dir, store) = ready();
        store
            .migrate(
                "later-step",
                &[Migration {
                    version: 1,
                    statements: "CREATE TABLE vault_identity (id TEXT NOT NULL); \
                                 INSERT INTO vault_identity VALUES (lower(hex(randomblob(16))));",
                }],
            )
            .unwrap();
        (dir, contents(&store))
    };
    let ((_a_dir, a), (_b_dir, b)) = (with_an_id(), with_an_id());
    assert_eq!(a.schema, b.schema);
    assert_ne!(a, b);
}

#[test]
fn the_first_opening_gives_each_ready_store_its_own_audit_key() {
    let open = |(dir, store): (TestTempDir, SqliteStore)| {
        let store = EncryptedStore::open(store, MasterKey::from_bytes([5; 32])).unwrap();
        (dir, store)
    };
    let (_a_dir, a) = open(ready());
    let (_b_dir, b) = open(ready());
    let (_built_dir, built) = open(built_step_by_step());
    assert_ne!(*a.audit_key, *b.audit_key);

    // The first opening adds as many rows to each table as in a store built step by step.
    // Their values differ: they hold the sealed key, random ids and the current time.
    let opened = |store: &EncryptedStore| {
        let all = contents(&store.store);
        let counts: BTreeMap<_, _> = all.rows.into_iter().map(|(t, r)| (t, r.len())).collect();
        (all.schema, all.settings, counts)
    };
    let built = opened(&built);
    assert_eq!(built.2["vault_secrets"], 1);
    assert_eq!(opened(&a), built);
}

#[test]
fn ready_stores_share_nothing_and_an_existing_store_is_never_replaced() {
    let mark = |store: &SqliteStore| {
        store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO settings (name, value, updated_at_ms) VALUES ('mark', 'kept', 1)",
                    [],
                )
            })
            .unwrap()
    };
    let marks = |store: &SqliteStore| {
        store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM settings WHERE name = 'mark'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
            })
            .unwrap()
    };
    let (dir, first) = ready();
    let (_second_dir, second) = ready();
    mark(&first);
    assert_eq!(marks(&second), 0);
    // A second writer is refused as usual, and the refusal leaves the store alone.
    assert!(matches!(
        open_ready_sqlite(&descriptor(&dir)),
        Err(StoreError::Lease(_))
    ));
    drop(first);
    assert_eq!(marks(&open_ready_sqlite(&descriptor(&dir)).unwrap()), 1);
}

#[test]
fn a_ready_store_records_the_owner_that_opened_it() {
    let dir = TestTempDir::new("copied-store-owner");
    let mut other = descriptor(&dir);
    other.module_id = "another-module".into();
    drop(open_ready_sqlite(&other).unwrap());
    assert!(matches!(
        open_sqlite(&descriptor(&dir)),
        Err(StoreError::OwnershipMismatch { .. })
    ));
}

#[test]
fn a_ready_store_has_the_same_file_permissions_as_a_built_one() {
    let dirs = ["built-store", "copied-store"].map(TestTempDir::new);
    let built = open_sqlite(&descriptor(&dirs[0])).unwrap();
    let copied = open_ready_sqlite(&descriptor(&dirs[1])).unwrap();
    for store in [&built, &copied] {
        EncryptedStore::migrate(store).unwrap();
        // A write, so that the write-ahead log and its index exist in both.
        store
            .with_conn(|conn| conn.execute_batch("CREATE TABLE written (id INTEGER)"))
            .unwrap();
    }
    // On Windows the write-ahead log and its index are left out: they are private through
    // the folder, but whether they also have rights of their own depends on whether they
    // existed when the store was opened.
    #[cfg(unix)]
    let names = ["store.db", "store.db-wal", "store.db-shm", ""];
    #[cfg(windows)]
    let names = ["store.db", ""];
    for name in names {
        let paths = dirs.each_ref().map(|dir| dir.join("vault").join(name));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let modes = paths.map(|path| path.metadata().unwrap().permissions().mode() & 0o777);
            let expected = if name.is_empty() { 0o700 } else { 0o600 };
            assert_eq!(modes, [expected; 2], "{name}");
        }
        #[cfg(windows)]
        for path in paths {
            subc_os::windows_acl::test_support::assert_dacl_owner_only(
                &path,
                name.is_empty(),
                true,
            );
        }
    }
}

#[test]
fn the_folder_the_ready_store_was_made_in_is_removed() {
    drop(ready());
    let prefix = format!("ready-store-{}-", std::process::id());
    let left: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|entry| entry.unwrap().file_name().into_string().ok())
        .filter(|name| name.starts_with(&prefix))
        .collect();
    assert_eq!(left, Vec::<String>::new());
}
