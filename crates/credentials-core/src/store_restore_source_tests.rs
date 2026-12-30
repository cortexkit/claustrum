use super::*;
use crate::{
    audit::{AuditOp, AuditRecord},
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    envelope::{self, RecordBinding},
    recovery::{read_wrap_file, wrap_file_key_id, write_wrap_file},
    store::{
        append_audit_tx, credentials::open_credential_read_only, load_or_create_audit_key,
        migrate_through_for_test, SCHEMA_NAMESPACE,
    },
    test_support::{open_ready_sqlite, TestTempDir},
};
use cortexkit_store::{open_sqlite, Isolation};
use std::{fs, path::PathBuf};

// v0.5.0 (949715dbf527fcc63a8ff34ab5b9c650db95ed7d) shipped schema 64 and
// was the first release with recovery wraps.
const V0_5_0_SCHEMA: u32 = 64;
const INHERITED_EPOCH: i64 = 10_000;
const CREDENTIAL_ID: &str = "opaque:restore-source-probe";

fn descriptor(db: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db.to_str().unwrap().into(),
        },
    }
}

struct Destination {
    store: EncryptedStore,
    _root: TestTempDir,
}

impl Destination {
    fn new(key: MasterKey) -> Self {
        let root = TestTempDir::new("restore-source-destination");
        let sqlite = open_ready_sqlite(&descriptor(&root.join("store.db"))).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        load_or_create_audit_key(&sqlite, &key).unwrap();
        let store = EncryptedStore::open_for_recovery(sqlite, key).unwrap();
        Self { _root: root, store }
    }

    fn changes(&self) -> u64 {
        self.store
            .with_raw_conn(|conn| Ok(conn.total_changes()))
            .unwrap()
    }
}

struct Source {
    _root: TestTempDir,
    prepared_db: PathBuf,
    wrap_path: PathBuf,
    working_db: PathBuf,
    descriptor: StorageDescriptor,
}

impl Source {
    fn new(schema: u32, key: &MasterKey, recovery_key: &RecoveryKey) -> Self {
        let root = TestTempDir::new("restore-source-copy");
        let prepared = root.join("prepared");
        let prepared_db = prepared.join("store.db");
        let sqlite = open_sqlite(&descriptor(&prepared_db)).unwrap();
        migrate_through_for_test(&sqlite, schema).unwrap();
        assert_eq!(
            sqlite.with_conn(read_recorded_schema_version).unwrap(),
            i64::from(schema)
        );
        let audit_key = load_or_create_audit_key(&sqlite, key).unwrap();
        let record = crate::record::VaultRecord::new_static(
            crate::record::CredentialKind::Opaque,
            "test",
            b"fixture".to_vec(),
            None,
        );
        let sealed = envelope::seal(
            key,
            &record.encode().unwrap(),
            &RecordBinding {
                credential_id: CREDENTIAL_ID,
                record_version: record.record_version,
            },
        )
        .unwrap();
        sqlite
            .with_conn_fenced(|tx| {
                tx.execute(
                    "INSERT INTO credentials (credential_id, record_version, key_id, state, \
                     envelope, updated_at_ms, created_at_ms, incarnation) \
                     VALUES (?1, ?2, ?3, 'active', ?4, 1, 1, 'source-incarnation')",
                    rusqlite::params![
                        CREDENTIAL_ID,
                        i64::try_from(record.record_version).unwrap(),
                        key.key_id().to_hex(),
                        sealed
                    ],
                )?;
                append_audit_tx(
                    tx,
                    &audit_key,
                    &AuditRecord {
                        op: AuditOp::Put,
                        credential_id: Some(CREDENTIAL_ID.into()),
                        payload_hash: None,
                        actor: "source-fixture".into(),
                        alarm: None,
                    },
                )?;
                Ok(())
            })
            .unwrap();
        sqlite
            .with_conn(|conn| {
                assert_eq!(
                    conn.execute("UPDATE cortexkit_fence SET epoch = ?1", [INHERITED_EPOCH])?,
                    1
                );
                conn.execute_batch("CREATE INDEX fence_probe ON cortexkit_fence(epoch)")?;
                Ok(())
            })
            .unwrap();
        write_wrap_file(&prepared, recovery_key, key).unwrap();
        drop(sqlite);

        let wrap_path = fs::read_dir(prepared.join("recovery"))
            .unwrap()
            .map(|entry| entry.unwrap())
            .find(|entry| wrap_file_key_id(&entry.file_name()) == Some(key.key_id()))
            .unwrap()
            .path();
        let working = root.join("working");
        fs::create_dir(&working).unwrap();
        let working_db = working.join("store.db");
        fs::copy(&prepared_db, &working_db).unwrap();
        let descriptor = descriptor(&working_db);
        Self {
            _root: root,
            prepared_db,
            wrap_path,
            working_db,
            descriptor,
        }
    }

    fn wrap(&self) -> WrapRead {
        let key_id = wrap_file_key_id(self.wrap_path.file_name().unwrap()).unwrap();
        read_wrap_file(self.prepared_db.parent().unwrap(), key_id).unwrap()
    }

    fn working(&self) -> Connection {
        Connection::open(&self.working_db).unwrap()
    }

    fn clear_inherited_fence(&self) {
        assert_eq!(self.fence_epoch(), INHERITED_EPOCH);
        assert_eq!(
            self.working()
                .execute("DELETE FROM cortexkit_fence", [])
                .unwrap(),
            1
        );
    }

    fn fence_epoch(&self) -> i64 {
        self.working()
            .query_row(
                "SELECT COALESCE(MAX(epoch), 0) FROM cortexkit_fence",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn assert_refused(
        &self,
        destination: &Destination,
        wrap: &WrapRead,
        recovery_key: &RecoveryKey,
        expected: RestoreSourceError,
    ) {
        let changes = destination.changes();
        let watch = destination.store.subscribe_writes();
        let mut visited = false;
        let result = destination.store.with_restore_source(
            &self.descriptor,
            wrap,
            recovery_key,
            false,
            |_| {
                visited = true;
            },
        );
        assert_eq!(result, Err(expected));
        assert!(!visited, "a refused source must not reach the visitor");
        assert_eq!(destination.changes(), changes);
        assert!(!watch.has_changed().unwrap());
    }
}

#[test]
fn restore_apply_accepts_v0_5_0_schema_64_and_preserves_the_prepared_backup() {
    use crate::{
        recovery::restore_context::{
            RestoreDocumentDigest, RestoreMachineId, RestoreModulePrefixes, RestorePlanDigest,
            RestoreRunContext, RestoreRunId,
        },
        store::RestoreMode,
    };

    let dest_key = MasterKey::from_bytes([1; 32]);
    let destination = Destination::new(MasterKey::from_bytes([1; 32]));
    let source_key = MasterKey::from_bytes([2; 32]);
    let recovery_key = RecoveryKey::new([3; 32]);
    let source = Source::new(V0_5_0_SCHEMA, &source_key, &recovery_key);
    source.clear_inherited_fence();
    let prepared = fs::read(&source.prepared_db).unwrap();
    let wrap = source.wrap();
    let ctx = RestoreRunContext::new(
        RestoreRunId::new("legacy-restore").unwrap(),
        RestorePlanDigest::from_hex(&"12".repeat(32)).unwrap(),
        RestoreDocumentDigest::from_hex(&"34".repeat(32)).unwrap(),
        Some(RestoreMachineId::new("source").unwrap()),
        RestoreMachineId::new("destination").unwrap(),
        RestoreModulePrefixes::new(Default::default()).unwrap(),
    )
    .unwrap();
    // Apply starts with a schema-64 copy, not a copy that a previous Check migrated.
    let applied = destination
        .store
        .restore_running_vault(
            &source.descriptor,
            &wrap,
            &recovery_key,
            &ctx,
            RestoreMode::Apply,
        )
        .unwrap();
    assert!(!applied.replay);
    assert_eq!(applied.summary.entries().len(), 1);
    assert!(fs::read(&source.prepared_db).unwrap() == prepared);
    let Destination { store, _root: root } = destination;
    drop(store);
    let reopened = EncryptedStore::open_for_recovery(
        open_ready_sqlite(&descriptor(&root.join("store.db"))).unwrap(),
        dest_key,
    )
    .unwrap();
    let imported = reopened.get(CREDENTIAL_ID).unwrap();
    assert!(imported.payload.expose() == b"fixture");
    assert_eq!(reopened.verify_audit_chain().unwrap(), None);
}

#[test]
fn opens_v0_5_0_and_current_copies_with_or_without_the_inherited_fence() {
    let destination = Destination::new(MasterKey::from_bytes([1; 32]));
    let source_key = MasterKey::from_bytes([2; 32]);
    let recovery_key = RecoveryKey::new([3; 32]);
    let watch = destination.store.subscribe_writes();
    let changes = destination.changes();
    let current_schema = newest_migration_version();
    assert_eq!(OLDEST_SOURCE_SCHEMA, V0_5_0_SCHEMA);
    for schema in [V0_5_0_SCHEMA, current_schema] {
        for caller_clears_rows in [false, true] {
            let source = Source::new(schema, &source_key, &recovery_key);
            let prepared_bytes = fs::read(&source.prepared_db).unwrap();
            let prepared_wrap = fs::read(&source.wrap_path).unwrap();
            assert_eq!(source.fence_epoch(), INHERITED_EPOCH);
            if caller_clears_rows {
                source.clear_inherited_fence();
            }
            assert_eq!(
                read_recorded_schema_version(&source.working()).unwrap(),
                i64::from(schema)
            );
            destination
                .store
                .with_restore_source(
                    &source.descriptor,
                    &source.wrap(),
                    &recovery_key,
                    false,
                    |view| {
                        assert_eq!(
                            read_recorded_schema_version(view.conn).unwrap(),
                            i64::from(current_schema)
                        );
                        assert_eq!(view.key.key_id(), source_key.key_id());
                        assert_eq!(credential_state(view.conn), "active");
                        assert!(open_fixture_credential(&view));
                        for table in ["agent_secrets", "module_secrets"] {
                            let count: i64 = view
                                .conn
                                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                                    row.get(0)
                                })
                                .unwrap();
                            assert_eq!(count, 0);
                        }
                    },
                )
                .unwrap();
            assert_ne!(source.fence_epoch(), INHERITED_EPOCH);
            assert_eq!(
                source
                    .working()
                    .query_row(
                        "SELECT count(*) FROM sqlite_schema WHERE name = 'fence_probe'",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                    .unwrap(),
                1,
                "the reset must keep the original fence table and its index"
            );
            assert!(fs::read(&source.prepared_db).unwrap() == prepared_bytes);
            assert!(fs::read(&source.wrap_path).unwrap() == prepared_wrap);
        }
    }
    assert_eq!(destination.changes(), changes);
    assert!(!watch.has_changed().unwrap());
}

#[test]
fn refuses_bad_wraps_before_resetting_or_migrating() {
    use RestoreSourceError::*;

    let destination = Destination::new(MasterKey::from_bytes([1; 32]));
    let recovery_key = RecoveryKey::new([3; 32]);
    let other_key = MasterKey::from_bytes([4; 32]);
    let other = Source::new(V0_5_0_SCHEMA, &other_key, &recovery_key);
    let source = Source::new(
        V0_5_0_SCHEMA,
        &MasterKey::from_bytes([2; 32]),
        &recovery_key,
    );

    source.assert_refused(
        &destination,
        &other.wrap(),
        &recovery_key,
        WrapForAnotherStore,
    );
    let wrong_key = RecoveryKey::new([5; 32]);
    source.assert_refused(&destination, &source.wrap(), &wrong_key, WrongRecoveryKey);

    fs::copy(&source.wrap_path, &other.wrap_path).unwrap();
    source.assert_refused(&destination, &other.wrap(), &recovery_key, WrapStale);
    fs::write(&source.wrap_path, b"not a wrap").unwrap();
    source.assert_refused(&destination, &source.wrap(), &recovery_key, WrapInvalid);
    fs::remove_file(&source.wrap_path).unwrap();
    source.assert_refused(&destination, &source.wrap(), &recovery_key, WrapAbsent);
    assert_eq!(source.fence_epoch(), INHERITED_EPOCH);
    assert_eq!(
        read_recorded_schema_version(&source.working()).unwrap(),
        i64::from(V0_5_0_SCHEMA)
    );
}

#[test]
fn refuses_same_vault_and_out_of_range_schemas_before_reset() {
    use RestoreSourceError::*;

    let recovery_key = RecoveryKey::new([3; 32]);
    let destination_key = MasterKey::from_bytes([1; 32]);
    let same_vault = Source::new(V0_5_0_SCHEMA, &destination_key, &recovery_key);
    let destination = Destination::new(destination_key);
    same_vault.assert_refused(&destination, &same_vault.wrap(), &recovery_key, SameVault);
    assert_eq!(same_vault.fence_epoch(), INHERITED_EPOCH);
    assert_eq!(
        read_recorded_schema_version(&same_vault.working()).unwrap(),
        i64::from(V0_5_0_SCHEMA)
    );

    let source_key = MasterKey::from_bytes([2; 32]);
    let too_old = Source::new(63, &source_key, &recovery_key);
    too_old.assert_refused(&destination, &too_old.wrap(), &recovery_key, SchemaTooOld);
    assert_eq!(too_old.fence_epoch(), INHERITED_EPOCH);
    assert_eq!(
        read_recorded_schema_version(&too_old.working()).unwrap(),
        63
    );

    let ahead = Source::new(newest_migration_version(), &source_key, &recovery_key);
    for version in [
        i64::from(newest_migration_version()) + 1,
        (1_i64 << 32) + 64,
    ] {
        ahead
            .working()
            .execute(
                "INSERT INTO cortexkit_schema_version (namespace, version, applied_at_unix) VALUES (?1, ?2, 0)",
                rusqlite::params![SCHEMA_NAMESPACE, version],
            )
            .unwrap();
        ahead.assert_refused(&destination, &ahead.wrap(), &recovery_key, SchemaTooNew);
        assert_eq!(ahead.fence_epoch(), INHERITED_EPOCH);
        assert_eq!(
            read_recorded_schema_version(&ahead.working()).unwrap(),
            version
        );
    }
}

#[test]
fn refuses_database_audit_key_and_chain_damage_before_reset() {
    use RestoreSourceError::*;

    let destination = Destination::new(MasterKey::from_bytes([1; 32]));
    let source_key = MasterKey::from_bytes([2; 32]);
    let recovery_key = RecoveryKey::new([3; 32]);
    let current_schema = newest_migration_version();
    for (sql, expected) in [
        (
            "CREATE TABLE integrity_probe (a INTEGER, b INTEGER); \
             CREATE INDEX integrity_probe_index ON integrity_probe(a); \
             INSERT INTO integrity_probe VALUES (1, 2); \
             PRAGMA writable_schema = ON; \
             UPDATE sqlite_schema SET sql = 'CREATE INDEX integrity_probe_index ON integrity_probe(b)' \
               WHERE name = 'integrity_probe_index';",
            DatabaseDamaged,
        ),
        (
            "UPDATE vault_secrets SET envelope = x'00';",
            AuditKeyUnreadable,
        ),
        (
            "UPDATE audit_log SET actor = 'tampered-fixture';",
            AuditChainBroken,
        ),
    ] {
        let source = Source::new(current_schema, &source_key, &recovery_key);
        source.working().execute_batch(sql).unwrap();
        source.assert_refused(&destination, &source.wrap(), &recovery_key, expected);
        assert_eq!(source.fence_epoch(), INHERITED_EPOCH);
    }
}

#[test]
fn missing_fence_table_is_empty_but_a_failed_reset_refuses() {
    use RestoreSourceError::*;

    let destination = Destination::new(MasterKey::from_bytes([1; 32]));
    let source_key = MasterKey::from_bytes([2; 32]);
    let recovery_key = RecoveryKey::new([3; 32]);
    let source = Source::new(V0_5_0_SCHEMA, &source_key, &recovery_key);
    source
        .working()
        .execute_batch(
            "CREATE TRIGGER fence_delete_refusal BEFORE DELETE ON cortexkit_fence \
         BEGIN SELECT RAISE(ABORT, 'fixture diagnostic must stay private'); END;",
        )
        .unwrap();
    source.assert_refused(
        &destination,
        &source.wrap(),
        &recovery_key,
        FenceResetFailed,
    );
    assert_eq!(source.fence_epoch(), INHERITED_EPOCH);
    assert_eq!(
        read_recorded_schema_version(&source.working()).unwrap(),
        i64::from(V0_5_0_SCHEMA)
    );

    source
        .working()
        .execute_batch(
            "DROP TRIGGER fence_delete_refusal; \
             CREATE TRIGGER skip_reset BEFORE DELETE ON cortexkit_fence \
             BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    source.assert_refused(
        &destination,
        &source.wrap(),
        &recovery_key,
        FenceResetFailed,
    );
    assert_eq!(source.fence_epoch(), INHERITED_EPOCH);
    source
        .working()
        .execute_batch("DROP TABLE cortexkit_fence")
        .unwrap();
    destination
        .store
        .with_restore_source(
            &source.descriptor,
            &source.wrap(),
            &recovery_key,
            false,
            |view| {
                assert_eq!(
                    read_recorded_schema_version(view.conn).unwrap(),
                    i64::from(newest_migration_version())
                );
                assert!(open_fixture_credential(&view));
            },
        )
        .unwrap();
}

#[test]
fn the_working_copy_requires_its_own_lease_and_migration_errors_are_redacted() {
    use RestoreSourceError::*;

    let destination = Destination::new(MasterKey::from_bytes([1; 32]));
    let source_key = MasterKey::from_bytes([2; 32]);
    let recovery_key = RecoveryKey::new([3; 32]);
    let source = Source::new(V0_5_0_SCHEMA, &source_key, &recovery_key);
    let lease = acquire_store_lease(&source.descriptor).unwrap();
    source.assert_refused(
        &destination,
        &source.wrap(),
        &recovery_key,
        LeaseUnavailable,
    );
    assert_eq!(source.fence_epoch(), INHERITED_EPOCH);
    drop(lease);

    source
        .working()
        .execute_batch("CREATE TABLE secret_phone_keys_v65 (fixture TEXT)")
        .unwrap();
    source.assert_refused(&destination, &source.wrap(), &recovery_key, MigrationFailed);
    assert_eq!(
        MigrationFailed.to_string(),
        "source working copy could not be migrated"
    );
}

#[test]
fn checks_the_chain_again_before_visiting_the_migrated_copy() {
    let destination = Destination::new(MasterKey::from_bytes([1; 32]));
    let source_key = MasterKey::from_bytes([2; 32]);
    let recovery_key = RecoveryKey::new([3; 32]);
    let source = Source::new(V0_5_0_SCHEMA, &source_key, &recovery_key);
    // Introduce damage only after the first verification, using a fixture-only trigger.
    source
        .working()
        .execute_batch(
            "CREATE TRIGGER break_chain_after_reset AFTER DELETE ON cortexkit_fence \
         BEGIN UPDATE audit_log SET actor = 'tampered-fixture'; END;",
        )
        .unwrap();
    source.assert_refused(
        &destination,
        &source.wrap(),
        &recovery_key,
        RestoreSourceError::AuditChainBroken,
    );
    assert_ne!(source.fence_epoch(), INHERITED_EPOCH);
    assert_eq!(
        read_recorded_schema_version(&source.working()).unwrap(),
        i64::from(newest_migration_version())
    );
}

#[test]
fn source_rereads_use_one_read_only_snapshot_without_quarantining_a_damaged_row() {
    let destination = Destination::new(MasterKey::from_bytes([1; 32]));
    let source_key = MasterKey::from_bytes([2; 32]);
    let recovery_key = RecoveryKey::new([3; 32]);
    let source = Source::new(newest_migration_version(), &source_key, &recovery_key);
    source
        .working()
        .execute(
            "UPDATE credentials SET envelope = x'00' WHERE credential_id = ?1",
            [CREDENTIAL_ID],
        )
        .unwrap();
    destination
        .store
        .with_restore_source(
            &source.descriptor,
            &source.wrap(),
            &recovery_key,
            false,
            |view| {
                assert!(!open_fixture_credential(&view));
                assert_eq!(credential_state(view.conn), "active");
                let writer = source.working();
                // Deliberately bypass the working-copy lease to exercise snapshot isolation.
                writer
                    .execute(
                        "UPDATE credentials SET state = 'retired' WHERE credential_id = ?1",
                        [CREDENTIAL_ID],
                    )
                    .unwrap();
                assert_eq!(credential_state(&writer), "retired");
                assert_eq!(credential_state(view.conn), "active");
                assert_eq!(
                    view.conn
                        .execute("UPDATE credentials SET state = 'corrupt'", [])
                        .unwrap_err()
                        .sqlite_error_code(),
                    Some(rusqlite::ErrorCode::ReadOnly)
                );
            },
        )
        .unwrap();
    assert_eq!(credential_state(&source.working()), "retired");
}

fn credential_state(conn: &Connection) -> String {
    conn.query_row(
        "SELECT state FROM credentials WHERE credential_id = ?1",
        [CREDENTIAL_ID],
        |row| row.get(0),
    )
    .unwrap()
}

fn open_fixture_credential(view: &RestoreSourceSnapshot<'_>) -> bool {
    let (version, envelope): (i64, Vec<u8>) = view
        .conn
        .query_row(
            "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1",
            [CREDENTIAL_ID],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    open_credential_read_only(view.key, CREDENTIAL_ID, version, &envelope).is_ok()
}
