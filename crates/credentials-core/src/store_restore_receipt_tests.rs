use super::*;
use crate::recovery::{
    restore_context::{
        RestoreDocumentDigest, RestoreMachineId, RestoreModulePrefixes, RestorePlanDigest,
        RestoreRunContext, RestoreRunId,
    },
    restore_receipt::{insert, lookup, RestoreReceiptError, RestoreReplay},
    restore_summary::{
        RestoreEntryDetail, RestoreItemType, RestoreOutcome, RestoreSummary, RestoreSummaryBuilder,
    },
};
use rusqlite::{params, Connection};

const RUN: &str = "restore-run-sentinel";
const SOURCE: &str = "source-machine-sentinel";
const TARGET: &str = "target-machine-sentinel";

fn context(
    run: &str,
    plan: u8,
    document: u8,
    source: &str,
    target: &str,
    prefixes: &[(&str, &[&str])],
) -> RestoreRunContext {
    RestoreRunContext::new(
        RestoreRunId::new(run).unwrap(),
        RestorePlanDigest::from_hex(&format!("{plan:02x}").repeat(32)).unwrap(),
        RestoreDocumentDigest::from_hex(&format!("{document:02x}").repeat(32)).unwrap(),
        Some(RestoreMachineId::new(source).unwrap()),
        RestoreMachineId::new(target).unwrap(),
        RestoreModulePrefixes::new(
            prefixes
                .iter()
                .map(|(owner, prefixes)| {
                    (
                        (*owner).into(),
                        prefixes.iter().map(|prefix| (*prefix).into()).collect(),
                    )
                })
                .collect(),
        )
        .unwrap(),
    )
    .unwrap()
}

fn original() -> RestoreRunContext {
    context(
        RUN,
        1,
        2,
        SOURCE,
        TARGET,
        &[("slack", &["slack.", "test-"])],
    )
}

fn non_empty_summary() -> RestoreSummary {
    let mut builder = RestoreSummaryBuilder::default();
    builder
        .record(
            RestoreItemType::ChatKey,
            1,
            RestoreOutcome::Restored,
            None,
            RestoreEntryDetail::ChatNumber(u64::MAX),
        )
        .unwrap();
    builder.finish().unwrap()
}

fn save(store: &EncryptedStore, context: &RestoreRunContext, summary: &RestoreSummary) {
    store
        .fenced_write_or_rollback(|tx| Ok(insert(tx, context, summary)))
        .unwrap()
        .unwrap();
}

#[test]
fn restore_receipt_matches_exact_context_and_refuses_each_changed_binding() {
    let (_root, store) = taxonomy_tests::rig("restore-receipt-binding", 34);
    let original = original();
    let read = |context: &RestoreRunContext| {
        store
            .with_raw_conn(|conn| Ok(lookup(conn, context)))
            .unwrap()
    };
    assert_eq!(read(&original), Ok(None));
    let summary = non_empty_summary();
    save(&store, &original, &summary);
    assert_eq!(read(&original), Ok(Some(RestoreReplay(summary.clone()))));
    let prefixes = [("slack", &["slack.", "test-"][..])];
    for changed in [
        context(RUN, 3, 2, SOURCE, TARGET, &prefixes),
        context(RUN, 1, 4, SOURCE, TARGET, &prefixes),
        context(RUN, 1, 2, "different-source", TARGET, &prefixes),
        context(RUN, 1, 2, SOURCE, "different-target", &prefixes),
        context(RUN, 1, 2, SOURCE, TARGET, &[("slack", &["slack-"])]),
    ] {
        assert_eq!(read(&changed), Err(RestoreReceiptError::BindingMismatch));
        assert_eq!(format!("{:?}", read(&changed)), "Err(BindingMismatch)");
    }
    let equivalent = context(
        RUN,
        1,
        2,
        SOURCE,
        TARGET,
        &[("empty", &[]), ("slack", &["test-", "slack.", "slack."])],
    );
    assert_eq!(read(&equivalent), Ok(Some(RestoreReplay(summary.clone()))));
    let another_run = context("another-restore-run", 1, 2, SOURCE, TARGET, &prefixes);
    assert_eq!(read(&another_run), Ok(None));
    let empty = RestoreSummaryBuilder::default().finish().unwrap();
    save(&store, &another_run, &empty);
    assert_eq!(read(&another_run), Ok(Some(RestoreReplay(empty))));
    assert_eq!(read(&original), Ok(Some(RestoreReplay(summary))));
}

#[test]
fn restore_receipt_refuses_damaged_rows_on_connection_and_in_transaction() {
    let (_root, store) = taxonomy_tests::rig("restore-receipt-damaged", 35);
    let context = original();
    let summary = non_empty_summary();
    save(&store, &context, &summary);
    let select = |conn: &Connection| {
        conn.query_row("SELECT binding, summary FROM restore_receipts", [], |row| {
            Ok((
                row.get::<_, rusqlite::types::Value>(0)?,
                row.get::<_, rusqlite::types::Value>(1)?,
            ))
        })
    };
    let valid = store.with_raw_conn(select).unwrap();
    use rusqlite::types::Value::{Blob, Text};
    let Blob(mut oversized) = valid.1.clone() else {
        panic!("a new receipt summary must be a blob");
    };
    // The v2 header contains 66 fixed-width counts, then omitted and the entry count.
    oversized[537..539].copy_from_slice(&257u16.to_be_bytes());
    for damaged in [
        (Blob(vec![0; 31]), valid.1.clone()),
        (Text("binding-sentinel".into()), valid.1.clone()),
        (valid.0.clone(), Text("summary-sentinel".into())),
        (valid.0.clone(), Blob(vec![0])),
        (valid.0.clone(), Blob(oversized)),
    ] {
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "UPDATE restore_receipts SET binding = ?1, summary = ?2",
                    params![damaged.0, damaged.1],
                )?;
                let error = lookup(conn, &context).unwrap_err();
                assert_eq!(error, RestoreReceiptError::Damaged);
                assert_eq!(
                    format!("{error:?}: {error}"),
                    "Damaged: restore receipt is damaged"
                );
                Ok(())
            })
            .unwrap();
        let refusal = store
            .fenced_write_or_rollback(|tx| Ok(lookup(tx, &context)))
            .unwrap();
        assert_eq!(refusal, Err(RestoreReceiptError::Damaged));
        // Even an accidental second insert cannot replace the existing receipt.
        let duplicate = store
            .fenced_write_or_rollback(|tx| Ok(insert(tx, &context, &summary)))
            .unwrap();
        assert_eq!(duplicate, Err(RestoreReceiptError::Storage));
        assert_eq!(store.with_raw_conn(select).unwrap(), damaged);
    }
    assert_eq!(
        lookup(&Connection::open_in_memory().unwrap(), &context),
        Err(RestoreReceiptError::Storage)
    );
}

#[test]
fn restore_receipt_only_names_modules_the_plan_can_admit() {
    use crate::store::module_secrets::ModuleSecretOwner;
    let (_root, store) = taxonomy_tests::rig("restore-receipt-module", 40);
    let allowed = original();
    let owner = ModuleSecretOwner::new("slack").unwrap();
    let mut builder = RestoreSummaryBuilder::default();
    builder
        .record(
            RestoreItemType::ModuleItem,
            1,
            RestoreOutcome::Restored,
            None,
            RestoreEntryDetail::ModuleId(&owner),
        )
        .unwrap();
    let summary = builder.finish().unwrap();
    let too_long = format!("{}.", "a".repeat(64));
    for rejected in [
        context(RUN, 1, 2, SOURCE, TARGET, &[]),
        context(RUN, 1, 2, SOURCE, TARGET, &[("slack", &[&too_long])]),
    ] {
        assert_eq!(
            store
                .fenced_write_or_rollback(|tx| Ok(insert(tx, &rejected, &summary)))
                .unwrap(),
            Err(RestoreReceiptError::Damaged)
        );
    }
    save(&store, &allowed, &summary);
    store
        .with_raw_conn(|conn| {
            assert_eq!(lookup(conn, &allowed), Ok(Some(RestoreReplay(summary))));
            // Change just the optional module id, preserving the valid receipt binding.
            let mut bytes: Vec<u8> =
                conn.query_row("SELECT summary FROM restore_receipts", [], |row| row.get(0))?;
            let start = bytes.len() - 5;
            assert_eq!(&bytes[start..], b"slack");
            bytes[start..].copy_from_slice(b"other");
            assert_eq!(
                conn.execute("UPDATE restore_receipts SET summary = ?1", [bytes])?,
                1
            );
            assert_eq!(lookup(conn, &allowed), Err(RestoreReceiptError::Damaged));
            Ok(())
        })
        .unwrap();
}

#[test]
fn restore_receipt_insert_requires_one_saved_row() {
    let (_root, store) = taxonomy_tests::rig("restore-receipt-ignored", 41);
    store.with_raw_conn(|conn| conn.execute_batch(
        "CREATE TRIGGER skip_receipt BEFORE INSERT ON restore_receipts BEGIN SELECT RAISE(IGNORE); END;"
    )).unwrap();
    let run = original();
    let summary = non_empty_summary();
    let result = store
        .fenced_write_or_rollback(|tx| Ok(insert(tx, &run, &summary)))
        .unwrap();
    assert_eq!(result, Err(RestoreReceiptError::Storage));
    assert_eq!(
        store.with_raw_conn(|conn| Ok(lookup(conn, &run))).unwrap(),
        Ok(None)
    );
}

#[test]
fn restore_receipt_rolls_back_with_a_late_refusal() {
    let (_root, store) = taxonomy_tests::rig("restore-receipt-rollback", 36);
    let context = original();
    let summary = non_empty_summary();
    let result: Result<(), _> = store
        .fenced_write_or_rollback(|tx| {
            insert(tx, &context, &summary).unwrap();
            assert_eq!(lookup(tx, &context), Ok(Some(RestoreReplay(summary))));
            Ok(Err(RestoreReceiptError::Storage))
        })
        .unwrap();
    assert_eq!(result, Err(RestoreReceiptError::Storage));
    assert_eq!(
        store
            .with_raw_conn(|conn| Ok(lookup(conn, &context)))
            .unwrap(),
        Ok(None)
    );
}

#[test]
fn restore_receipt_migration_adds_only_the_empty_receipt_table_and_primary_key() {
    let (_root, sqlite) = taxonomy_tests::sqlite("restore-receipt-migration", 37);
    migrate_through_for_test(&sqlite, 99).unwrap();
    let before = migration_10_tests::vault_schema_objects(&sqlite);
    migrate_through_for_test(&sqlite, 100).unwrap();
    let mut after = migration_10_tests::vault_schema_objects(&sqlite);
    after.retain(|(_, name, _)| {
        !matches!(
            name.as_str(),
            "restore_receipts" | "sqlite_autoindex_restore_receipts_1"
        )
    });
    assert_eq!(after, before);
    sqlite.with_conn(|conn| {
        assert_eq!(read_schema_version(conn)?, 100);
        let columns = conn.prepare("SELECT name, type, [notnull], pk FROM pragma_table_info('restore_receipts') ORDER BY cid")?
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, i64>(2)?, row.get::<_, i64>(3)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(columns, [
            ("restore_run_id".into(), "TEXT".into(), 1, 1),
            ("binding".into(), "BLOB".into(), 1, 0),
            ("summary".into(), "BLOB".into(), 1, 0),
        ]);
        assert_eq!(conn.query_row("SELECT count(*) FROM restore_receipts", [], |row| row.get::<_, i64>(0))?, 0);
        Ok(())
    }).unwrap();
}

#[test]
fn restore_receipt_only_store_refuses_to_regenerate_a_missing_audit_key() {
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};

    let (root, store) = taxonomy_tests::rig("restore-receipt-audit-key", 38);
    let context = original();
    let summary = RestoreSummaryBuilder::default().finish().unwrap();
    save(&store, &context, &summary);
    store
        .with_raw_conn(|conn| {
            assert_eq!(
                conn.execute(
                    "DELETE FROM vault_secrets WHERE name = ?1",
                    [AUDIT_KEY_SECRET_NAME]
                )?,
                1
            );
            for table in [
                "credentials",
                "audit_log",
                "agent_secrets",
                "module_secrets",
                "vault_secrets",
            ] {
                assert_eq!(
                    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                        .get::<_, i64>(0))?,
                    0
                );
            }
            Ok(())
        })
        .unwrap();
    drop(store);

    let descriptor = StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let reopen = EncryptedStore::open(
        open_sqlite(&descriptor).unwrap(),
        MasterKey::from_bytes([38; 32]),
    );
    assert!(
        matches!(reopen, Err(StoreOpError::CorruptVault(_))),
        "normal reopen must refuse to replace the missing audit key"
    );
    let sqlite = open_sqlite(&descriptor).unwrap();
    sqlite
        .with_conn(|conn| {
            assert_eq!(lookup(conn, &context), Ok(Some(RestoreReplay(summary))));
            assert_eq!(
                conn.query_row("SELECT count(*) FROM vault_secrets", [], |row| row
                    .get::<_, i64>(0))?,
                0
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn restore_receipt_schema_guard_still_allows_an_empty_older_store_to_open() {
    let (_root, sqlite) = taxonomy_tests::sqlite("restore-receipt-older-empty", 39);
    migrate_through_for_test(&sqlite, 99).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([39; 32])).unwrap();
    store
        .with_raw_conn(|conn| {
            assert_eq!(read_schema_version(conn)?, 99);
            assert_eq!(
                conn.query_row(
                    "SELECT count(*) FROM vault_secrets WHERE name = ?1",
                    [AUDIT_KEY_SECRET_NAME],
                    |row| row.get::<_, i64>(0)
                )?,
                1
            );
            Ok(())
        })
        .unwrap();
}
