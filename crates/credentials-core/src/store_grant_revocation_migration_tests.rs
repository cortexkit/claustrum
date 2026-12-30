use std::collections::BTreeSet;

use cingulate_grant::GrantPayload;
use cortexkit_fleet_records::{fingerprint, Cancel, Computers, Record, Revoke};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use rusqlite::{params, types::Value, Connection};

use crate::agent_secret::SecretScope;
use crate::store::{fleet_records, migrate_through_for_test, REMOTE_PERSON_ID_SCHEMA_VERSION};
use crate::test_support::{secret_page, TestTempDir};
use crate::{EncryptedStore, MasterKey};

const FLEET_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FLEET_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const FLEET_C: &str = "cccccccccccccccccccccccccccccccc";
const MACHINE: &str = "11111111111111111111111111111111";
const OTHER_MACHINE: &str = "22222222222222222222222222222222";
const MEMBER: &str = "fed-computer:11111111111111111111111111111111";

fn rig(label: &str) -> (TestTempDir, EncryptedStore) {
    let dir = TestTempDir::new(label);
    let sqlite = open_sqlite(&StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("vault.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    migrate_through_for_test(&sqlite, REMOTE_PERSON_ID_SCHEMA_VERSION).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([61; 32])).unwrap();
    (dir, store)
}

fn rows(conn: &Connection, sql: &str) -> rusqlite::Result<Vec<Vec<Value>>> {
    let mut stmt = conn.prepare(sql)?;
    let count = stmt.column_count();
    let rows = stmt.query_map([], |row| (0..count).map(|i| row.get(i)).collect())?;
    rows.collect()
}

#[test]
fn grant_revocation_migration_keeps_legacy_intent_bytes_rowids_and_queue_behavior() {
    let (_dir, store) = rig("grant-revocation-legacy-intents");
    let id = |n: u64| format!("{n:032x}");
    let mut unsent_record = Vec::new();
    let scope = serde_json::to_string(&[MACHINE]).unwrap();
    store.fenced_write(|tx| {
        tx.execute(
            "INSERT INTO settings (name, value, updated_at_ms)
             VALUES ('fleet.current', ?1, 0), ('federation.self_member', ?2, 0)",
            params![FLEET_A, MEMBER],
        )?;
        // Adopting a fleet checks its stored membership without opening the fleet key.
        tx.execute(
            "INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms)
             VALUES (?1, 1, x'00', ?2, json_array(?2), 'current', 1)",
            params![FLEET_B, MEMBER],
        )?;
        for (rowid, fleet, state, machine, key, pair) in [
            (7, FLEET_A, "unbuilt", None, None, 1),
            (13, FLEET_C, "unbuilt", None, None, 2),
            (17, FLEET_A, "unsent", Some(MACHINE), Some("row"), 3),
            (33, FLEET_A, "accepted", Some(MACHINE), Some("row"), 4),
            (51, FLEET_A, "signed", Some(MACHINE), Some("row"), 5),
            (56, FLEET_A, "refused", Some(MACHINE), Some("row"), 6),
            (71, FLEET_A, "refused", Some(MACHINE), Some("row"), 7),
            (89, FLEET_A, "unsent", Some(MACHINE), Some("row"), 7),
        ] {
            let record = machine.map(|machine| {
                Record::Revoke(Revoke {
                    id: id(rowid),
                    fleet_id: fleet.into(),
                    issuer: "claustrum".into(),
                    computers: Computers::Listed(vec![machine.into()]),
                    issued_at_ms: rowid + 1,
                    cancels: vec![Cancel::Grant {
                        grant_id: id(pair),
                        row_key: key.map(str::to_owned),
                        action_id: None,
                    }],
                })
                .canonical_bytes()
                .unwrap()
            });
            if rowid == 17 {
                unsent_record = record.clone().unwrap();
            }
            let digest = record.as_deref().map(fingerprint);
            tx.execute(
                "INSERT INTO fleet_local_revoke_intents
                   (rowid, record_id, grant_id, row_key, fleet_id, machine_id, issued_at_ms, state,
                    record, record_digest) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    rowid as i64,
                    id(rowid),
                    id(pair),
                    key,
                    fleet,
                    machine,
                    rowid as i64 + 1,
                    state,
                    record,
                    digest,
                ],
            )?;
        }
        tx.execute("INSERT INTO fleet_local_removals VALUES (?1, 'row')", [id(3)])?;
        fleet_records::pause_adopted_fleet(tx, FLEET_C, FLEET_A)
    })
    .unwrap();

    let snapshot = || {
        store
            .with_raw_conn(|conn| {
                rows(
                    conn,
                    "SELECT rowid, record_id, grant_id, row_key, fleet_id, machine_id,
                            issued_at_ms, state, record, record_digest
                     FROM fleet_local_revoke_intents ORDER BY rowid",
                )
            })
            .unwrap()
    };
    let original = snapshot();
    assert_eq!(original[0][3], Value::Null);
    assert_eq!(original[1][7], Value::Text("refused".into()));
    assert_eq!(&original[1][8..], &[Value::Null, Value::Null]);

    EncryptedStore::migrate(&store.store).unwrap();
    EncryptedStore::migrate(&store.store).unwrap();
    assert_eq!(snapshot(), original);
    store
        .with_raw_conn(|conn| {
            let migrated = rows(
                conn,
                "SELECT kind, computers, accepted_record_digest, refusal_cause
                 FROM fleet_local_revoke_intents ORDER BY rowid",
            )?;
            for (i, row) in migrated.iter().enumerate() {
                let expected_scope = if i < 2 {
                    Value::Null
                } else {
                    Value::Text(scope.clone())
                };
                assert_eq!(
                    row,
                    &[
                        Value::Text("local".into()),
                        expected_scope,
                        Value::Null,
                        Value::Null
                    ]
                );
            }
            Ok(())
        })
        .unwrap();

    let next = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    assert_eq!(next.record_id, id(17));
    assert_eq!(next.record, unsent_record);
    store
        .with_fleet_record_transaction(|tx| {
            assert!(tx.matches_signable_local_revoke(&id(17), &unsent_record)?);
            assert!(!tx.matches_signable_local_revoke(&id(13), &[])?);
            tx.complete_local_revoke(&id(17), &unsent_record)
        })
        .unwrap();
    assert_eq!(snapshot()[2][7], Value::Text("signed".into()));
    assert!(store
        .with_raw_conn(|conn| rows(conn, "SELECT * FROM fleet_local_removals"))
        .unwrap()
        .is_empty());

    assert!(store.fleet_adopt(FLEET_B).unwrap().adopted);
    assert_eq!(store.fleet_current_id().unwrap(), FLEET_B);
    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    assert!(store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());
    assert_eq!(snapshot()[0][7], Value::Text("refused".into()));
    assert_eq!(snapshot()[1], original[1]);
}

fn input(id: &str, name: &str) -> cingulate_grant::GrantInput {
    secret_page::agent_grant_input(
        id,
        OTHER_MACHINE,
        name,
        &SecretScope::ApiKey {
            host: "example.test".into(),
            path_prefix: None,
            location: "authorization_bearer".into(),
        },
        "agent-fixture",
        false,
        None,
    )
}

#[test]
fn grant_revocation_migration_seeds_exact_verified_rows_and_recovery_retains_bindings() {
    let (_dir, store) = rig("grant-revocation-first-verified");
    let shared = format!("{:032x}", 1);
    let accepted_only = format!("{:032x}", 2);
    let row = |id, name| {
        GrantPayload::encode(input(id, name), 10).unwrap().rows()[0]
            .row_key()
            .to_owned()
    };
    let shared_row = row(&shared, "shared");
    let different_row = row(&shared, "different");
    let accepted_row = row(&accepted_only, "accepted");
    assert_ne!(shared_row, different_row);

    // Neither lexicographic fleet order nor acceptance time is the seed order.
    secret_page::accept_secret_grant(
        &store,
        FLEET_A,
        input(&shared, "shared"),
        2,
        "fixture-incarnation",
    );
    secret_page::keep_inert_copy(&store, FLEET_C, input(&shared, "different"), 7);
    secret_page::keep_inert_copy(&store, FLEET_B, input(&shared, "shared"), 10);
    secret_page::keep_inert_copy(&store, FLEET_A, input(&shared, "shared"), 3);
    secret_page::accept_secret_grant(
        &store,
        FLEET_C,
        input(&accepted_only, "accepted"),
        4,
        "fixture-incarnation",
    );

    EncryptedStore::migrate(&store.store).unwrap();
    let mapping = || {
        store
            .with_raw_conn(|conn| {
                let mut stmt =
                    conn.prepare("SELECT grant_id, row_key, fleet_id FROM first_verified_fleet")?;
                let bindings = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                bindings.collect::<rusqlite::Result<BTreeSet<(String, String, String)>>>()
            })
            .unwrap()
    };
    let expected = [
        (shared.clone(), shared_row.clone(), FLEET_B.into()),
        (shared.clone(), different_row, FLEET_C.into()),
        (accepted_only, accepted_row, FLEET_C.into()),
    ]
    .into();
    assert_eq!(mapping(), expected);

    store.fenced_write(|tx| {
        tx.execute(
            "INSERT INTO grant_revoke_applications
               (account, revoke_id, target_module, target_grant_id, requested_at_ms, reviewed_fleet_id,
                reviewed_grant_id, reviewed_row_key, bound_fleet_id, outcome, applied_at_ms,
                suppression, suppression_fleet_id)
             VALUES ('box_fixture','review','claustrum','fleet:fixture',12,?1,?2,?3,?1,'not_found',13,1,?1)",
            params![FLEET_B, shared, shared_row],
        )?;
        tx.execute(
            "INSERT INTO grant_revoke_confirmations
             VALUES ('box_fixture','review',1,'publication',x'0102')",
            [],
        )?;
        tx.execute(
            "INSERT INTO grant_revoke_narrowed_pairs VALUES ('box_fixture','review',?1,?2,?3)",
            params![FLEET_B, shared, shared_row],
        )?;
        Ok(())
    })
    .unwrap();
    let retained = || {
        store
            .with_raw_conn(|conn| {
                [
                    "grant_revoke_applications",
                    "grant_revoke_confirmations",
                    "grant_revoke_narrowed_pairs",
                ]
                .into_iter()
                .map(|table| rows(conn, &format!("SELECT * FROM {table}")))
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
    };
    let evidence = retained();
    assert!(evidence.iter().all(|table| table.len() == 1));
    store
        .fenced_write(|tx| fleet_records::discard_for_recovery(tx, 20))
        .unwrap();
    EncryptedStore::migrate(&store.store).unwrap();
    assert!(store
        .with_raw_conn(|conn| rows(conn, "SELECT * FROM fleet_accepted_grants"))
        .unwrap()
        .is_empty());
    assert_eq!(mapping(), expected);
    assert_eq!(retained(), evidence);
}

#[test]
fn grant_revocation_migration_rolls_back_schema_and_seed_on_bad_stored_payload() {
    let (_dir, store) = rig("grant-revocation-rollback");
    let id = format!("{:032x}", 3);
    secret_page::keep_inert_copy(&store, FLEET_A, input(&id, "one"), 7);
    secret_page::keep_inert_copy(&store, FLEET_B, input(&id, "two"), 8);
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE fleet_secret_inert_copies SET payload = x'00' WHERE fleet_id = ?1",
                [FLEET_B],
            )
        })
        .unwrap();
    assert!(EncryptedStore::migrate(&store.store).is_err());
    store
        .with_raw_conn(|conn| {
            assert_eq!(
                super::read_schema_version(conn)?,
                super::GRANT_REVOCATION_SCHEMA_VERSION - 1
            );
            assert!(rows(
                conn,
                "SELECT name FROM sqlite_schema
                 WHERE name IN ('first_verified_fleet', 'grant_revoke_applications')",
            )?
            .is_empty());
            assert!(rows(
                conn,
                "SELECT name FROM pragma_table_info('read_grants') WHERE name = 'provenance'",
            )?
            .is_empty());
            assert_eq!(
                rows(
                    conn,
                    "SELECT name FROM sqlite_schema
                     WHERE name = 'fleet_local_revoke_intents_open_pair'",
                )?
                .len(),
                1
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn grant_revocation_migration_pins_columns_and_queue_uniqueness() {
    let (_dir, store) = rig("grant-revocation-schema");
    EncryptedStore::migrate(&store.store).unwrap();
    store
        .with_raw_conn(|conn| {
            for (table, expected) in [
                (
                    "grant_revoke_applications",
                    "account revoke_id target_module target_grant_id requested_at_ms
                     reported_granted_at_ms reviewed_fleet_id reviewed_grant_id reviewed_row_key
                     device_checked bound_fleet_id computers outcome applied_at_ms intent_record_id
                     intent_fleet_id intent_issued_at_ms suppression suppression_fleet_id
                     fleet_error recovery_finalized",
                ),
                (
                    "grant_revoke_confirmations",
                    "account revoke_id generation publish_id confirmation",
                ),
                (
                    "grant_revoke_narrowed_pairs",
                    "account revoke_id fleet_id grant_id row_key",
                ),
                ("first_verified_fleet", "grant_id row_key fleet_id"),
                (
                    "fleet_local_revoke_intents",
                    "record_id grant_id row_key fleet_id machine_id issued_at_ms state record
                     record_digest kind computers accepted_record_digest refusal_cause
                      action_id more_grants refused latest_offer_result signed_container_hash",
                ),
            ] {
                let mut query =
                    conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
                let actual = query
                    .query_map([table], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                assert_eq!(
                    actual,
                    expected.split_whitespace().collect::<Vec<_>>(),
                    "{table}"
                );
                assert!(rows(conn, &format!("SELECT * FROM {table}"))?.is_empty());
            }
            for table in [
                "read_grants",
                "secret_grants",
                "secret_flow_grants",
                "flow_entry_grants",
                "fleet_accepted_grants",
                "retired_secret_grants",
                "retired_secret_flow_grants",
                "retired_flow_entry_grants",
            ] {
                let actual = conn.query_row(
                    "SELECT type, [notnull], dflt_value
                     FROM pragma_table_info(?1) WHERE name = 'provenance'",
                    [table],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, bool>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    },
                )?;
                assert_eq!(
                    actual,
                    ("TEXT".into(), true, "'legacy_unproved'".into()),
                    "{table}"
                );
            }
            Ok(())
        })
        .unwrap();

    store.fenced_write(|tx| {
        let queue = |id, fleet, kind, row: Option<&str>, state| {
            tx.execute(
                "INSERT INTO fleet_local_revoke_intents
                   (record_id, grant_id, row_key, fleet_id, machine_id, issued_at_ms, state,
                    record, record_digest, kind, computers)
                 VALUES (?1, 'grant', ?2, ?3, ?4, 1, ?5, x'01', 'digest', ?6, json_array(?4))",
                params![id, row, fleet, MACHINE, state, kind],
            )
        };
        let unique = |result| {
            assert!(matches!(result, Err(rusqlite::Error::SqliteFailure(error, _))
                if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE));
        };
        queue("local", FLEET_A, "local", Some("row"), "signed")?;
        unique(queue("local-duplicate", FLEET_B, "local", Some("row"), "unsent"));
        queue("review-A", FLEET_A, "reviewed", Some("row"), "unsent")?;
        queue("review-B", FLEET_B, "reviewed", Some("row"), "unsent")?;
        unique(queue("review-A-duplicate", FLEET_A, "reviewed", Some("row"), "unsent"));
        queue("review-refused", FLEET_A, "reviewed", Some("row"), "refused")?;
        queue("local-whole", FLEET_A, "local", None, "signed")?;
        queue("review-whole", FLEET_A, "reviewed", None, "unsent")?;
        unique(queue("duplicate-whole", FLEET_A, "reviewed", None, "accepted"));

        tx.execute_batch(
            "INSERT INTO grant_revoke_applications
               (account, revoke_id, target_module, target_grant_id, requested_at_ms)
             VALUES ('box_first','same','claustrum','target',1), ('box_second','same','claustrum','target',1);
             INSERT INTO grant_revoke_confirmations VALUES ('box_first','same',1,'publication',x'01');
             INSERT INTO grant_revoke_confirmations VALUES ('box_first','same',2,'next-publication',x'02');",
        )?;
        unique(tx.execute(
            "INSERT INTO grant_revoke_confirmations
             VALUES ('box_second','same',1,'publication',x'01')",
            [],
        ));
        Ok(())
    })
    .unwrap();
}

/// A grant made at the command line before the update must not wait for the bus at every
/// start. One whose newest audit row doesn't prove that keeps an unknown origin.
#[test]
fn grant_revocation_migration_marks_only_grants_whose_newest_audit_row_proves_an_operator() {
    use crate::audit::AuditOp;
    use crate::store::{AuditCtx, GrantOperation, SelectorKind};

    let (_dir, store) = rig("grant-revocation-operator-rows");
    let make = |module: &str, actor: &str| {
        store
            .create_pre_provenance_grant_for_test(
                "reserved",
                module,
                SelectorKind::Category,
                "llm-provider",
                GrantOperation::Read,
                AuditCtx::route_admin(AuditOp::GrantCreate, actor),
            )
            .unwrap();
    };
    let sql = |statement: &str, module: &str| {
        store
            .fenced_write(|tx| tx.execute(statement, [module]))
            .unwrap()
    };
    const COPY: &str = "INSERT INTO read_grants VALUES
        ('reserved', ?1, 'category', 'llm-provider', 'read', (SELECT max(ts_ms) FROM audit_log))";
    make("daemon-cli", "route-admin");
    make("offline-cli", "offline-cli");
    make("card", "operator_app:alfonso-desktop");
    make("other-actor", "route-admin/approver:someone");
    // The audit row is from another time, so it belongs to another grant.
    make("other-time", "route-admin");
    make("same-time", "route-admin");
    for (module, skew) in [("other-time", 60_001), ("same-time", 60_000)] {
        let moved = format!(
            "UPDATE read_grants SET created_at_ms = {skew} + (SELECT ts_ms FROM audit_log
             WHERE credential_id LIKE '%:' || ?1 || ':%') WHERE principal_id = ?1"
        );
        assert_eq!(sql(&moved, module), 1);
    }
    // The newest row removes the permission; the one in the table has no row of its own.
    make("removed", "route-admin");
    store
        .revoke_read_grant_audited(
            "reserved",
            "removed",
            SelectorKind::Category,
            "llm-provider",
            GrantOperation::Read,
            AuditCtx::route_admin(AuditOp::GrantRevoke, "route-admin"),
        )
        .unwrap();
    assert_eq!(sql(COPY, "removed"), 1);
    assert_eq!(sql(COPY, "no-audit"), 1);

    EncryptedStore::migrate(&store.store).unwrap();
    let origins = store
        .with_raw_conn(|conn| {
            let mut stmt =
                conn.prepare("SELECT principal_id, provenance FROM read_grants ORDER BY 1")?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect::<rusqlite::Result<Vec<(String, String)>>>()
        })
        .unwrap();
    let expected = [
        ("card", "legacy_unproved"),
        ("daemon-cli", "operator"),
        ("no-audit", "legacy_unproved"),
        ("offline-cli", "operator"),
        ("other-actor", "legacy_unproved"),
        ("other-time", "legacy_unproved"),
        ("removed", "legacy_unproved"),
        ("same-time", "operator"),
    ]
    .map(|(module, origin)| (module.to_owned(), origin.to_owned()));
    assert_eq!(origins, expected);
}
