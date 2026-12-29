use super::*;
use crate::{store, CredentialKind, MasterKey, VaultRecord};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use serde_json::json;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BOX: &str = "vault-box";

fn open(descriptor: &StorageDescriptor) -> EncryptedStore {
    EncryptedStore::open_for_recovery(
        crate::test_support::open_ready_sqlite(descriptor).unwrap(),
        MasterKey::from_bytes([61; 32]),
    )
    .unwrap()
}

fn fixture(label: &str) -> (crate::test_support::TestTempDir, StorageDescriptor) {
    let dir = crate::test_support::TestTempDir::new(label);
    let descriptor = StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    (dir, descriptor)
}

fn rig(
    label: &str,
) -> (
    crate::test_support::TestTempDir,
    StorageDescriptor,
    EncryptedStore,
) {
    let (dir, descriptor) = fixture(label);
    let db = crate::test_support::open_ready_sqlite(&descriptor).unwrap();
    let key = MasterKey::from_bytes([61; 32]);
    EncryptedStore::migrate_with_key(&db, &key).unwrap();
    let store = EncryptedStore::open(db, key).unwrap();
    store.fleet_name_current(A).unwrap();
    (dir, descriptor, store)
}

fn book(fields: Value) -> GuardBook {
    let mut value = json!({"box_id": BOX, "devices": [], "computers": []});
    value
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    GuardBook::decode(&value, BOX).expect("valid synthetic book")
}

fn submit(vault: &EncryptedStore, fields: Value) -> BookTransition {
    vault
        .submit_fleet_guard_book(&book(fields), || Ok(()))
        .unwrap()
}

// Test the eligibility predicate by seeding the row a qualifying catch-up answer stores.
fn caught(vault: &EncryptedStore, fleet: &str, membership: Option<&str>) {
    vault.fenced_write(|tx| {
        tx.execute(
            "INSERT OR IGNORE INTO fleet_guard_state (singleton, mark_number) VALUES (1, randomblob(32))",
            [],
        )?;
        tx.execute(
            "INSERT INTO fleet_paused_fleets (fleet_id, paused, last_through, membership, mark_number)
             SELECT ?1, 0, '10', ?2, mark_number FROM fleet_guard_state WHERE singleton = 1
             ON CONFLICT(fleet_id) DO UPDATE SET paused = 0, last_through = '10',
               membership = excluded.membership, mark_number = excluded.mark_number, invalidation_cause = NULL",
            params![fleet, membership],
        )?;
        Ok(())
    }).unwrap();
}

fn allowed(vault: &EncryptedStore, fleet: &str) -> bool {
    vault
        .store
        .with_conn(|conn| vault.shared_fleet_allowed_in(&conn.unchecked_transaction()?, fleet))
        .unwrap()
}

fn former_list(vault: &EncryptedStore, fleet: &str) -> bool {
    vault
        .store
        .with_conn(|conn| vault.former_fleet_list_allowed_in(&conn.unchecked_transaction()?, fleet))
        .unwrap()
}

fn cause(vault: &EncryptedStore, fleet: &str) -> Option<String> {
    vault
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT invalidation_cause FROM fleet_paused_fleets WHERE fleet_id = ?1",
                [fleet],
                |r| r.get(0),
            )
            .optional()
            .map(Option::flatten)
        })
        .unwrap()
}

fn mark(vault: &EncryptedStore) -> Vec<u8> {
    vault
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT mark_number FROM fleet_guard_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
        })
        .unwrap()
}

fn standing(vault: &EncryptedStore) -> Option<StandingHold> {
    vault.store.with_conn(StandingHold::read).unwrap()
}

fn seed_question(vault: &EncryptedStore) {
    vault
        .fenced_write(|tx| {
            tx.execute_batch(
                "INSERT INTO fleet_guard_question VALUES (1, 'ask', 'fleet', 'M');
         INSERT INTO settings (name, value, updated_at_ms)
            VALUES ('fleet.caught_up_kept_back', '{}', 0);",
            )
        })
        .unwrap();
}

fn question_counts(vault: &EncryptedStore) -> (i64, i64) {
    vault
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT (SELECT count(*) FROM fleet_guard_question),
                (SELECT count(*) FROM settings WHERE name = 'fleet.caught_up_kept_back')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap()
}

#[test]
fn decodes_absent_null_and_named_fleet_without_interpreting_key_rows() {
    assert_eq!(book(json!({})).fleet(), &BookFleet::Absent);
    assert_eq!(
        book(json!({"fleet_id": null, "hold": null})).fleet(),
        &BookFleet::Null
    );
    let value = json!({"box_id": BOX, "fleet_id": A, "devices": [43], "computers": [{}],
        "hold": "hold", "membership": "M"});
    let decoded = GuardBook::decode(&value, BOX).unwrap();
    assert_eq!(decoded.fleet().named(), Some(A));
    assert_eq!(decoded.hold(), Some("hold"));
    assert_eq!(decoded.membership(), Some("M"));

    assert!(GuardBook::decode(&json!([]), BOX).is_none());
    for (field, invalid_values) in [
        ("fleet_id", vec![json!(""), json!(6)]),
        (
            "hold",
            vec![json!(""), json!([]), json!("é".repeat(32) + "x")],
        ),
        ("membership", vec![json!(""), json!(false), Value::Null]),
        ("box_id", vec![json!("another-box"), json!(1), Value::Null]),
        ("devices", vec![json!({}), Value::Null]),
        ("computers", vec![json!({}), Value::Null]),
    ] {
        for invalid in invalid_values {
            let mut unreadable = value.clone();
            unreadable[field] = invalid;
            assert!(
                GuardBook::decode(&unreadable, BOX).is_none(),
                "{field}: {unreadable}"
            );
        }
    }
    for missing in ["box_id", "devices", "computers"] {
        let mut unreadable = value.clone();
        unreadable.as_object_mut().unwrap().remove(missing);
        assert!(
            GuardBook::decode(&unreadable, BOX).is_none(),
            "missing {missing}"
        );
    }
}

#[test]
fn guard_book_hold_accepts_64_bytes_and_refuses_65() {
    let token = "é".repeat(32);
    assert_eq!(book(json!({"hold": token})).hold().unwrap(), token);
    let book = json!({"box_id": BOX, "devices": [], "computers": [], "hold": token + "x"});
    assert!(GuardBook::decode(&book, BOX).is_none());
}

#[test]
fn startup_watch_refusal_and_missing_catch_up_do_not_authorize() {
    let (_dir, _, vault) = rig("guard-startup");
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    assert!(!allowed(&vault, A), "a book is not catch-up");
    caught(&vault, A, Some("M"));
    assert!(allowed(&vault, A));
    let epoch = vault.fleet_guard_question_epoch();
    vault.fleet_guard_watch_ended(false);
    assert!(allowed(&vault, A));
    assert_ne!(vault.fleet_guard_question_epoch(), epoch);
    vault.fleet_guard_watch_ended(true);
    submit(&vault, json!({"membership": "M"}));
    assert!(!allowed(&vault, A));
    assert_eq!(
        submit(&vault, json!({"fleet_id": A, "membership": "M"})),
        BookTransition::Unchanged
    );
    assert!(allowed(&vault, A));
    assert!(!allowed(&vault, B));
    vault
        .fenced_write(|tx| {
            tx.execute("DELETE FROM fleet_paused_fleets WHERE fleet_id = ?1", [A])?;
            Ok(())
        })
        .unwrap();
    assert!(!allowed(&vault, A), "the open gate needs a durable row");
}

#[test]
fn absent_fleet_hold_survives_restart_and_a_second_current_fleet() {
    let (_dir, descriptor, vault) = rig("guard-held-restart");
    caught(&vault, A, Some("M"));
    assert!(!allowed(&vault, A));
    submit(&vault, json!({"hold": "before-membership"}));
    assert_eq!(
        standing(&vault),
        Some(StandingHold {
            id: "before-membership".into(),
            fleet: None
        })
    );
    assert_eq!(submit(&vault, json!({})), BookTransition::Unchanged);
    drop(vault);

    let vault = open(&descriptor);
    submit(
        &vault,
        json!({"fleet_id": A, "hold": "before-membership", "membership": "M"}),
    );
    assert!(!allowed(&vault, A));
    assert!(!former_list(&vault, A));
    assert_eq!(standing(&vault).unwrap().fleet.as_deref(), Some(A));
    // Use the adoption transaction's pause and current-fleet write with a synthetic fleet.
    vault
        .fenced_write(|tx| {
            store::fleet_records::pause_adopted_fleet(tx, A, B)?;
            tx.execute(
                "UPDATE settings SET value = ?1 WHERE name = ?2",
                [B, CURRENT_FLEET_SETTING],
            )?;
            Ok(())
        })
        .unwrap();
    vault.fleet_guard_gate.fleet_changed(B);
    submit(
        &vault,
        json!({"fleet_id": B, "hold": "second", "membership": "X"}),
    );
    assert!(!allowed(&vault, A));
    assert!(!allowed(&vault, B));
    assert_eq!(standing(&vault).unwrap().fleet.as_deref(), Some(B));
    submit(
        &vault,
        json!({"fleet_id": B, "hold": null, "membership": "Y"}),
    );
    assert_eq!(standing(&vault), None);
    assert!(!allowed(&vault, B), "release is not catch-up");
    caught(&vault, B, Some("Y"));
    assert!(allowed(&vault, B));
}

#[test]
fn null_and_foreign_books_invalidate_across_restart_without_erasing_the_former_list() {
    for (label, other) in [("guard-null", Value::Null), ("guard-foreign", json!(B))] {
        let (_dir, descriptor, vault) = rig(label);
        caught(&vault, A, Some("M"));
        assert_eq!(
            submit(&vault, json!({"fleet_id": A, "membership": "M"})),
            BookTransition::Unchanged
        );
        assert!(allowed(&vault, A));
        submit(&vault, json!({"fleet_id": other, "membership": "ignored"}));
        assert_eq!(vault.fleet_current_id().unwrap(), A);
        assert!(!allowed(&vault, A));
        assert!(!allowed(&vault, B));
        assert!(former_list(&vault, A));
        assert_eq!(cause(&vault, A).as_deref(), Some("book_fleet"));
        assert_eq!(
            submit(&vault, json!({"membership": "foreign-token"})),
            BookTransition::Unchanged
        );
        drop(vault);

        let vault = open(&descriptor);
        submit(&vault, json!({"fleet_id": A, "membership": "M"}));
        assert!(!allowed(&vault, A));
        assert!(former_list(&vault, A));
        caught(&vault, A, Some("M"));
        assert!(allowed(&vault, A));
        submit(&vault, json!({"membership": "N"}));
        submit(&vault, json!({"fleet_id": null}));
        assert_eq!(cause(&vault, A).as_deref(), Some("membership"));
        assert!(!former_list(&vault, A));
    }
}

#[test]
fn membership_change_without_a_fleet_retires_once_and_tokenless_catch_up_does_not_survive_restart()
{
    let (_dir, descriptor, vault) = rig("guard-membership");
    caught(&vault, A, Some("M"));
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    seed_question(&vault);
    let epoch = vault.fleet_guard_question_epoch();
    assert_eq!(
        submit(&vault, json!({"membership": "N"})),
        BookTransition::Published
    );
    let next = vault.fleet_guard_question_epoch();
    assert_ne!(next, epoch);
    assert_eq!(question_counts(&vault), (0, 0));
    assert!(!allowed(&vault, A));

    seed_question(&vault);
    let number = mark(&vault);
    assert_eq!(
        submit(&vault, json!({"fleet_id": A, "membership": "N"})),
        BookTransition::Unchanged
    );
    assert_eq!(mark(&vault), number);
    assert_eq!(question_counts(&vault), (1, 1));
    assert_eq!(vault.fleet_guard_question_epoch(), next);
    caught(&vault, A, Some("N"));
    assert!(allowed(&vault, A));

    assert_eq!(
        submit(&vault, json!({"fleet_id": A})),
        BookTransition::Published
    );
    assert!(!allowed(&vault, A));
    assert_eq!(
        submit(&vault, json!({"fleet_id": A})),
        BookTransition::Unchanged
    );
    caught(&vault, A, None);
    vault.fleet_guard_watch_ended(false);
    assert_eq!(
        submit(&vault, json!({"fleet_id": A})),
        BookTransition::Unchanged
    );
    assert!(allowed(&vault, A));
    assert_eq!(
        submit(&vault, json!({"fleet_id": A, "membership": "P"})),
        BookTransition::Published
    );
    assert!(!allowed(&vault, A));
    submit(&vault, json!({"fleet_id": A}));
    caught(&vault, A, None);
    drop(vault);

    let vault = open(&descriptor);
    assert_eq!(
        submit(&vault, json!({"fleet_id": A})),
        BookTransition::Published
    );
    assert!(!allowed(&vault, A));
}

#[test]
fn unpublished_hold_cannot_be_skipped_and_retry_does_not_rewrite_it() {
    let (_dir, descriptor, vault) = rig("guard-hold-fence");
    caught(&vault, A, Some("M"));
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    assert!(allowed(&vault, A));
    seed_question(&vault);
    let old_number = mark(&vault);
    let hold = book(json!({"fleet_id": A, "membership": "N", "hold": "H"}));
    let release = book(json!({"fleet_id": A, "membership": "P"}));
    let block_writer = |sql| {
        vault
            .store
            .with_conn(|conn| conn.execute_batch(sql))
            .unwrap();
    };
    block_writer(
        "CREATE TEMP TRIGGER fail_guard BEFORE UPDATE ON fleet_guard_state
                  BEGIN SELECT RAISE(ABORT, 'guard test writer failure'); END",
    );
    assert!(matches!(
        vault.submit_fleet_guard_book(&hold, || panic!("writer failed")),
        Err(GuardTransitionError::Store(_))
    ));
    assert_eq!(mark(&vault), old_number);
    assert_eq!(question_counts(&vault), (1, 1));
    assert_eq!(standing(&vault), None);
    assert_eq!(vault.fleet_guard_question_epoch(), None);
    assert!(
        !allowed(&vault, A),
        "the live fence precedes the failed writer"
    );
    assert!(matches!(
        vault.submit_fleet_guard_book(&release, || panic!("hold is pending")),
        Err(GuardTransitionError::StillPending)
    ));

    let local = VaultRecord::new_static(CredentialKind::ApiKey, "local", b"fixture".to_vec(), None);
    vault.create("apikey:local", &local).unwrap();
    assert_eq!(
        vault.get("apikey:local").unwrap().payload.expose(),
        b"fixture"
    );
    assert!(vault
        .with_fleet_record_transaction(|tx| {
            tx.queue_durable_local_revoke(A, B, ("row", None), true, A, 1)
        })
        .unwrap());

    block_writer("DROP TRIGGER fail_guard");
    assert!(matches!(
        vault.retry_fleet_guard_transition(|| {
            assert_eq!(
                standing(&vault).unwrap().id,
                "H",
                "commit precedes publication"
            );
            Err(StoreOpError::Store("mark test failure".into()))
        }),
        Err(GuardTransitionError::Publish(_))
    ));
    let hold_number = mark(&vault);
    assert_ne!(hold_number, old_number);
    assert_eq!(question_counts(&vault), (0, 0));
    vault.fleet_guard_watch_ended(false);
    assert!(matches!(
        vault.submit_fleet_guard_book(&release, || panic!("hold mark is pending")),
        Err(GuardTransitionError::StillPending)
    ));
    assert_eq!(
        vault
            .retry_fleet_guard_transition(|| {
                assert_eq!(mark(&vault), hold_number);
                assert!(!allowed(&vault, A));
                Ok(())
            })
            .unwrap(),
        Some(BookTransition::Published)
    );
    assert!(vault
        .retry_fleet_guard_transition(|| panic!("no transition"))
        .unwrap()
        .is_none());
    drop(vault);

    let vault = open(&descriptor);
    assert_eq!(standing(&vault).unwrap().id, "H");
    assert!(!allowed(&vault, A));
    assert_eq!(
        vault.submit_fleet_guard_book(&release, || Ok(())).unwrap(),
        BookTransition::Published
    );
    assert_eq!(standing(&vault), None);
    assert!(!allowed(&vault, A));
}

#[test]
fn restart_is_closed_with_an_unwritten_or_unpublished_transition() {
    for (label, commit) in [
        ("guard-crash-before-write", false),
        ("guard-crash-before-mark", true),
    ] {
        let (_dir, descriptor, vault) = rig(label);
        caught(&vault, A, Some("M"));
        submit(&vault, json!({"fleet_id": A, "membership": "M"}));
        assert!(allowed(&vault, A));
        if !commit {
            vault
                .store
                .with_conn(|conn| {
                    conn.execute_batch(
                        "CREATE TEMP TRIGGER fail_guard BEFORE UPDATE ON fleet_guard_state
                 BEGIN SELECT RAISE(ABORT, 'guard test writer failure'); END",
                    )
                })
                .unwrap();
        }
        let result = vault.submit_fleet_guard_book(
            &book(json!({"fleet_id": A, "membership": "N", "hold": "H"})),
            || Err(StoreOpError::Store("mark test failure".into())),
        );
        assert!(matches!(
            (commit, result),
            (true, Err(GuardTransitionError::Publish(_)))
                | (false, Err(GuardTransitionError::Store(_)))
        ));
        drop(vault);

        let vault = open(&descriptor);
        assert!(!allowed(&vault, A));
        assert_eq!(standing(&vault).is_some(), commit);
        submit(
            &vault,
            json!({"fleet_id": A, "membership": "N", "hold": "H"}),
        );
        assert_eq!(standing(&vault).unwrap().id, "H");
        assert!(!allowed(&vault, A));
    }
}

#[tokio::test]
async fn reader_of_the_old_rows_checks_the_live_fence_in_its_transaction() {
    use std::sync::Arc;
    use tokio::sync::oneshot;

    let (_dir, _, vault) = rig("guard-live-fence-reader");
    let vault = Arc::new(vault);
    caught(&vault, A, Some("M"));
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    let mut writes = vault.subscribe_writes();
    let (reader_started_tx, reader_started_rx) = oneshot::channel();
    let (fenced_tx, fenced_rx) = oneshot::channel();
    let reader = tokio::task::spawn_blocking({
        let vault = Arc::clone(&vault);
        move || {
            vault
                .store
                .with_conn(|conn| {
                    let tx = conn.unchecked_transaction()?;
                    assert!(vault.shared_fleet_allowed_in(&tx, A)?);
                    reader_started_tx.send(()).unwrap();
                    fenced_rx.blocking_recv().unwrap();
                    assert!(!vault.shared_fleet_allowed_in(&tx, A)?);
                    Ok(())
                })
                .unwrap()
        }
    });
    reader_started_rx.await.unwrap();
    let (publish_tx, publish_rx) = oneshot::channel();
    let writer = tokio::task::spawn_blocking({
        let vault = Arc::clone(&vault);
        move || {
            vault
                .submit_fleet_guard_book(&book(json!({"fleet_id": A, "membership": "N"})), || {
                    publish_rx.blocking_recv().unwrap();
                    Ok(())
                })
                .unwrap()
        }
    });
    writes.changed().await.unwrap();
    fenced_tx.send(()).unwrap();
    let read = reader.await;
    publish_tx.send(()).unwrap();
    read.unwrap();
    assert_eq!(writer.await.unwrap(), BookTransition::Published);
    assert!(!allowed(&vault, A));
}

#[test]
fn recovery_invalidates_every_fleet_and_keeps_hold_and_retained_return() {
    let (_dir, _, vault) = rig("guard-recover");
    caught(&vault, A, Some("M"));
    caught(&vault, B, Some("N"));
    submit(
        &vault,
        json!({"fleet_id": A, "membership": "M", "hold": "H"}),
    );
    seed_question(&vault);
    vault.fenced_write(|tx| tx.execute_batch(
        "INSERT INTO fleet_local_revoke_intents (record_id, grant_id, fleet_id, issued_at_ms, state)
            VALUES ('queued', 'grant', 'fleet', 1, 'unbuilt');
         INSERT INTO fleet_secret_off_target_removal_intents
            (fleet_id, target_computer_id, record_id, record_digest, record, grant_id,
             signed_container_hash, completed_at_ms)
            VALUES ('fleet', 'other', 'ordinary', 'digest', X'01', 'grant', 'hash3', 1),
                   ('fleet', 'other', 'kept', 'digest', X'01', 'grant', 'hash1', 1);
         INSERT INTO fleet_retained_signed_returns (fleet_id, record_id, record_digest, container_hash, container)
            VALUES ('fleet', 'kept', 'digest', 'hash1', X'0102'),
                   ('fleet', 'another', 'digest', 'hash2', X'0304');",
    )).unwrap();
    let old_number = mark(&vault);
    vault
        .fenced_write(|tx| store::fleet_records::discard_for_recovery(tx, 5))
        .unwrap();
    assert_eq!(question_counts(&vault), (0, 0));
    assert_ne!(mark(&vault), old_number);
    assert_eq!(standing(&vault).unwrap().id, "H");
    for fleet in [A, B] {
        assert_eq!(cause(&vault, fleet).as_deref(), Some("recovery"));
        assert!(!former_list(&vault, fleet));
    }
    vault
        .store
        .with_conn(|conn| {
            assert_eq!(
                conn.query_row("SELECT count(*) FROM fleet_local_revoke_intents", [], |r| r
                    .get::<_, i64>(0))?,
                0
            );
            let intents = conn
                .prepare(
                    "SELECT record_id, signed_container_hash, completed_at_ms
            FROM fleet_secret_off_target_removal_intents ORDER BY record_id",
                )?
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(
                intents,
                [
                    ("kept".into(), Some("hash1".into()), 1),
                    ("ordinary".into(), None, 1)
                ]
            );
            let returns = conn
                .prepare(
                    "SELECT container FROM fleet_retained_signed_returns ORDER BY retention_order",
                )?
                .query_map([], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(returns, [vec![1, 2], vec![3, 4]]);
            Ok(())
        })
        .unwrap();
}

#[test]
fn guard_migration_pins_columns_and_old_reader_refuses_on_each_open() {
    use store::{migrate_through_for_test, read_schema_version, refuse_store_ahead_of_binary};
    let (_dir, descriptor) = fixture("guard-schema");
    let previous = store::COPILOT_USAGE_SCHEMA_VERSION;
    let db = open_sqlite(&descriptor).unwrap();
    migrate_through_for_test(&db, previous).unwrap();
    db.with_conn(|conn| conn.execute_batch(
        "INSERT INTO fleet_paused_fleets (fleet_id, paused, last_through) VALUES ('old-fleet', 0, '10');
         INSERT INTO settings (name, value, updated_at_ms)
            VALUES ('fleet.caught_up_kept_back', '{}', 0);
         INSERT INTO fleet_local_revoke_intents (record_id, grant_id, fleet_id, issued_at_ms, state)
            VALUES ('refused', 'grant', 'old-fleet', 1, 'refused');
         INSERT INTO fleet_secret_off_target_removal_intents
            (fleet_id, target_computer_id, record_id, record_digest, record, grant_id)
            VALUES ('old-fleet', 'other', 'pending', 'digest', X'01', 'grant');",
    )).unwrap();
    refuse_store_ahead_of_binary(db.with_conn(read_schema_version).unwrap(), previous).unwrap();
    EncryptedStore::migrate(&db).unwrap();
    db.with_conn(|conn| {
        for (table, columns) in [
            ("fleet_guard_state", "singleton hold hold_fleet mark_number"),
            ("fleet_guard_question", "singleton request fleet_id membership"),
            ("fleet_paused_fleets", "fleet_id paused last_through membership mark_number invalidation_cause"),
            ("fleet_retained_signed_returns", "retention_order fleet_id record_id record_digest container_hash container"),
            ("fleet_secret_off_target_removal_intents", "fleet_id target_computer_id record_id record_digest record grant_id row_key completed_at_ms refused latest_offer_result signed_container_hash open_request"),
        ] {
            let actual = conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?
                .query_map([table], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(actual, columns.split_whitespace().collect::<Vec<_>>(), "{table}");
        }
        assert_eq!(conn.query_row("SELECT invalidation_cause FROM fleet_paused_fleets WHERE fleet_id = 'old-fleet'", [], |r| r.get::<_, String>(0))?, "missing_catch_up");
        assert_eq!(conn.query_row("SELECT refused FROM fleet_local_revoke_intents", [], |r| r.get::<_, i64>(0))?, 1);
        assert_eq!(conn.query_row("SELECT open_request FROM fleet_secret_off_target_removal_intents", [], |r| r.get::<_, String>(0))?, "pending");
        assert_eq!(conn.query_row("SELECT count(*) FROM settings WHERE name = 'fleet.caught_up_kept_back'", [], |r| r.get::<_, i64>(0))?, 0);
        assert_eq!(conn.query_row("SELECT count(*) FROM fleet_guard_state", [], |r| r.get::<_, i64>(0))?, 0);
        conn.execute("INSERT INTO fleet_guard_state (singleton, hold, mark_number) VALUES (1, 'H', randomblob(32))", [])?;
        Ok(())
    }).unwrap();
    drop(db);

    // The production open path compares against the newest migration in its binary.
    // Use the previous binary's ceiling against the same on-disk database twice.
    for _ in 0..2 {
        let old_open = open_sqlite(&descriptor).unwrap();
        let recorded = old_open.with_conn(read_schema_version).unwrap();
        assert!(refuse_store_ahead_of_binary(recorded, previous).is_err());
        assert_eq!(
            old_open.with_conn(StandingHold::read).unwrap().unwrap().id,
            "H"
        );
    }
}
