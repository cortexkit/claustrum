use super::{
    migrate_through_for_test, newest_migration_version, read_schema_version, EncryptedStore,
    REMOTE_PERSON_ID_SCHEMA_VERSION,
};
use crate::test_support::TestTempDir;
use cortexkit_store::{open_sqlite, Isolation, SqliteStore, StorageBackend, StorageDescriptor};
use rusqlite::{types::Value, Connection};

fn rig(label: &str) -> (TestTempDir, SqliteStore) {
    let dir = TestTempDir::new(format!("secret-permission-schema-{label}"));
    let db = open_sqlite(&StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    migrate_through_for_test(&db, 76).unwrap();
    (dir, db)
}

fn rows(conn: &Connection, sql: &str) -> rusqlite::Result<Vec<Vec<Value>>> {
    let mut stmt = conn.prepare(sql)?;
    let count = stmt.column_count();
    let rows = stmt.query_map([], |row| (0..count).map(|index| row.get(index)).collect())?;
    rows.collect()
}

fn assert_legacy_grant_defaults(conn: &Connection, version: u32) -> rusqlite::Result<()> {
    assert_eq!(read_schema_version(conn)?, version);
    assert_eq!(
        rows(conn, "SELECT mode FROM secret_permission_state")?,
        [vec![Value::Text("forwarded".into())]]
    );
    assert_eq!(
        rows(
            conn,
            "SELECT session_epoch, settlement_destination FROM secret_grants"
        )?,
        [vec![Value::Null, Value::Null]]
    );
    assert_eq!(
        rows(
            conn,
            "SELECT registration_generation FROM fleet_counted_device_keys"
        )?,
        [vec![Value::Integer(0)]]
    );
    assert!(rows(
        conn,
        "SELECT * FROM settings WHERE name = 'secret_permissions'"
    )?
    .is_empty());
    Ok(())
}

#[test]
fn migration_77_preserves_legacy_grants_requests_and_bot_revokes() {
    let (_dir, db) = rig("upgrade");
    db.with_conn(|conn| {
        conn.execute_batch(
            "INSERT INTO secret_grants VALUES
                ('agent-grant','example','inc','owner','head','ref','scope','session',100,1,'env',
                 'agent','card',1,5,'asking-member',NULL);
             INSERT INTO secret_flow_grants VALUES
                ('flow-grant','example','inc','flow',1,'hash','install',NULL,2,'env','card',0,NULL,'');
             INSERT INTO flow_entry_grants VALUES
                ('entry','provider','entry-name','flow',1,'hash','install','connect',NULL,NULL,NULL,0,
                 'test','bearer','/','[]',2,'env','card',0,NULL);
             INSERT INTO secret_pending_requests
                 (request_id,request_kind,secret_name,incarnation,member_id,statement_bytes,
                  statement_sha256,request_expires_at_ms,consumed)
                 VALUES ('pending','approve','example','inc','member',x'1234','digest',100,0),
                        ('consumed','approve','example','inc','member',x'4321','digest2',100,1);
             INSERT INTO fleet_counted_device_keys VALUES ('device',x'ABCD',12,0,'counting',NULL);
             INSERT INTO fleet_local_revoke_intents
                 (rowid,record_id,grant_id,row_key,fleet_id,machine_id,issued_at_ms,state,record,record_digest)
                 VALUES (9,'bot-revoke','bot-grant','bot-row','fleet','machine',3,'unsent',x'FA01','digest');
             INSERT INTO fleet_local_removals VALUES ('bot-grant','bot-row');",
        )
    })
    .unwrap();
    let queries = [
        "SELECT grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,
                expires_at_ms,granted_at_ms,envelope_sha256,agent_id,card_ref,first_released,last_use_ms,
                asking_member_id,local_use FROM secret_grants",
        "SELECT * FROM secret_flow_grants",
        "SELECT * FROM flow_entry_grants",
        "SELECT * FROM secret_pending_requests ORDER BY request_id",
        "SELECT fingerprint,public_key,fleet_since_ms,is_local,state,restored_at_ms FROM fleet_counted_device_keys",
        "SELECT rowid,* FROM fleet_local_revoke_intents",
        "SELECT * FROM fleet_local_removals",
    ];
    let snapshot = || {
        db.with_conn(|conn| queries.iter().map(|sql| rows(conn, sql)).collect())
            .unwrap()
    };
    let before: Vec<_> = snapshot();
    migrate_through_for_test(&db, REMOTE_PERSON_ID_SCHEMA_VERSION).unwrap();
    migrate_through_for_test(&db, REMOTE_PERSON_ID_SCHEMA_VERSION).unwrap();
    assert_eq!(snapshot(), before);
    db.with_conn(|conn| assert_legacy_grant_defaults(conn, 79))
        .unwrap();

    EncryptedStore::migrate(&db).unwrap();
    EncryptedStore::migrate(&db).unwrap();
    let mut expected = before;
    let unproved = Value::Text("legacy_unproved".into());
    let [_, flow_grants, entry_grants, pending, _, intents, _] = expected.as_mut_slice() else {
        panic!("expected one snapshot per legacy table");
    };
    for row in flow_grants.iter_mut().chain(entry_grants.iter_mut()) {
        row.push(unproved.clone());
    }
    for row in flow_grants {
        row.extend([Value::Null, Value::Null]);
    }
    for row in entry_grants {
        // `bound_at_request`: nothing in an old row says that it was.
        row.push(Value::Integer(0));
    }
    for row in pending {
        row.extend([Value::Null, Value::Null, Value::Null]);
    }
    intents[0].extend([
        Value::Text("local".into()),
        Value::Text(r#"["machine"]"#.into()),
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Integer(0), // refused
        Value::Null,       // latest offer result
        Value::Null,       // signed container hash
    ]);
    assert_eq!(snapshot(), expected);
    db.with_conn(|conn| {
        assert_legacy_grant_defaults(conn, newest_migration_version())?;
        assert_eq!(
            rows(conn, "SELECT provenance FROM secret_grants")?,
            [vec![unproved]]
        );
        // The person who gave the old grant was not asked about signing in.
        assert_eq!(
            rows(conn, "SELECT sign_in FROM secret_grants")?,
            [vec![Value::Integer(0)]]
        );
        assert_eq!(
            rows(conn, "SELECT sudo_start_id FROM secret_grants")?,
            [vec![Value::Null]]
        );
        Ok(())
    })
    .unwrap();
}

pub(super) const TABLES: [(&str, &str); 22] = [
        ("fleet_records_caught_up_receipts", "receipt_id fleet_id through_revision received_at_ms"),
        ("fleet_secret_grant_use", "grant_id row_key destination methods incarnation credential_id entry_fingerprint entry_replaced binding_name resolved_provider first_released last_use_ms destination_changed"),
        ("fleet_secret_inert_copies", "fleet_id target_computer_id record_id record_digest record payload"),
        ("fleet_secret_off_target_containers", "fleet_id container_hash container"),
        ("fleet_secret_off_target_removal_intents", "fleet_id target_computer_id record_id record_digest record grant_id row_key completed_at_ms"),
        ("fleet_secret_off_target_revokes", "fleet_id record_id record_digest record"),
        ("retired_flow_entry_grants", "grant_id provider name flow_id flow_version flow_code_hash flow_install_id connect_ref credential_id incarnation fingerprint replaced host location path_prefix methods granted_at_ms envelope_sha256 card_ref first_released last_use_ms retired_at_ms"),
        ("retired_secret_flow_grants", "grant_id secret_name incarnation flow_id flow_version flow_code_hash flow_install_id methods granted_at_ms envelope_sha256 card_ref first_released last_use_ms asking_member_id retired_at_ms"),
        ("retired_secret_grants", "grant_id secret_name incarnation scope_owner scope_kind scope_ref coverage duration expires_at_ms granted_at_ms envelope_sha256 agent_id card_ref first_released last_use_ms asking_member_id local_use session_epoch settlement_destination retired_at_ms"),
        ("secret_agent_card_generations", "computer_id agent_id secret_name incarnation generation"),
        ("secret_agent_card_withdrawals", "card_id request_id"),
        ("secret_agent_cards", "request_id fleet_id computer_id head_agent_id secret_name incarnation asking_owner asking_kind asking_ref asking_epoch coverage request_body expires_at_ms local_program active attempts recovery_attempted card_id settled_card_id answer_until_ms retry_feed_owed"),
        ("secret_decline_cooldowns", "computer_id agent_id secret_name incarnation until_ms"),
        ("secret_filed_request_generations", "request_id fingerprint registration_generation"),
        ("secret_filed_requests", "request_id statement_bytes statement_sha256 request_expires_at_ms mode filing_destination"),
        ("secret_head_stamps", "owner scope_ref highest_epoch agent_id"),
        ("secret_pending_answers", "card_id request_id answered_choice_id expires_at_ms container container_hash envelope signature"),
        ("secret_permission_state", "singleton mode"),
        ("secret_prepared_cancellations", "record_id cancelled_at_ms"),
        ("secret_prepared_records", "record_id record_digest payload_digest record payload deliver_until_ms active request_id generation incarnation credential_id entry_fingerprint entry_replaced binding_name destination resolved_provider flow_install_id flow_version"),
        ("secret_switch_run_records", "run_id record_id record_digest"),
        ("secret_switch_runs", "run_id role inventory_baseline card_request card_id card_filing_state committed_at_ms catch_up_after_receipt_id caught_up_receipt_id"),
];

pub(super) fn initial_rows(table: &str) -> Vec<Vec<Value>> {
    if table == "secret_permission_state" {
        vec![vec![Value::Integer(1), Value::Text("forwarded".into())]]
    } else {
        vec![]
    }
}

#[test]
fn release_0_8_2_can_read_the_snapshot_not_the_upgraded_store() {
    let (dir, db) = super::taxonomy_tests::sqlite("pending-revoke-rollback", 78);
    let release_schema = 97;
    migrate_through_for_test(&db, release_schema).unwrap();
    let backup = dir.join("before-pending-revokes.db");
    db.with_conn_mut(|conn| {
        conn.execute("INSERT INTO settings (name, value, updated_at_ms) VALUES ('rollback_fixture', 'synthetic', 1)", [])?;
        conn.execute("VACUUM INTO ?1", [backup.to_str().unwrap()])?;
        Ok(())
    }).unwrap();
    EncryptedStore::migrate(&db).unwrap();
    let upgraded = db.with_conn(read_schema_version).unwrap();
    assert_eq!(upgraded, super::tests::EXPECTED_LATEST_SCHEMA);
    assert!(super::refuse_store_ahead_of_binary(upgraded, release_schema).is_err());

    let restore = dir.join("restored.db");
    std::fs::copy(backup, &restore).unwrap();
    let restored = rusqlite::Connection::open(restore).unwrap();
    let recorded = read_schema_version(&restored).unwrap();
    assert_eq!(recorded, release_schema);
    super::refuse_store_ahead_of_binary(recorded, release_schema).unwrap();
    assert_eq!(
        restored
            .query_row(
                "SELECT value FROM settings WHERE name = 'rollback_fixture'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "synthetic"
    );
    assert_eq!(
        restored
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name = 'fleet_pending_shown_revokes'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

#[test]
fn guard_migrations_preserve_removal_history_from_97_and_102() {
    for version in [97, 102] {
        let (_dir, db) = rig(&format!("guard-upgrade-{version}"));
        migrate_through_for_test(&db, version).unwrap();
        db.with_conn(|conn| {
            assert_eq!(read_schema_version(conn)?, version);
            conn.execute_batch(
                "INSERT INTO fleet_local_revoke_intents
                   (record_id, grant_id, fleet_id, machine_id, issued_at_ms, state, record, record_digest)
                 VALUES ('old-refusal','grant-a','fleet','box',1,'refused',x'CA','digest-a'),
                        ('old-acceptance','grant-b','fleet','box',2,'accepted',x'FE','digest-b');
                 INSERT INTO fleet_secret_off_target_removal_intents
                   (fleet_id, target_computer_id, record_id, record_digest, record, grant_id, completed_at_ms)
                 VALUES ('fleet','other','open','digest-c',x'AB','grant-c',NULL),
                        ('fleet','other','done','digest-d',x'CD','grant-d',20);
                 INSERT INTO fleet_paused_fleets VALUES ('fleet',1,'20');
                 INSERT INTO settings (name, value, updated_at_ms)
                 VALUES ('fleet.caught_up_kept_back','legacy receipt',1);",
            )?;
            if version == 102 {
                conn.execute_batch(
                    "INSERT INTO fleet_pending_shown_revokes
                       (fleet_id, grant_id, target_computer_id, pairing_fingerprint, revoke_id, revoke_digest)
                     VALUES ('fleet','grant-c','other','fingerprint','open','digest-c');",
                )?;
            }
            Ok(())
        }).unwrap();

        EncryptedStore::migrate(&db).unwrap();
        db.with_conn(|conn| {
            assert_eq!(read_schema_version(conn)?, super::tests::EXPECTED_LATEST_SCHEMA);
            assert_eq!(rows(conn,
                "SELECT state, refused, latest_offer_result, record FROM fleet_local_revoke_intents ORDER BY issued_at_ms",
            )?, [
                vec![Value::Text("refused".into()), Value::Integer(1), Value::Null, Value::Blob(vec![0xca])],
                vec![Value::Text("accepted".into()), Value::Integer(0), Value::Text("accepted".into()), Value::Blob(vec![0xfe])],
            ]);
            assert_eq!(rows(conn,
                "SELECT record_id, open_request, completed_at_ms FROM fleet_secret_off_target_removal_intents ORDER BY record_id",
            )?, [
                vec![Value::Text("done".into()), Value::Null, Value::Integer(20)],
                vec![Value::Text("open".into()), Value::Text("open".into()), Value::Null],
            ]);
            assert_eq!(rows(conn, "SELECT paused, last_through, invalidation_cause FROM fleet_paused_fleets")?,
                [vec![Value::Integer(1), Value::Text("20".into()), Value::Text("missing_catch_up".into())]]);
            assert!(rows(conn, "SELECT * FROM settings WHERE name = 'fleet.caught_up_kept_back'")?.is_empty());
            assert!(rows(conn, "SELECT * FROM fleet_waiting_containers")?.is_empty());
            let pending = rows(conn,
                "SELECT revoke_id, revoke_digest FROM fleet_pending_shown_revokes",
            )?;
            if version == 102 {
                assert_eq!(pending, [vec![Value::Text("open".into()), Value::Text("digest-c".into())]]);
            } else {
                assert!(pending.is_empty());
            }
            Ok(())
        }).unwrap();
    }
}

#[test]
fn migration_77_pins_new_table_columns_and_retired_row_shapes() {
    let (_dir, db) = rig("columns");
    let tables = || {
        db.with_conn(|conn| {
            let mut stmt =
                conn.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")?;
            let names = stmt.query_map([], |row| row.get::<_, String>(0))?;
            names.collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap()
    };
    let before = tables();
    migrate_through_for_test(&db, REMOTE_PERSON_ID_SCHEMA_VERSION).unwrap();
    let at_79 = tables();
    let added: Vec<_> = at_79
        .iter()
        .filter(|name| !before.contains(name))
        .map(String::as_str)
        .collect();
    assert_eq!(added, TABLES.map(|(table, _)| table));
    let check_shapes = |conn: &Connection, at_current_schema: bool| {
        let mut columns = conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
        for (table, expected) in TABLES {
            let mut expected = expected.split_whitespace().collect::<Vec<_>>();
            if at_current_schema && table.starts_with("retired_") {
                expected.push("provenance");
            }
            if at_current_schema && table == "retired_flow_entry_grants" {
                expected.push("bound_at_request");
            }
            if at_current_schema && table == "retired_secret_grants" {
                expected.push("sign_in");
            }
            if at_current_schema && matches!(table, "secret_agent_cards" | "retired_secret_grants")
            {
                expected.push("sudo_start_id");
            }
            if at_current_schema
                && matches!(
                    table,
                    "secret_agent_cards"
                        | "retired_secret_grants"
                        | "retired_secret_flow_grants"
                        | "secret_prepared_records"
                        | "secret_switch_run_records"
                )
            {
                expected.push("covered");
            }
            if at_current_schema && table == "secret_switch_runs" {
                expected.push("card_key");
            }
            if at_current_schema && table == "retired_secret_flow_grants" {
                expected.push("destination");
            }
            if at_current_schema && table == "fleet_secret_off_target_removal_intents" {
                expected.extend([
                    "refused",
                    "latest_offer_result",
                    "signed_container_hash",
                    "open_request",
                ]);
            }
            let actual: Vec<String> = columns
                .query_map([table], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            assert_eq!(actual, expected, "{table}");
            assert_eq!(
                rows(conn, &format!("SELECT * FROM {table}"))?,
                initial_rows(table),
                "{table}"
            );
        }
        if at_current_schema {
            let actual: Vec<String> = columns
                .query_map(["secret_switch_card_withdrawals"], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            assert_eq!(
                actual,
                ["card_key", "card_id", "request", "deliver_until_ms"]
            );
            let join_columns: Vec<String> = columns
                .query_map(["fleet_join_cards"], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            assert_eq!(
                join_columns.last().map(String::as_str),
                Some("replaces_card")
            );
        }
        let mut column_metadata = conn.prepare(
            "SELECT name, type, [notnull], dflt_value, pk FROM pragma_table_info(?1)
             WHERE name != 'retired_at_ms' ORDER BY cid",
        )?;
        for table in ["secret_grants", "secret_flow_grants", "flow_entry_grants"] {
            let mut describe = |name| -> rusqlite::Result<Vec<_>> {
                column_metadata
                    .query_map([name], |row| {
                        (0..5)
                            .map(|index| row.get::<_, Value>(index))
                            .collect::<rusqlite::Result<Vec<_>>>()
                    })?
                    .collect()
            };
            let live = describe(table.to_owned())?;
            assert_eq!(live, describe(format!("retired_{table}"))?, "{table}");
            if at_current_schema {
                let provenance = vec![
                    Value::Text("provenance".into()),
                    Value::Text("TEXT".into()),
                    Value::Integer(1),
                    Value::Text("'legacy_unproved'".into()),
                    Value::Integer(0),
                ];
                assert!(live.contains(&provenance), "{table}: {live:?}");
            }
        }
        Ok(())
    };
    db.with_conn(|conn| check_shapes(conn, false)).unwrap();

    EncryptedStore::migrate(&db).unwrap();
    let expected_current: std::collections::BTreeSet<_> = at_79
        .into_iter()
        .filter(|name| name != "broker_action_requests")
        .chain(
            [
                "agent_move_refs",
                "agent_moves",
                "agent_secret_rules",
                "approver_key",
                "approver_key_withdrawals",
                "bot_grant_declined_groups",
                "bot_grant_declined_repos",
                "bot_grant_proposal_groups",
                "bot_grant_proposal_repos",
                "first_verified_fleet",
                "fleet_guard_question",
                "fleet_guard_state",
                "fleet_join",
                "fleet_join_card_records",
                "fleet_join_cards",
                "fleet_join_keep",
                "fleet_record_arrivals",
                "fleet_local_action_removals",
                "fleet_pending_shown_revokes",
                "fleet_retained_signed_returns",
                "fleet_secret_covered",
                "fleet_waiting_containers",
                "grant_revoke_applications",
                "grant_revoke_confirmations",
                "grant_revoke_narrowed_pairs",
                "login_moves",
                "recovery_lock",
                "replacement_ledger",
                "replacement_sign_in_fence",
                "replacement_token_fence",
                "restore_receipts",
                "secret_edit_initialization",
                "secret_edit_receipts",
                "secret_program_open_starts",
                "secret_program_places",
                "secret_program_spent_starts",
                "secret_switch_card_withdrawals",
                "sync_secret_continuations",
                "sync_secret_replacement_waits",
                "terminal_history_outbox",
            ]
            .map(str::to_owned),
        )
        .collect();
    assert_eq!(tables(), expected_current.into_iter().collect::<Vec<_>>());
    db.with_conn(|conn| {
        assert_eq!(read_schema_version(conn)?, newest_migration_version());
        let names = rows(conn, "SELECT name FROM pragma_table_info('fleet_pending_shown_revokes') ORDER BY cid")?;
        let expected = "fleet_id grant_id target_computer_id pairing_fingerprint grant_digest display_json expires_at_ms pressed_at_ms revoke_id revoke_digest confirmed_at_ms";
        assert_eq!(names, expected.split_whitespace().map(|name| vec![Value::Text(name.into())]).collect::<Vec<_>>());
        let names = rows(conn, "SELECT name FROM pragma_table_info('secret_edit_receipts') ORDER BY cid")?;
        assert_eq!(names, ["caller", "edit_id", "request_mac", "incarnation", "revision"].map(|name| vec![Value::Text(name.into())]));
        let names = rows(conn, "SELECT name FROM pragma_table_info('sync_secret_continuations') ORDER BY cid")?;
        assert_eq!(names, ["item_id", "incarnation", "lineage", "by_owner", "by_item"].map(|name| vec![Value::Text(name.into())]));
        let names = rows(conn, "SELECT name FROM pragma_table_info('sync_secret_replacement_waits') ORDER BY cid")?;
        let expected = "incarnation held_item held_version former_fingerprint former_stream former_floor former_started_over by_owner by_item by_fingerprint by_stream by_started_over";
        assert_eq!(names, expected.split_whitespace().map(|name| vec![Value::Text(name.into())]).collect::<Vec<_>>());
        let names = rows(conn, "SELECT name FROM pragma_table_info('secret_program_places') ORDER BY cid")?;
        let expected = "place_id incarnation machine_id path confirmed_file confirmed_size \
                        confirmed_sha256 confirmed_at_ms confirmation_id reading_started \
                        reading_completed reading_file reading_device reading_inode reading_size \
                        reading_ctime reading_ctime_nsec reading_sha256 reading_rule_version \
                        reading_state reading_reason";
        assert_eq!(names, expected.split_whitespace().map(|name| vec![Value::Text(name.into())]).collect::<Vec<_>>());
        for (table, expected) in [
            ("recovery_lock", "singleton account_id accepted_entry waiting_entry prepared_entry verdict peer_contradicts_accepted sealed_digest"),
            ("secret_program_open_starts", "asking_owner asking_kind asking_ref asking_epoch start_id request_id call_digest binding_digest machine_id place_id confirmation_id inspected_identity approved_at_ms"),
            ("secret_program_spent_starts", "asking_owner asking_kind asking_ref asking_epoch start_id forget_at_ms"),
        ] {
            let names = rows(conn, &format!("SELECT name FROM pragma_table_info('{table}') ORDER BY cid"))?;
            assert_eq!(names, expected.split_whitespace().map(|name| vec![Value::Text(name.into())]).collect::<Vec<_>>());
        }
        check_shapes(conn, true)
    })
    .unwrap();
}

#[test]
fn migration_77_constraints_keep_new_state_separate_from_live_grants() {
    let (_dir, db) = rig("constraints");
    EncryptedStore::migrate(&db).unwrap();
    db.with_conn(|conn| {
        assert_eq!(read_schema_version(conn)?, newest_migration_version());
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             INSERT INTO fleet_local_revoke_intents
                 (record_id,grant_id,fleet_id,machine_id,issued_at_ms,state,record,record_digest)
                 VALUES ('whole','grant','fleet','machine',3,'unsent',x'AB12','digest');
             INSERT INTO fleet_local_revoke_intents
                 (record_id,grant_id,row_key,fleet_id,machine_id,issued_at_ms,state,record,record_digest)
                 VALUES ('row-intent','grant','row','fleet','machine',3,'unsent',x'AB13','digest');
             INSERT INTO fleet_secret_inert_copies VALUES
                 ('fleet-a','other','grant','digest-a',x'01',x'02'),
                 ('fleet-a','other','grant','digest-b',x'03',x'04'),
                 ('fleet-b','other','grant','digest-a',x'05',x'06');
             INSERT INTO secret_filed_requests VALUES ('request',x'13','digest',99,'fleet','destination');
             INSERT INTO secret_filed_request_generations VALUES ('request','device',2);",
        )?;
        for invalid in [
            "UPDATE secret_permission_state SET mode = 'unknown'",
            "INSERT INTO secret_permission_state (singleton) VALUES (2)",
            "INSERT INTO secret_head_stamps VALUES ('owner','ref',-1,NULL)",
            "INSERT INTO secret_filed_request_generations VALUES ('request','other-device',-1)",
            "INSERT INTO secret_filed_request_generations VALUES ('request','device',3)",
            "INSERT INTO secret_pending_answers (card_id,answered_choice_id,expires_at_ms,container)
                 VALUES ('card','choice',99,x'11')",
            "INSERT INTO fleet_secret_grant_use (grant_id,row_key,destination,incarnation,binding_name)
                 VALUES ('grant','row','destination','inc','name')",
            "INSERT INTO fleet_local_revoke_intents
                 (record_id,grant_id,fleet_id,machine_id,issued_at_ms,state,record,record_digest)
                 VALUES ('duplicate','grant','fleet','machine',3,'unsent',x'AB14','digest')",
        ] {
            assert!(matches!(conn.execute(invalid, []),
                Err(rusqlite::Error::SqliteFailure(error, _))
                    if error.code == rusqlite::ErrorCode::ConstraintViolation), "{invalid}");
        }
        assert!(rows(conn, "SELECT * FROM fleet_accepted_grants")?.is_empty());
        assert!(rows(conn, "SELECT * FROM fleet_grant_rows")?.is_empty());
        Ok(())
    }).unwrap();
}
