use super::{migrate_through_for_test, read_schema_version, EncryptedStore};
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
    EncryptedStore::migrate(&db).unwrap();
    EncryptedStore::migrate(&db).unwrap();
    assert_eq!(snapshot(), before);
    db.with_conn(|conn| {
        assert_eq!(read_schema_version(conn)?, 81);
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
    EncryptedStore::migrate(&db).unwrap();
    let mut added: Vec<_> = tables()
        .into_iter()
        .filter(|name| !before.contains(name))
        .collect();
    for table in ["agent_move_refs", "agent_moves"] {
        let index = added.iter().position(|name| name == table).unwrap();
        added.remove(index);
        db.with_conn(|conn| {
            assert!(rows(conn, &format!("SELECT * FROM {table}"))?.is_empty());
            Ok(())
        })
        .unwrap();
    }
    assert_eq!(added, TABLES.map(|(table, _)| table));
    db.with_conn(|conn| {
        let mut columns = conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
        for (table, expected) in TABLES {
            let actual: Vec<String> = columns
                .query_map([table], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            assert_eq!(
                actual,
                expected.split_whitespace().collect::<Vec<_>>(),
                "{table}"
            );
            assert_eq!(
                rows(conn, &format!("SELECT * FROM {table}"))?,
                initial_rows(table),
                "{table}"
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
            assert_eq!(
                describe(table.to_owned())?,
                describe(format!("retired_{table}"))?,
                "{table}"
            );
        }
        Ok(())
    })
    .unwrap();
}

#[test]
fn migration_77_constraints_keep_new_state_separate_from_live_grants() {
    let (_dir, db) = rig("constraints");
    EncryptedStore::migrate(&db).unwrap();
    db.with_conn(|conn| {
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
