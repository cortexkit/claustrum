use super::*;
use crate::agent_secret::SecretMaterial;
use crate::audit::AuditOp;
use crate::fleet_record_guard::secret_permission::secret_destination;
use crate::secret::Secret;
use crate::store::{
    migrate_through_for_test, taxonomy_tests, AuditCtx, MasterKey,
    PENDING_SHOWN_REVOKES_SCHEMA_VERSION,
};
use cortexkit_store::{open_sqlite, Isolation, SqliteStore, StorageBackend, StorageDescriptor};
use serde_json::json;

const KEY: u8 = 82;

fn reopen_sqlite(root: &crate::test_support::TestTempDir) -> SqliteStore {
    open_sqlite(&StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap()
}

fn old_store(label: &str) -> (crate::test_support::TestTempDir, EncryptedStore) {
    let (root, sqlite) = taxonomy_tests::sqlite(label, KEY);
    migrate_through_for_test(&sqlite, PENDING_SHOWN_REVOKES_SCHEMA_VERSION).unwrap();
    (
        root,
        EncryptedStore::open(sqlite, MasterKey::from_bytes([KEY; 32])).unwrap(),
    )
}

fn put(
    store: &EncryptedStore,
    name: &str,
    scope: &SecretScope,
    this_computer_only: bool,
) -> String {
    store
        .fenced_write(|tx| {
            store.insert_prepared_secret_tx(
                tx,
                name,
                scope,
                &SecretMaterial::ApiKey(Secret::new(b"fixture".to_vec())),
                this_computer_only,
                AuditCtx::admin(AuditOp::SecretStore),
            )
        })
        .unwrap()
}

fn api(fields: serde_json::Value) -> SecretScope {
    SecretScope::from_input("agent_api_key", &fields, Some("authorization_bearer"))
        .unwrap()
        .canonicalized()
        .unwrap()
}

#[test]
fn offline_recovery_open_initializes_schema_102_website_reviews() {
    let (root, legacy) = old_store("secret-edit-recovery-open");
    let scope = api(json!({"host":"api.test"}));
    let incarnation = put(&legacy, "reports", &scope, false);
    legacy
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO secret_grants
            (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,
             expires_at_ms,granted_at_ms,envelope_sha256)
            VALUES ('agent','reports',?1,'owner','head','head','scope','permanent',0,1,'digest')",
                [&incarnation],
            )?;
            Ok(())
        })
        .unwrap();
    drop(legacy);

    let sqlite = reopen_sqlite(&root);
    EncryptedStore::migrate(&sqlite).unwrap();
    assert!(!sqlite.with_conn(initialized).unwrap());
    let recovered =
        EncryptedStore::open_for_recovery(sqlite, MasterKey::from_bytes([KEY; 32])).unwrap();
    recovered
        .store
        .with_conn(|conn| {
            assert!(initialized(conn)?);
            let (rule, id): (String, String) = conn.query_row(
                "SELECT rule, local_id FROM agent_secret_rules WHERE incarnation = ?1",
                [&incarnation],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            assert_eq!(rule, r#"{"host":"api.test"}"#);
            let covered: String = conn.query_row(
                "SELECT covered FROM secret_grants WHERE grant_id = 'agent'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(serde_json::from_str::<Vec<String>>(&covered).unwrap(), [id]);
            Ok(())
        })
        .unwrap();
}

#[test]
fn schema_102_website_reviews_are_backfilled_once_without_widening() {
    let (root, legacy) = old_store("secret-edit-legacy-reviews");
    let scope = api(
        json!({"rules":[{"host":"api.test"},{"host":"api.test","port":444},{"host":"192.0.2.1"}]}),
    );
    let inc = put(&legacy, "reports", &scope, false);
    let pin = scope.use_fields().to_string();
    let flow_scope = scope.for_unrecorded_automation().unwrap();
    let flow = encode(&secret_destination(&flow_scope).unwrap()).unwrap();
    let other = api(json!({"host":"other.test"}));
    let drifted = encode(&secret_destination(&other).unwrap()).unwrap();
    legacy.fenced_write(|tx| {
        tx.execute("INSERT INTO secret_grants
            (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,
             expires_at_ms,granted_at_ms,envelope_sha256,settlement_destination)
            VALUES ('agent','reports',?1,'owner','head','head','scope','permanent',0,1,'digest',?2)", params![inc, pin])?;
        tx.execute("INSERT INTO secret_flow_grants
            (grant_id,secret_name,incarnation,flow_id,flow_version,flow_code_hash,flow_install_id,granted_at_ms,envelope_sha256)
            VALUES ('local-flow','reports',?1,'flow',1,'hash','install',1,'digest')", [&inc])?;
        tx.execute("INSERT INTO secret_pending_requests
            (request_id,request_kind,secret_name,incarnation,member_id,statement_bytes,statement_sha256,request_expires_at_ms)
            VALUES ('ask','approve','reports',?1,'member',x'00','digest',999999),
                   ('bad','approve','reports',?1,'member',x'00','digest',999999)", [&inc])?;
        tx.execute("INSERT INTO secret_filed_requests
            (request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode,filing_destination)
            VALUES ('open',x'00','digest',999999,'fleet',?1), ('bad',x'00','digest',999999,'fleet','{}')", [&pin])?;
        tx.execute("INSERT INTO secret_agent_cards
            (request_id,fleet_id,computer_id,secret_name,incarnation,asking_owner,asking_kind,asking_ref,
             asking_epoch,coverage,request_body,expires_at_ms,local_program)
            VALUES ('open','fleet','machine','reports',?1,'owner','worker','worker',1,'scope',x'00',999999,0)", [&inc])?;
        tx.execute("INSERT INTO secret_prepared_records
            (record_id,record_digest,payload_digest,record,payload,deliver_until_ms,incarnation,binding_name,destination,flow_install_id)
            VALUES ('ready','digest','digest',x'00',x'00',999999,?1,'reports',?2,'install'),
                   ('drifted','digest','digest',x'00',x'00',999999,?1,'reports',?3,NULL)", params![inc, flow, drifted])?;
        tx.execute_batch("INSERT INTO secret_switch_runs (run_id,role,inventory_baseline) VALUES ('switch','single',x'00');
            INSERT INTO secret_switch_run_records (run_id,record_id,record_digest) VALUES ('switch','ready','digest');
            INSERT INTO fleet_accepted_grants
                (grant_id,record_digest,issuer,fleet_id,computers,issued_at_ms,deliver_until_ms,replaces,accepted_at_ms)
                VALUES ('grant','digest','issuer','fleet','[]',0,1,'[]',0);
            INSERT INTO fleet_grant_rows (grant_id,row_key,holder,subject,resource,actions)
                VALUES ('grant','flow:good','{}','{}','{}','[]'),('grant','flow:bad','{}','{}','{}','[]');
            INSERT INTO fleet_join_keep (grant_id,row_key,fleet_id,kind,actions)
                VALUES ('grant','flow:good','former','secret','[]');")?;
        tx.execute("INSERT INTO fleet_secret_grant_use (grant_id,row_key,destination,incarnation,binding_name)
            VALUES ('grant','flow:good',?2,?1,'reports'), ('grant','flow:bad',?3,?1,'reports')", params![inc, flow, drifted])?;
        Ok(())
    }).unwrap();
    drop(legacy);

    let sqlite = reopen_sqlite(&root);
    EncryptedStore::migrate(&sqlite).unwrap();
    assert!(!sqlite.with_conn(initialized).unwrap());
    let updated = EncryptedStore::open(sqlite, MasterKey::from_bytes([KEY; 32])).unwrap();
    let ids = updated.store.with_conn(|conn| {
        assert!(initialized(conn)?);
        let held: (i64, Option<String>, Option<i64>) = conn.query_row(
            "SELECT revision, held_item, held_version FROM agent_secrets WHERE name='reports'", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        assert_eq!(held, (1, conn.query_row("SELECT item_id FROM sync_owned_items WHERE domain='secret' AND name='reports'", [], |r| r.get(0))?, Some(1)));
        assert!(held.1.is_some());
        let mut stmt = conn.prepare("SELECT rule, local_id FROM agent_secret_rules WHERE incarnation=?1 AND sync_id IS NULL")?;
        let ids = stmt.query_map([inc.as_str()], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?.collect::<rusqlite::Result<BTreeMap<_,_>>>()?;
        assert_eq!(ids.len(), 3);
        assert!(ids.values().all(|id| id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())));
        let all: std::collections::BTreeSet<_> = ids.values().cloned().collect();
        let only_api = std::collections::BTreeSet::from([ids[r#"{"host":"api.test"}"#].clone()]);
        for (sql, expected) in [
            ("SELECT covered FROM secret_grants WHERE grant_id='agent'", &all),
            ("SELECT covered FROM secret_pending_requests WHERE request_id='ask' AND consumed=0", &all),
            ("SELECT covered FROM secret_agent_cards WHERE request_id='open' AND active=1", &all),
            ("SELECT covered FROM secret_flow_grants WHERE grant_id='local-flow'", &only_api),
            ("SELECT covered FROM secret_prepared_records WHERE record_id='ready' AND active=1", &only_api),
            ("SELECT covered FROM secret_switch_run_records WHERE record_id='ready'", &only_api),
            ("SELECT covered FROM fleet_secret_covered WHERE grant_id='grant' AND row_key='flow:good'", &only_api),
            ("SELECT covered FROM fleet_join_keep WHERE row_key='flow:good'", &only_api),
        ] {
            let raw: String = conn.query_row(sql, [], |r| r.get(0))?;
            assert_eq!(serde_json::from_str::<std::collections::BTreeSet<String>>(&raw).unwrap(), *expected, "{sql}");
        }
        for sql in [
            "SELECT consumed=1 AND covered IS NULL FROM secret_pending_requests WHERE request_id='bad'",
            "SELECT active=0 AND covered IS NULL FROM secret_prepared_records WHERE record_id='drifted'",
            "SELECT EXISTS(SELECT 1 FROM secret_prepared_cancellations WHERE record_id='drifted')",
            "SELECT destination_changed=1 FROM fleet_secret_grant_use WHERE row_key='flow:bad'",
        ] {
            assert!(conn.query_row(sql, [], |r| r.get::<_, bool>(0))?, "{sql}");
        }
        Ok(ids)
    }).unwrap();

    updated
        .fenced_write(|tx| {
            tx.execute_batch(
                "UPDATE secret_grants SET covered=NULL WHERE grant_id='agent';
         UPDATE fleet_secret_covered SET covered='[]' WHERE grant_id='grant';
         DELETE FROM fleet_accepted_grants WHERE grant_id='grant';",
            )
        })
        .unwrap();
    drop(updated);
    let reopened = taxonomy_tests::reopen(&root, KEY);
    reopened.store.with_conn(|conn| {
        assert_eq!(conn.query_row("SELECT covered FROM secret_grants WHERE grant_id='agent'", [], |r| r.get::<_, Option<String>>(0))?, None);
        assert_eq!(conn.query_row("SELECT covered FROM fleet_secret_covered WHERE grant_id='grant' AND row_key='flow:good'", [], |r| r.get::<_, String>(0))?, "[]");
        assert_eq!(conn.query_row("SELECT local_id FROM agent_secret_rules WHERE rule=?1", [r#"{"host":"api.test"}"#], |r| r.get::<_, String>(0))?, ids[r#"{"host":"api.test"}"#]);
        Ok(())
    }).unwrap();
}
