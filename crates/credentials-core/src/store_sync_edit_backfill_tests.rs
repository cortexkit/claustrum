use super::*;
use crate::agent_secret::SecretMaterial;
use crate::store::sync::{SyncApplyOutcome, SyncReadContext};
use crate::store::{
    migrate_through_for_test, taxonomy_tests, EncryptedStore, PENDING_SHOWN_REVOKES_SCHEMA_VERSION,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rusqlite::params;
use serde_json::{json, Value};

const HERE: &str = "00000000000000000000000000000001";
const PEER: &str = "00000000000000000000000000000002";
const HELD: &str = "00000000000000000000000000000003";
const WAITING: &str = "00000000000000000000000000000004";
const DIFFERENT: &str = "00000000000000000000000000000005";

fn item(id: &str, name: &str, version: u64, scope: Value) -> Value {
    let material = SecretMaterial::ApiKey(b"test-fixture".to_vec().into());
    json!({"item_id":id,"owner":PEER,"name":{"domain":"secret","id":name},
        "version":version,"created_at_ms":10,"value":{"kind":"agent_api_key","scope":scope,
        "material":STANDARD.encode(agent_secret::deposit_plaintext(&material).expose())}})
}

fn receive(store: &EncryptedStore, generation: u64, items: &[Value]) {
    let value = json!({"kind":"list","generation":generation.to_string(),"items":items,"notes":[],
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
    let outcome = store
        .apply_verified_sync_list(
            &SyncReadContext {
                fingerprint: PEER,
                stream_key: "pair",
                writer_box: PEER,
                own_box: HERE,
                generation,
            },
            &serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
    assert_eq!(outcome, SyncApplyOutcome::Applied);
}

#[test]
fn a_failed_secret_edit_backfill_precedes_the_waiting_list_on_the_next_open() {
    const KEY: u8 = 83;
    let (root, sqlite) = taxonomy_tests::sqlite("secret-edit-waiting-list", KEY);
    let key = || MasterKey::from_bytes([KEY; 32]);
    migrate_through_for_test(&sqlite, PENDING_SHOWN_REVOKES_SCHEMA_VERSION).unwrap();
    let legacy = EncryptedStore::open(sqlite, key()).unwrap();
    legacy
        .record_sync_peer_features(
            vec![(
                PEER.into(),
                "pair".into(),
                vec![SECRET_EDIT_CAPABILITY.into()],
            )],
            || true,
        )
        .unwrap();
    let flat = json!({"host":"api.test","path_prefix":"","location":"authorization_bearer"});
    let held = item(HELD, "held", 1, flat.clone());
    let different = item(DIFFERENT, "different", 1, flat.clone());
    receive(
        &legacy,
        1,
        &[
            held.clone(),
            item(WAITING, "waiting", 1, flat.clone()),
            different.clone(),
        ],
    );
    live::WITHOUT_PORT_RULES.with(|flag| {
        flag.set(true);
        receive(&legacy, 2, &[held, item(WAITING, "waiting", 2,
            json!({"host":"api.test","port":444,"path_prefix":"","location":"authorization_bearer"})), different]);
        flag.set(false);
    });
    legacy.fenced_write(|tx| {
        tx.execute("UPDATE sync_state SET current_box=?1", [HERE])?;
        let inc: String = tx.query_row("SELECT incarnation FROM agent_secrets WHERE name='different'", [], |r| r.get(0))?;
        let scope = super::super::live::decode_create_scope("agent_api_key", &flat).unwrap();
        let different = SecretMaterial::ApiKey(b"not-the-kept-value".to_vec().into());
        let envelope = agent_secret::seal(&legacy.key, &inc, "different", &scope, &different).unwrap();
        tx.execute("UPDATE agent_secrets SET envelope=?1 WHERE name='different'", [envelope])?;
        tx.execute("INSERT INTO secret_grants
            (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,
             expires_at_ms,granted_at_ms,envelope_sha256)
            SELECT 'legacy','waiting',incarnation,'owner','head','head','scope','permanent',0,1,'digest'
            FROM agent_secrets WHERE name='waiting'", [])?;
        assert_eq!(tx.query_row("SELECT count(*) FROM secret_grants WHERE grant_id='legacy'", [], |r| r.get::<_, i64>(0))?, 1);
        Ok(())
    }).unwrap();
    EncryptedStore::migrate(&legacy.store).unwrap();
    legacy.store.with_conn(|conn| conn.execute_batch(
        "CREATE TRIGGER stop_backfill BEFORE INSERT ON secret_edit_initialization BEGIN
             SELECT RAISE(ABORT, 'fixture stops keyed open');
         END;
         CREATE TABLE observed_start (ready INTEGER NOT NULL);
         CREATE TRIGGER observe_start AFTER UPDATE OF recovery_id ON sync_state BEGIN
             INSERT INTO observed_start SELECT
                 EXISTS(SELECT 1 FROM secret_edit_initialization) AND
                 EXISTS(SELECT 1 FROM secret_grants WHERE grant_id='legacy' AND json_array_length(covered)=1) AND
                 EXISTS(SELECT 1 FROM agent_secrets WHERE name='held' AND held_version=1 AND held_item IS NOT NULL AND unproven=1) AND
                 EXISTS(SELECT 1 FROM agent_secrets WHERE name='different' AND held_version IS NULL AND held_item IS NULL);
         END;",
    )).unwrap();
    let sqlite = legacy.store;
    assert!(
        matches!(EncryptedStore::open(sqlite, key()), Err(error) if error.to_string().contains("fixture stops keyed open"))
    );

    let path = root.join("store.db");
    let conn = Connection::open(path).unwrap();
    for sql in [
        "SELECT count(*) FROM secret_edit_initialization",
        "SELECT count(*) FROM agent_secret_rules",
        "SELECT count(*) FROM observed_start",
    ] {
        assert_eq!(
            conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap(),
            0,
            "{sql}"
        );
    }
    conn.execute_batch("DROP TRIGGER stop_backfill").unwrap();
    drop(conn);
    let reopened = taxonomy_tests::reopen(&root, KEY);
    reopened.store.with_conn(|conn| {
        assert_eq!(conn.query_row("SELECT ready FROM observed_start", [], |r| r.get::<_, i64>(0))?, 1);
        assert_eq!(conn.query_row("SELECT count(*) FROM agent_secrets WHERE name='waiting' AND scope_json IS NOT NULL", [], |r| r.get::<_, i64>(0))?, 1);
        assert_eq!(conn.query_row("SELECT held_item FROM agent_secrets WHERE name=?1 AND held_version=?2", params!["held", 1], |r| r.get::<_, String>(0))?, HELD);
        Ok(())
    }).unwrap();
}
