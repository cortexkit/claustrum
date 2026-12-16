use std::fs;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use super::sync_conflict_fixture::{
    apply_copy, assert_no_material, expected_conflict, FIRST_MS, KEY_ID, SECRET_NAME,
};
use super::*;

fn empty_rig() -> Rig {
    let root = TestTempDir::new(format!("ck-sync-listing-{}", std::process::id()));
    let db_path = root.join("store.db");
    let sqlite = open_sqlite(&StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: db_path.to_str().unwrap().into(),
        },
    })
    .unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    let store =
        EncryptedStore::open(sqlite, MasterKey::from_bytes([SEED; MASTER_KEY_LEN])).unwrap();
    Rig::from_store(Arc::new(store), db_path, root, vec![])
}

async fn request(rig: &Rig, method: &str, params: Value) -> Value {
    let reply = rig.request(method, params).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    serde_json::from_slice(&reply.body).unwrap()
}

async fn listings(rig: &Rig) -> (Value, Value) {
    let secrets = request(rig, "secret.list", json!({})).await;
    let connectors = request(rig, "connectors.list", json!({})).await;
    for (body, rows, id, expected) in [
        (&secrets, "secrets", "name", SECRET_NAME),
        (&connectors, "rows", "id", KEY_ID),
    ] {
        let rows = body["result"][rows].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][id], expected);
        assert_no_material(&serde_json::to_string(rows).unwrap());
    }
    (secrets, connectors)
}

async fn signed_status(rig: &Rig) -> Value {
    let status = json!({"op":"admin.status","v":1});
    let body = request(rig, OP_ADMIN_OP, rig.signed_admin_params(&status).await).await;
    let row = &body["result"]["credentials"][0];
    assert_eq!(row["id"], KEY_ID);
    assert_no_material(&row.to_string());
    row.clone()
}

fn pin_key_row_metadata(rig: &Rig) {
    let db = rig.db();
    assert_eq!(
        db.execute(
            "UPDATE credentials SET incarnation = ?1, created_at_ms = ?2 WHERE credential_id = ?3",
            rusqlite::params!["ffeeddccbbaa99887766554433221100", FIRST_MS, KEY_ID]
        )
        .unwrap(),
        1
    );
}

#[tokio::test]
async fn sync_conflict_listing_desktop_routes_emit_pinned_samples() {
    let rig = empty_rig();
    rig.bind_desktop().await;
    apply_copy(&rig.store, 0);
    pin_key_row_metadata(&rig);
    let (single_secret, single_key) = listings(&rig).await;
    assert!(single_secret["result"]["secrets"][0]
        .get("sync_conflict")
        .is_none());
    assert!(single_key["result"]["rows"][0]
        .get("sync_conflict")
        .is_none());
    assert!(signed_status(&rig).await.get("sync_conflict").is_none());

    apply_copy(&rig.store, 1);
    let (mut duplicate_secret, duplicate_key) = listings(&rig).await;
    let secret_conflict = &duplicate_secret["result"]["secrets"][0]["sync_conflict"];
    let key_conflict = &duplicate_key["result"]["rows"][0]["sync_conflict"];
    assert_eq!(secret_conflict, &expected_conflict(true));
    assert_eq!(key_conflict, &expected_conflict(false));
    assert_eq!(signed_status(&rig).await["sync_conflict"], *key_conflict);

    let mut same_key_row = duplicate_key["result"]["rows"][0].clone();
    same_key_row
        .as_object_mut()
        .unwrap()
        .remove("sync_conflict");
    assert_eq!(same_key_row, single_key["result"]["rows"][0]);
    assert_ne!(
        duplicate_key["result"]["version"],
        single_key["result"]["version"]
    );

    let mut resolve = Vec::new();
    for (id, conflict) in [
        (format!("secret:{SECRET_NAME}"), secret_conflict),
        (format!("credential:{KEY_ID}"), key_conflict),
    ] {
        let params = json!({"id":id,"keep":conflict["candidates"][1]["item_id"]});
        let reply = request(&rig, "sync.resolve", params.clone()).await;
        assert_eq!(reply, json!({"result":{"status":"resolved"}}));
        resolve.push(exchange("sync.resolve", params, reply));
    }
    let (mut resolved_secret, resolved_key) = listings(&rig).await;
    assert!(resolved_secret["result"]["secrets"][0]
        .get("sync_conflict")
        .is_none());
    assert!(resolved_key["result"]["rows"][0]
        .get("sync_conflict")
        .is_none());
    assert!(signed_status(&rig).await.get("sync_conflict").is_none());
    assert_eq!(resolved_key, single_key);

    let before = &mut duplicate_secret["result"]["secrets"][0]["incarnation"];
    let after = &mut resolved_secret["result"]["secrets"][0]["incarnation"];
    assert_eq!(
        *before,
        single_secret["result"]["secrets"][0]["incarnation"]
    );
    assert_ne!(before, after);
    // Keep the live vault intact: the secret's envelope is bound to this id.
    *before = json!("00112233445566778899aabbccddeeff");
    *after = json!("00ffeeddccbbaa998877665544332211");

    let cases = json!({
        "duplicates":[
            exchange("secret.list", json!({}), duplicate_secret),
            exchange("connectors.list", json!({}), duplicate_key)
        ],
        "resolve":resolve,
        "resolved":[
            exchange("secret.list", json!({}), resolved_secret),
            exchange("connectors.list", json!({}), resolved_key)
        ]
    });
    pin_samples(&cases);
}

fn exchange(method: &str, params: Value, response: Value) -> Value {
    json!({"request":{"method":method,"params":params},"response":response})
}

fn pin_samples(cases: &Value) {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sync-conflict-listing-v1");
    let bytes = format!("{}\n", serde_json::to_string_pretty(cases).unwrap());
    let sums = format!("{:x}  cases.json\n", Sha256::digest(bytes.as_bytes()));
    for (name, contents) in [("cases.json", bytes), ("SHA256SUMS", sums)] {
        let path = dir.join(name);
        if std::env::var_os("CK_EMIT_SYNC_CONFLICT_LISTING_FIXTURES").is_some() {
            fs::write(path, contents).unwrap();
        } else {
            assert_eq!(fs::read(path).unwrap(), contents.as_bytes(), "{name}");
        }
    }
}
