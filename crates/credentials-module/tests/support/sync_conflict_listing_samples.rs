use std::fs;
use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use credentials_core::store::{SyncApplyOutcome, SyncReadContext};
use sha2::{Digest, Sha256};

use super::sync_conflict_fixture::{
    apply_copy, assert_no_material, expected_conflict, FIRST_MS, KEY_ID, SECRET_NAME, THIRD_ITEM,
    THIRD_MS, THIRD_OWNER,
};
use super::*;

fn empty_rig(case: &str) -> Rig {
    let root = TestTempDir::new(format!("ck-sync-listing-{case}-{}", std::process::id()));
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
    pin_samples(
        "sync-conflict-listing-v1",
        &resolve_samples(false, "v1").await,
    );
}

#[tokio::test]
async fn sync_conflict_listing_desktop_routes_emit_v1_1_samples() {
    pin_samples(
        "sync-conflict-listing-v1.1",
        &versioned_samples("v1.1").await,
    );
}

async fn versioned_samples(version: &str) -> Value {
    let mut cases = resolve_samples(true, version).await;
    let rig = empty_rig(&format!("{version}-stale"));
    rig.bind_desktop().await;
    apply_copy(&rig.store, 0);
    pin_key_row_metadata(&rig);
    apply_copy(&rig.store, 1);
    let (_, shown) = listings(&rig).await;
    assert_eq!(shown, cases["duplicates"][1]["response"]);
    let params = cases["resolve"][1]["request"]["params"].clone();

    apply_copy(&rig.store, 2);
    let before = listings(&rig).await;
    let audit = rig.store.audit_tip().unwrap();
    let refusal = request(&rig, "sync.resolve", params.clone()).await;
    assert_eq!(refusal["result"]["error"]["code"], "not_found");
    assert_eq!(refusal["result"]["error"]["class"], "permanent");
    let missing = request(
        &rig,
        "sync.resolve",
        json!({"id":params["id"],"keep":"f".repeat(32)}),
    )
    .await;
    assert_eq!(refusal, missing);
    let (secret, key) = listings(&rig).await;
    assert_eq!((&secret, &key), (&before.0, &before.1));
    assert_eq!(rig.store.audit_tip().unwrap(), audit);
    let mut expected = expected_conflict(false);
    expected["candidates"].as_array_mut().unwrap().push(json!({
        "item_id":THIRD_ITEM,"version":1,"owner":THIRD_OWNER,"created_at_ms":THIRD_MS
    }));
    assert_eq!(key["result"]["rows"][0]["sync_conflict"], expected);

    cases["stale_resolve"] = json!({
        "resolve": exchange("sync.resolve", params, refusal),
        "listed_after_refusal": exchange("connectors.list", json!({}), key)
    });
    cases
}

#[tokio::test]
async fn sync_conflict_listing_desktop_routes_emit_v1_2_samples() {
    let mut cases = versioned_samples("v1.2").await;
    let rig = empty_rig("v1.2-edited");
    rig.bind_desktop().await;
    apply_copy(&rig.store, 0);
    pin_key_row_metadata(&rig);
    apply_copy(&rig.store, 1);
    let (_, listed) = listings(&rig).await;
    assert_eq!(listed, cases["duplicates"][1]["response"]);
    let params = cases["resolve"][1]["request"]["params"].clone();
    let owner = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let item_id = "22222222222222222222222222222222";
    let list = json!({
        "kind":"list", "generation":"2", "items":[{
            "item_id":item_id, "owner":owner,
            "name":{"domain":"credential","id":KEY_ID}, "version":2,
            "created_at_ms":FIRST_MS + 1000,
            "value":{"kind":"api_key","payload":STANDARD.encode(b"fixture-key-edited-canary"),"provider_ids":[]}
        }], "notes":[],
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}
    });
    assert_eq!(
        rig.store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: owner,
                    stream_key: "fixture",
                    writer_box: owner,
                    own_box: "cccccccccccccccccccccccccccccccc",
                    generation: 2
                },
                &serde_json::to_vec(&list).unwrap()
            )
            .unwrap(),
        SyncApplyOutcome::Applied
    );
    let before = listings(&rig).await;
    let audit = rig.store.audit_tip().unwrap();
    let counts = || {
        let db = rig.db();
        [
            "sync_owned_items",
            "sync_retired_items",
            "sync_replace_notes",
        ]
        .map(|table| {
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
        })
    };
    let before_counts = counts();
    let refusal = request(&rig, "sync.resolve", params.clone()).await;
    assert_eq!(refusal["result"]["error"]["code"], "not_found");
    assert_eq!(refusal["result"]["error"]["class"], "permanent");
    let after = listings(&rig).await;
    assert_eq!(after, before);
    assert_eq!(rig.store.audit_tip().unwrap(), audit);
    assert_eq!(counts(), before_counts);
    let mut expected = expected_conflict(false);
    expected["candidates"][1]["version"] = json!(2);
    assert_eq!(after.1["result"]["rows"][0]["sync_conflict"], expected);
    assert_no_material(&after.1.to_string());
    cases["edited_resolve"] = json!({
        "listed_before_edit": exchange("connectors.list", json!({}), listed),
        "edited_candidate": {"item_id":item_id, "version":2},
        "resolve": exchange("sync.resolve", params, refusal),
        "listed_after_refusal": exchange("connectors.list", json!({}), after.1)
    });
    pin_samples("sync-conflict-listing-v1.2", &cases);
}

async fn resolve_samples(include_candidates: bool, version: &str) -> Value {
    let rig = empty_rig(version);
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
    let (mut duplicate_secret, mut duplicate_key) = listings(&rig).await;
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
        let mut params = json!({"id":id,"keep":conflict["candidates"][1]["item_id"]});
        if include_candidates {
            let mut pairs: Vec<_> = conflict["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|candidate| {
                    (
                        candidate["item_id"].as_str().unwrap(),
                        &candidate["version"],
                    )
                })
                .collect();
            pairs.sort_unstable_by_key(|&(id, _)| id);
            params["candidates"] = Value::Array(
                pairs
                    .into_iter()
                    .map(|(item_id, version)| json!({"item_id":item_id,"version":version}))
                    .collect(),
            );
        }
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

    if !include_candidates {
        // Project the older row shape and its inventory hash for the v1 recordings.
        for conflict in [
            &mut duplicate_secret["result"]["secrets"][0]["sync_conflict"],
            &mut duplicate_key["result"]["rows"][0]["sync_conflict"],
        ] {
            for candidate in conflict["candidates"].as_array_mut().unwrap() {
                candidate.as_object_mut().unwrap().remove("version");
            }
        }
        let rows = serde_json::to_vec(&duplicate_key["result"]["rows"]).unwrap();
        duplicate_key["result"]["version"] = json!(format!("{:x}", Sha256::digest(rows)));
    }

    json!({
        "duplicates":[
            exchange("secret.list", json!({}), duplicate_secret),
            exchange("connectors.list", json!({}), duplicate_key)
        ],
        "resolve":resolve,
        "resolved":[
            exchange("secret.list", json!({}), resolved_secret),
            exchange("connectors.list", json!({}), resolved_key)
        ]
    })
}

fn exchange(method: &str, params: Value, response: Value) -> Value {
    json!({"request":{"method":method,"params":params},"response":response})
}

fn pin_samples(versioned_dir: &str, cases: &Value) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(versioned_dir);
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
