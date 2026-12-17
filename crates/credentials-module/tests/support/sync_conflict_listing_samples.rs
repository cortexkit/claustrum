use std::fs;
use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use credentials_core::store::{SyncApplyOutcome, SyncReadContext};
use sha2::{Digest, Sha256};

use super::sync_conflict_fixture::{
    apply_copy, apply_copy_generation, assert_no_material, expected_conflict, FIRST_MS, KEY_ID,
    SECRET_NAME, THIRD_ITEM, THIRD_MS, THIRD_OWNER,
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
    let (secrets, connectors) = live_listings(rig).await;
    (
        legacy_listing(secrets, "secrets"),
        legacy_listing(connectors, "rows"),
    )
}

/// Keep historical listings byte-pinned as published, including the hash of the old rows.
fn legacy_listing(mut listing: Value, member: &str) -> Value {
    let rows = &mut listing["result"][member];
    for row in rows.as_array_mut().unwrap() {
        row.as_object_mut().unwrap().remove("sync");
    }
    if member == "rows" {
        let version = Sha256::digest(serde_json::to_vec(rows).unwrap());
        listing["result"]["version"] = json!(format!("{version:x}"));
    }
    listing
}

async fn live_listings(rig: &Rig) -> (Value, Value) {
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

fn reviewed(row: &Value) -> Value {
    json!(row["sync"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| { json!({"item_id":item["item_id"],"version":item["version"]}) })
        .collect::<Vec<_>>())
}

fn change_snapshot(rig: &Rig) -> (i64, i64, i64, impl Eq + std::fmt::Debug) {
    let (notes, retired, owned) = rig
        .db()
        .query_row(
            "SELECT (SELECT count(*) FROM sync_replace_notes),
                (SELECT count(*) FROM sync_retired_items),
                (SELECT count(*) FROM sync_owned_items)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    (notes, retired, owned, rig.store.audit_tip().unwrap())
}

#[tokio::test]
async fn sync_change_sets_real_handlers_refuse_stale_sets_and_emit_samples() {
    let mut cases = change_set_cases().await;
    pin_change_set_sample("sync-change-sets-v1.1", "changes.json", &cases, true);

    // The published v1 recording predates `statement_outdated`: project the
    // request without `items` back to the `not_found` it recorded, after checking
    // that this is the only case the projection changes.
    let error = &mut cases["missing"]["response"]["result"]["error"];
    assert_eq!(
        *error,
        json!({"class":"permanent","code":"statement_outdated",
            "message":credentials_core::agent_secret::STATEMENT_OUTDATED_MESSAGE})
    );
    *error = json!({"class":"permanent","code":"not_found",
        "message":"The requested item was not found."});
    assert!(cases.as_object_mut().unwrap().remove("unknown").is_some());
    pin_change_set_sample("sync-change-sets-v1", "changes.json", &cases, false);
}

/// Compare a change-set recording with its pinned file. `emit` lets
/// `CK_EMIT_SYNC_CHANGE_SET_FIXTURES` rewrite it; published legacy folders are
/// compare-only so a recording run cannot change them.
pub(super) fn pin_change_set_sample(folder: &str, name: &str, cases: &Value, emit: bool) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(folder)
        .join(name);
    let bytes = format!("{}\n", serde_json::to_string_pretty(cases).unwrap());
    if emit && std::env::var_os("CK_EMIT_SYNC_CHANGE_SET_FIXTURES").is_some() {
        fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(
            fs::read(&path).unwrap(),
            bytes.as_bytes(),
            "{}",
            path.display()
        );
    }
}

async fn change_set_cases() -> Value {
    let mut cases = json!({});
    for case in ["missing", "added", "raised", "conflict"] {
        let rig = empty_rig(case);
        rig.bind_desktop().await;
        apply_copy(&rig.store, 0);
        pin_key_row_metadata(&rig);
        let (mut secret, key) = live_listings(&rig).await;
        assert_eq!(
            key["result"]["rows"][0]["sync"]["items"],
            json!([{
                "item_id":"11111111111111111111111111111111", "version":1,
                "owner":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "created_at_ms":FIRST_MS, "in_use":true
            }])
        );
        let status = signed_status(&rig).await;
        assert_eq!(status["sync"], key["result"]["rows"][0]["sync"]);
        if case == "missing" {
            // The vault generates an incarnation for each materialized secret.
            secret["result"]["secrets"][0]["incarnation"] =
                json!("00112233445566778899aabbccddeeff");
            cases["single_version"] =
                json!({"credential":key,"secret":secret,"admin_status_row":status});
        }
        let mut op = json!({"op":"admin.remove","v":1,"id":KEY_ID});
        if case != "missing" {
            op["items"] = reviewed(&status);
        }
        match case {
            "added" | "conflict" => apply_copy(&rig.store, 1),
            "raised" => apply_copy_generation(&rig.store, KEY_ID, 0, 2),
            _ => {}
        }
        if case == "conflict" {
            op["items"] = reviewed(&signed_status(&rig).await);
        }
        let before = change_snapshot(&rig);
        let lists = live_listings(&rig).await;
        let code = match case {
            "conflict" => "sync_conflict_unresolved",
            "missing" => "statement_outdated",
            _ => "not_found",
        };
        if case == "missing" {
            // Admission comes first: an unstamped route and a signed request with
            // a wrong tag keep their own refusals for the synced name.
            rig.bind(EPOCH, Principal::Direct, None, None).await;
            let unstamped = rig.request("operator.op", op.clone()).await;
            assert_operator_carrier_required(unstamped.header.ty, &unstamped.body, "operator.op");
            rig.bind_desktop().await;
            let mut forged = rig.signed_admin_params(&op).await;
            forged["tag_hex"] = json!("0".repeat(64));
            let forged = rig.request(OP_ADMIN_OP, forged).await;
            assert_eq!(forged.header.ty, FrameType::Error);
            assert!(
                !String::from_utf8_lossy(&forged.body).contains("statement_outdated"),
                "{}",
                String::from_utf8_lossy(&forged.body)
            );
            assert_eq!(change_snapshot(&rig), before);
            // A signed secret delete without `items` gets the same code.
            let secret_delete = json!({"op":"admin.secret_delete","v":2,"name":SECRET_NAME});
            let refused = rig
                .request(OP_ADMIN_OP, rig.signed_admin_params(&secret_delete).await)
                .await;
            let refused: Value = serde_json::from_slice(&refused.body).unwrap();
            assert_eq!(refused["code"], "admin_refused");
            assert!(
                refused["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("statement_outdated/permanent"),
                "{refused}"
            );
            assert_eq!(change_snapshot(&rig), before);
        }
        let reply = request(&rig, "operator.op", op.clone()).await;
        assert_eq!(reply["result"]["error"]["code"], code);
        assert_eq!(reply["result"]["error"]["class"], "permanent");
        assert_eq!(change_snapshot(&rig), before);
        assert_eq!(live_listings(&rig).await, lists);
        let signed = rig
            .request(OP_ADMIN_OP, rig.signed_admin_params(&op).await)
            .await;
        assert_eq!(signed.header.ty, FrameType::Error);
        let signed: Value = serde_json::from_slice(&signed.body).unwrap();
        assert_eq!(signed["code"], "admin_refused");
        assert!(
            signed["message"].as_str().unwrap().contains(code),
            "{signed}"
        );
        assert_eq!(change_snapshot(&rig), before);
        cases[case] = exchange("operator.op", op.clone(), reply);

        if case == "conflict" {
            let resolve = json!({"id":format!("credential:{KEY_ID}"),"keep":op["items"][0]["item_id"],"candidates":op["items"]});
            assert_eq!(
                request(&rig, "sync.resolve", resolve).await,
                json!({"result":{"status":"resolved"}})
            );
        }
        if matches!(case, "missing" | "conflict") {
            op["items"] = reviewed(&signed_status(&rig).await);
            let removed = request(&rig, OP_ADMIN_OP, rig.signed_admin_params(&op).await).await;
            assert_eq!(
                removed,
                json!({"result":{"removed":true,"handles_deleted":0}})
            );
            assert!(rig.store.meta(KEY_ID).is_err());
            if case == "missing" {
                cases["delete"] = exchange(OP_ADMIN_OP, op, removed);
                assert_eq!(change_snapshot(&rig).0, 1);
                // Once removed, the same request without a set is an unknown name.
                let unknown = json!({"op":"admin.remove","v":1,"id":KEY_ID});
                let reply = request(&rig, "operator.op", unknown.clone()).await;
                assert_eq!(reply["result"]["error"]["code"], "not_found");
                cases["unknown"] = exchange("operator.op", unknown, reply);
            }
        }
    }
    assert_no_material(&cases.to_string());
    cases
}

#[tokio::test]
async fn sync_change_sets_start_requiring_review_when_the_computer_box_is_known() {
    let rig = empty_rig("activate-box");
    rig.bind_desktop().await;
    let record = credentials_core::record::VaultRecord::new_static(
        credentials_core::record::CredentialKind::ApiKey,
        "fixture",
        b"fixture-start".to_vec(),
        None,
    );
    rig.store.create(KEY_ID, &record).unwrap();
    assert!(signed_status(&rig).await.get("sync").is_none());
    let mut op = json!({"op":"admin.set_providers","v":2,"credential_id":KEY_ID,"mode":"set","provider_ids":["before-box"]});
    assert_eq!(
        request(&rig, "operator.op", op.clone()).await,
        json!({"result":{"provider_ids":["before-box"]}})
    );
    apply_copy_generation(&rig.store, "apikey:openai", 0, 1);
    let status = request(&rig, "operator.op", json!({"op":"admin.status","v":1})).await;
    let row = status["result"]["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == KEY_ID)
        .unwrap();
    assert_eq!(
        row["sync"]["items"][0]["owner"],
        "cccccccccccccccccccccccccccccccc"
    );
    assert_eq!(row["sync"]["items"][0]["in_use"], true);
    op["provider_ids"] = json!(["after-box"]);
    let before = change_snapshot(&rig);
    // The same request without `items` now targets a synced name: it is the form
    // that predates reviewed sets, so the client is told to update.
    assert_eq!(
        request(&rig, "operator.op", op.clone()).await["result"]["error"]["code"],
        "statement_outdated"
    );
    assert_eq!(change_snapshot(&rig), before);
    assert_eq!(rig.store.provider_ids(KEY_ID).unwrap(), ["before-box"]);
    op["items"] = reviewed(row);
    assert_eq!(
        request(&rig, "operator.op", op).await,
        json!({"result":{"provider_ids":["after-box"]}})
    );
}

#[tokio::test]
async fn sync_change_sets_notes_only_reviewed_items_when_a_retained_list_becomes_unreadable() {
    let rig = empty_rig("unreadable-retained-list");
    rig.bind_desktop().await;
    apply_copy(&rig.store, 0);
    apply_copy(&rig.store, 1);
    let unavailable_owner = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let cached: i64 = rig.db().query_row("SELECT count(*) FROM sync_live_peer_refs WHERE domain='credential' AND name=?1 AND owner=?2",
        [KEY_ID, unavailable_owner], |row| row.get(0)).unwrap();
    assert_eq!(cached, 1);
    let corrupted = rig
        .db()
        .execute(
            "UPDATE sync_retained_lists SET envelope=X'00' WHERE fingerprint=?1",
            [unavailable_owner],
        )
        .unwrap();
    assert_eq!(corrupted, 1);
    let status = signed_status(&rig).await;
    let reviewed = reviewed(&status);
    assert_eq!(
        reviewed,
        json!([{"item_id":"11111111111111111111111111111111","version":1}])
    );
    let op = json!({"op":"admin.remove","v":1,"id":KEY_ID,"items":reviewed});
    let reply = request(&rig, OP_ADMIN_OP, rig.signed_admin_params(&op).await).await;
    assert_eq!(
        reply,
        json!({"result":{"removed":true,"handles_deleted":0}})
    );
    let notes = {
        let db = rig.db();
        let mut query = db
            .prepare("SELECT item_id, version FROM sync_replace_notes ORDER BY item_id")
            .unwrap();
        query
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    assert_eq!(notes, [("11111111111111111111111111111111".into(), 1)]);
}

#[tokio::test]
async fn sync_change_sets_reclassify_is_atomic_on_conflict_and_works_after_resolve() {
    let rig = empty_rig("reclassify");
    rig.bind_desktop().await;
    let id = "apikey:openai";
    apply_copy_generation(&rig.store, id, 0, 1);
    apply_copy_generation(&rig.store, id, 1, 1);
    let other = credentials_core::record::VaultRecord::new_static(
        credentials_core::record::CredentialKind::ApiKey,
        "fixture",
        b"fixture-other".to_vec(),
        None,
    );
    rig.store.create("apikey:anthropic", &other).unwrap();
    rig.store
        .set_categories_audited(
            "apikey:anthropic",
            credentials_core::store::SetCategoryMode::Set,
            &["custom".into()],
            credentials_core::audit::AuditCtx::admin(credentials_core::audit::AuditOp::SetCategory),
        )
        .unwrap();
    let op = json!({"op":"admin.reclassify","v":2,"force":true});
    let before = change_snapshot(&rig);
    let refused = rig
        .request(OP_ADMIN_OP, rig.signed_admin_params(&op).await)
        .await;
    assert_eq!(refused.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&refused.body).unwrap();
    let message = body["message"].as_str().unwrap();
    assert!(
        message.contains("sync_conflict_unresolved") && message.contains("1 name"),
        "{body}"
    );
    assert_eq!(change_snapshot(&rig), before);
    assert_eq!(
        rig.store.categories("apikey:anthropic").unwrap(),
        ["custom"]
    );
    let resolved = request(
        &rig,
        "sync.resolve",
        json!({"id":format!("credential:{id}"),"keep":"11111111111111111111111111111111"}),
    )
    .await;
    assert_eq!(resolved, json!({"result":{"status":"resolved"}}));
    let updated = request(&rig, OP_ADMIN_OP, rig.signed_admin_params(&op).await).await;
    assert_eq!(updated["result"]["credentials_reclassified"], 2);
    assert_ne!(rig.store.categories(id).unwrap(), ["custom"]);
}
