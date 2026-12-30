use std::fs;
use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use credentials_core::store::{SyncApplyOutcome, SyncReadContext};
use sha2::{Digest, Sha256};

use super::sync_conflict_fixture::{
    apply_copy, apply_copy_generation, apply_later_version, assert_no_material, expected_conflict,
    FIRST_MS, KEY_ID, SECRET_NAME, THIRD_ITEM, THIRD_MS, THIRD_OWNER,
};
use super::*;

fn empty_rig(case: &str) -> Rig {
    let root = TestTempDir::new(format!("ck-sync-listing-{case}-{}", std::process::id()));
    let db_path = root.join("store.db");
    let sqlite = credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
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
    let mut secrets = request(rig, "secret.list", json!({})).await;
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
    crate::test_support::project_legacy_secret_list(&mut secrets["result"]);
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

#[tokio::test]
async fn a_name_that_waits_for_an_update_is_marked_and_every_change_is_refused() {
    let rig = empty_rig("update-needed");
    rig.bind_desktop().await;
    // A vault that has no federation member id yet refuses every secret.delete as unset up.
    rig.store
        .set_federation_self_member_audited(
            "fed-computer:cccccccccccccccccccccccccccccccc",
            credentials_core::audit::AuditCtx::admin(
                credentials_core::audit::AuditOp::FederationSelfSet,
            ),
        )
        .unwrap();
    apply_copy(&rig.store, 0);
    pin_key_row_metadata(&rig);
    apply_later_version(&rig.store);
    // Another computer's readable version is listed, but can't be chosen.
    apply_copy(&rig.store, 1);
    let (mut secrets, connectors) = live_listings(&rig).await;
    for row in [
        &secrets["result"]["secrets"][0],
        &connectors["result"]["rows"][0],
        &signed_status(&rig).await,
    ] {
        assert_eq!(row["sync"]["update_needed"], true);
        assert_eq!(row["sync"]["items"].as_array().unwrap().len(), 1);
        assert_eq!(row["sync"]["items"][0]["in_use"], false);
    }
    secrets["result"]["secrets"][0]["incarnation"] = json!("00112233445566778899aabbccddeeff");

    let before = change_snapshot(&rig);
    let items = reviewed(&connectors["result"]["rows"][0]);
    let mut refusals = Vec::new();
    for (method, params) in [
        (
            "operator.op",
            json!({"op":"admin.remove","v":1,"id":KEY_ID,"items":items}),
        ),
        (
            "sync.resolve",
            json!({"id":format!("credential:{KEY_ID}"),"keep":items[0]["item_id"]}),
        ),
        ("secret.delete", json!({"name":SECRET_NAME})),
    ] {
        let reply = request(&rig, method, params.clone()).await;
        let error = &reply["result"]["error"];
        assert_eq!(error["code"], "sync_update_needed", "{method}: {reply}");
        assert_eq!(error["class"], "permanent", "{method}");
        assert_eq!(
            error["detail"],
            json!({"causes":[{"code":"sync_update_needed","group":"update","started":"no"}]}),
            "{method}"
        );
        assert_eq!(
            error["message"],
            "This key was changed by a newer CortexKit on another of your computers. Update CortexKit here first.",
            "{method}"
        );
        refusals.push(exchange(method, params, reply));
    }
    assert_eq!(change_snapshot(&rig), before);
    let cases = json!({
        "listed":[
            exchange("secret.list", json!({}), secrets),
            exchange("connectors.list", json!({}), connectors)
        ],
        "refused":refusals
    });
    assert_no_material(&cases.to_string());
    assert!(!cases.to_string().contains("later_"));
    pin_samples("sync-update-needed-v1", &cases);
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
    let dir = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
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

const BILLING_KEY: &str = "apikey:openai:sync-billing";
const OWNER_BOX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RECEIVER_BOX: &str = "cccccccccccccccccccccccccccccccc";
const LATER_BOX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn billing_list(owner: &str, version: u64, value: Value) -> Value {
    let (item_id, created_at_ms) = if owner == OWNER_BOX {
        ("11111111111111111111111111111111", FIRST_MS)
    } else {
        ("22222222222222222222222222222222", FIRST_MS + 1000)
    };
    json!({
        "kind":"list", "generation":version.to_string(), "items":[{
            "item_id":item_id, "owner":owner, "name":{"domain":"credential","id":BILLING_KEY},
            "version":version, "created_at_ms":created_at_ms, "value":value
        }], "notes":[],
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}
    })
}

fn apply_billing_list(rig: &Rig, own_box: &str, writer_box: &str, list: &Value) {
    assert_eq!(
        rig.store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: writer_box,
                    stream_key: "fixture",
                    writer_box,
                    own_box,
                    generation: list["generation"].as_str().unwrap().parse().unwrap(),
                },
                &serde_json::to_vec(list).unwrap(),
            )
            .unwrap(),
        SyncApplyOutcome::Applied
    );
}

fn billing_items(rig: &Rig) -> Value {
    json!(rig
        .store
        .sync_items_for("credential", BILLING_KEY)
        .unwrap()
        .unwrap())
}

fn billing_value(rig: &Rig, version: u64) -> Value {
    let items = billing_items(rig);
    assert_eq!(items.as_array().unwrap().len(), 1);
    assert_eq!(items[0]["version"], version);
    let item_id = items[0]["item_id"].as_str().unwrap();
    let sealed_value = parity_sync_value(rig, item_id).expect("owned billing item");
    let mut value: Value = serde_json::from_slice(sealed_value.expose()).unwrap();
    // The recordings are older than the lineage, which names a random item of this rig.
    if let Some(lineage) = value.as_object_mut().unwrap().remove("lineage") {
        assert_eq!(lineage.as_str().map(str::len), Some(32));
    }
    value
}

fn set_billing_plan(tier: Option<&str>, since: Option<u64>) -> Value {
    let mut op = json!({"op":"admin.set_plan","v":2,"credential_id":BILLING_KEY,"plan_tier":tier});
    if let Some(since) = since {
        op["since_ms"] = json!(since);
    }
    op
}

fn set_billing_basis(basis: Option<&str>, allowance: Option<&str>) -> Value {
    let version = if allowance.is_some() { 3 } else { 2 };
    let mut op = json!({"op":"admin.set_charge_basis","v":version,"credential_id":BILLING_KEY,"charge_basis":basis});
    if let Some(amount) = allowance {
        op["allowance"] = json!({"amount":amount,"unit":"usd"});
    }
    op
}

async fn signed_billing_change(rig: &Rig, mut op: Value, expected: Value) {
    op["items"] = billing_items(rig);
    let reply = request(rig, OP_ADMIN_OP, rig.signed_admin_params(&op).await).await;
    assert_eq!(reply, json!({"result":expected}));
}

async fn billing_scoped_listing(rig: &Rig) -> Value {
    let reader = "sync-billing-reader";
    rig.store
        .create_read_grant_audited(
            "reserved",
            reader,
            credentials_core::SelectorKind::Exact,
            BILLING_KEY,
            GrantOperation::List,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    rig.bind(EPOCH, reserved(reader), None, None).await;
    request(rig, OP_LIST_SCOPED, json!({})).await
}

fn pin_billing_incarnation(rig: &Rig) {
    rig.db()
        .execute(
            "UPDATE credentials SET incarnation = ?1, created_at_ms = ?2 WHERE credential_id = ?3",
            rusqlite::params!["ffeeddccbbaa99887766554433221100", FIRST_MS, BILLING_KEY],
        )
        .unwrap();
}

fn pin_billing_observation(rig: &Rig) {
    rig.db()
        .execute(
            "UPDATE credential_plan_tiers SET observed_at_ms = ?1 WHERE credential_id = ?2",
            rusqlite::params![FIRST_MS, BILLING_KEY],
        )
        .unwrap();
}

#[tokio::test]
async fn synced_billing_metadata_reaches_receivers_and_the_earliest_copy_wins() {
    let sender = empty_rig("billing-sender");
    sender.bind_desktop().await;
    let mut empty = billing_list(RECEIVER_BOX, 1, Value::Null);
    empty["items"] = json!([]);
    apply_billing_list(&sender, OWNER_BOX, RECEIVER_BOX, &empty);
    sender
        .store
        .create(
            BILLING_KEY,
            &VaultRecord::new_static(
                CredentialKind::ApiKey,
                "fixture",
                b"public-sample".to_vec(),
                None,
            ),
        )
        .unwrap();
    let bare_value = billing_value(&sender, 1);
    assert!(bare_value.get("plan").is_none());
    assert!(bare_value.get("charge_basis").is_none());

    signed_billing_change(
        &sender,
        set_billing_plan(Some("plus"), Some(10)),
        json!({"plan_tier":"plus"}),
    )
    .await;
    signed_billing_change(
        &sender,
        set_billing_basis(Some("metered_api"), Some("5.00")),
        json!({"charge_basis":"metered_api","allowance":{"amount":"5.00","unit":"usd"}}),
    )
    .await;
    let value = billing_value(&sender, 3);
    assert_eq!(value["plan"], json!({"plan_tier":"plus","since_ms":10}));
    assert_eq!(
        value["charge_basis"],
        json!({"basis":"metered_api","allowance":{"amount":"5.00","unit":"usd"}})
    );
    let outgoing = billing_list(OWNER_BOX, 3, value.clone());

    let receiver = empty_rig("billing-receiver");
    apply_billing_list(
        &receiver,
        RECEIVER_BOX,
        OWNER_BOX,
        &billing_list(OWNER_BOX, 1, bare_value.clone()),
    );
    pin_billing_incarnation(&receiver);
    apply_billing_list(&receiver, RECEIVER_BOX, OWNER_BOX, &outgoing);
    pin_billing_observation(&receiver);
    let listing = billing_scoped_listing(&receiver).await;
    let row = &listing["result"]["credentials"][0];
    assert_eq!(row["id"], BILLING_KEY);
    assert_eq!(row["plan_tier"], "plus");
    assert_eq!(row["plan_tier_source"], "operator");
    assert_eq!(row["plan_tier_since_ms"], 10);
    assert_eq!(row["charge_basis_source"], "override");
    assert_eq!(row["charge_basis"], "metered_api");
    assert_eq!(
        row["charge_allowance"],
        json!({"amount":"5.00","unit":"usd"})
    );

    let merge = empty_rig("billing-merge");
    apply_billing_list(
        &merge,
        RECEIVER_BOX,
        LATER_BOX,
        &billing_list(LATER_BOX, 1, bare_value.clone()),
    );
    pin_billing_incarnation(&merge);
    let mut later = value;
    later["plan"] = json!({"plan_tier":"pro","since_ms":20});
    later["charge_basis"] = json!({"basis":"subscription_included"});
    let later_list = billing_list(LATER_BOX, 2, later);
    apply_billing_list(&merge, RECEIVER_BOX, LATER_BOX, &later_list);
    apply_billing_list(&merge, RECEIVER_BOX, OWNER_BOX, &outgoing);
    pin_billing_observation(&merge);
    merge.bind_desktop().await;
    let inventory = request(&merge, "connectors.list", json!({})).await;
    let merged = &inventory["result"]["rows"][0];
    assert!(merged.get("sync_conflict").is_none());
    assert_eq!(merged["sync"]["items"][0]["in_use"], true);
    assert_eq!(merged["sync"]["items"][1]["in_use"], false);
    let merge_listing = billing_scoped_listing(&merge).await;
    let merged_row = &merge_listing["result"]["credentials"][0];
    for field in [
        "plan_tier",
        "plan_tier_since_ms",
        "charge_basis",
        "charge_allowance",
    ] {
        assert_eq!(merged_row[field], row[field], "{field}");
    }
    pin_samples(
        "sync-conflict-listing-v1.3",
        &json!({
            "sync_list":outgoing,
            "receiver":row,
            "duplicate_merge":{"later_copy":later_list,"inventory":merged["sync"],"receiver":merged_row},
        }),
    );

    for (version, op, result) in [
        (
            4,
            set_billing_plan(Some("plus"), Some(11)),
            json!({"plan_tier":"plus"}),
        ),
        (
            5,
            set_billing_basis(Some("metered_api"), Some("4.00")),
            json!({"charge_basis":"metered_api","allowance":{"amount":"4.00","unit":"usd"}}),
        ),
        (6, set_billing_plan(None, None), json!({"plan_tier":null})),
        (
            7,
            set_billing_basis(None, None),
            json!({"charge_basis":null}),
        ),
    ] {
        signed_billing_change(&sender, op.clone(), result.clone()).await;
        // Repeating the same intent is not another version of the sync item.
        signed_billing_change(&sender, op, result).await;
        let next = billing_value(&sender, version);
        apply_billing_list(
            &receiver,
            RECEIVER_BOX,
            OWNER_BOX,
            &billing_list(OWNER_BOX, version, next),
        );
        let listing = request(&receiver, OP_LIST_SCOPED, json!({})).await;
        let row = &listing["result"]["credentials"][0];
        if version <= 5 {
            assert_eq!(row["plan_tier_since_ms"], 11);
            assert_eq!(row["plan_tier_observed_at_ms"], FIRST_MS);
        } else {
            assert!(row.get("plan_tier").is_none());
        }
        match version {
            4 => assert_eq!(row["charge_allowance"]["amount"], "5.00"),
            5 | 6 => assert_eq!(row["charge_allowance"]["amount"], "4.00"),
            _ => {
                assert!(row.get("charge_allowance").is_none());
                assert_ne!(row["charge_basis_source"], "override");
            }
        }
    }
    assert_eq!(billing_value(&sender, 7), bare_value);
}

#[tokio::test]
async fn synced_billing_metadata_requires_review_on_both_admin_carriers() {
    let mut cases = json!({});
    for (name, mut op, expected, field) in [
        (
            "plan",
            set_billing_plan(Some("plus"), Some(10)),
            json!({"plan_tier":"plus"}),
            "plan",
        ),
        (
            "basis",
            set_billing_basis(Some("subscription_included"), None),
            json!({"charge_basis":"subscription_included"}),
            "charge_basis",
        ),
        (
            "allowance",
            set_billing_basis(Some("metered_api"), Some("5.00")),
            json!({"charge_basis":"metered_api","allowance":{"amount":"5.00","unit":"usd"}}),
            "charge_basis",
        ),
    ] {
        let rig = empty_rig(name);
        rig.bind_desktop().await;
        let value =
            json!({"kind":"api_key","payload":STANDARD.encode(b"public-sample"),"provider_ids":[]});
        apply_billing_list(
            &rig,
            RECEIVER_BOX,
            OWNER_BOX,
            &billing_list(OWNER_BOX, 1, value.clone()),
        );
        let old_items = billing_items(&rig);
        apply_billing_list(
            &rig,
            RECEIVER_BOX,
            OWNER_BOX,
            &billing_list(OWNER_BOX, 2, value),
        );
        let before = change_snapshot(&rig);
        for (items, code) in [(None, "statement_outdated"), (Some(old_items), "not_found")] {
            let mut attempted = op.clone();
            if let Some(items) = items {
                attempted["items"] = items;
            }
            let reply = request(&rig, "operator.op", attempted.clone()).await;
            assert_eq!(reply["result"]["error"]["code"], code);
            assert_eq!(reply["result"]["error"]["class"], "permanent");
            let signed = rig
                .request(OP_ADMIN_OP, rig.signed_admin_params(&attempted).await)
                .await;
            assert_eq!(signed.header.ty, FrameType::Error);
            let signed: Value = serde_json::from_slice(&signed.body).unwrap();
            assert_eq!(signed["code"], "admin_refused");
            assert!(signed["message"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{code}/permanent")));
            assert_eq!(change_snapshot(&rig), before);
            cases[name][code] = exchange("operator.op", attempted, reply);
        }
        let mut malformed = op.clone();
        malformed["items"] = json!([]);
        let reply = request(&rig, "operator.op", malformed).await;
        assert_eq!(reply["result"]["error"]["code"], "invalid_params");
        assert_eq!(change_snapshot(&rig), before);

        op["items"] = billing_items(&rig);
        assert_eq!(
            request(&rig, "operator.op", op).await,
            json!({"result":expected})
        );
        assert_eq!(change_snapshot(&rig).0, 1, "the peer version was replaced");
        assert_ne!(
            billing_items(&rig)[0]["item_id"],
            "11111111111111111111111111111111"
        );
        assert!(billing_value(&rig, 1).get(field).is_some());
    }
    assert_no_material(&cases.to_string());
    pin_change_set_sample("sync-change-sets-v1.2", "billing.json", &cases, true);
    let sums = format!(
        "{:x}  billing.json\n",
        Sha256::digest(format!(
            "{}\n",
            serde_json::to_string_pretty(&cases).unwrap()
        ))
    );
    let path = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/sync-change-sets-v1.2/SHA256SUMS");
    if std::env::var_os("CK_EMIT_SYNC_CHANGE_SET_FIXTURES").is_some() {
        fs::write(path, sums).unwrap();
    } else {
        assert_eq!(fs::read(path).unwrap(), sums.as_bytes());
    }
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
    let path = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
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

#[tokio::test]
async fn a_synced_cloudflare_key_is_listed_and_served_with_its_account_id() {
    const ID: &str = "apikey:cloudflare-workers-ai";
    const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";
    let receiver = empty_rig("account-id-receiver");
    let mut list = billing_list(
        OWNER_BOX,
        1,
        json!({"kind":"api_key","payload":STANDARD.encode("public-sample"),
            "categories":["llm-provider"],"provider_ids":[],"account_id":ACCOUNT}),
    );
    list["items"][0]["name"]["id"] = json!(ID);
    apply_billing_list(&receiver, RECEIVER_BOX, OWNER_BOX, &list);
    let reader = "sync-account-id-reader";
    for operation in [GrantOperation::List, GrantOperation::Read] {
        receiver
            .store
            .create_read_grant_audited(
                "reserved",
                reader,
                credentials_core::SelectorKind::Exact,
                ID,
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    receiver.bind(EPOCH, reserved(reader), None, None).await;
    let listing = request(&receiver, OP_LIST_SCOPED, json!({})).await;
    assert_eq!(listing["result"]["credentials"][0]["id"], ID);
    assert_eq!(listing["result"]["credentials"][0]["account_id"], ACCOUNT);
    let served = request(&receiver, OP_GET_SCOPED, json!({"credential_id":ID})).await;
    assert_eq!(served["result"]["account_id"], ACCOUNT);
}
