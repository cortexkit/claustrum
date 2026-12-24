//! Producer and semantic guards for the `manage-resolve-after-v1` sample set: what
//! a phone sees in `connectors.list` before and after `manage.sync_resolve` when it
//! keeps this computer's own version, when it keeps another computer's version,
//! and when it resends that request after its reply was lost. Recorded through the
//! `manage-phone-v1` rig, phone caller and recorder so both sets come from the same
//! real phone-route handlers.

use super::*;

const SET: &str = "manage-resolve-after-v1";
const OWN_ITEM: &str = "<item_id:own>";
const PEER_A_ITEM: &str = "<item_id:peer-a>";
const PEER_B_ITEM: &str = "<item_id:peer-b>";
const NEW_ITEM: &str = "<item_id:new>";

/// Wall-clock times the vault stamps for this computer's owned items while the
/// fixture is built, set to a fixed value so only ids vary between runs.
fn pin_times(rig: &Rig) {
    let db = rusqlite::Connection::open(&rig.db).unwrap();
    for sql in [
        "UPDATE sync_owned_items SET created_at_ms = ?1",
        "UPDATE credentials SET created_at_ms = ?1",
    ] {
        db.execute(sql, [FIXED_MS]).unwrap();
    }
}

/// `connectors.list` on the bound production phone route through the daemon's
/// route dispatcher: return this fixture key's row and remember its incarnation.
async fn read_key_row(rig: &Rig, caller: &federation::RouteCaller, record: &mut Recorder) -> Value {
    pin_times(rig);
    let reply = dispatch(
        (&rig.surface, &rig.admin),
        caller.clone(),
        (CHANNEL, EPOCH),
        LIST,
        &json!({}),
    )
    .await;
    assert_eq!(reply["frame"], "Response", "{reply}");
    let result = &reply["body"]["result"];
    assert!(result.get("error").is_none(), "{result}");
    let row = result["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == ID)
        .unwrap_or_else(|| panic!("no {ID} row in {result}"))
        .clone();
    assert!(
        row.get("permission_labels").is_some(),
        "a phone-route connectors.list row carries permission_labels: {row}"
    );
    record.remember(row["incarnation"].as_str().unwrap());
    row
}

/// The `item_id` of this computer's own item in `row`'s `sync.items` (the item
/// owned by the box `sync_box_owners` maps to this computer rather than a member).
fn own_item_id(rig: &Rig, row: &Value) -> String {
    let owners = rig.store.sync_box_owners().unwrap();
    let own: Vec<&Value> = row["sync"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| owners.get(item["owner"].as_str().unwrap()) == Some(&None))
        .collect();
    assert_eq!(own.len(), 1, "expected one own sync item in {row}");
    own[0]["item_id"].as_str().unwrap().to_owned()
}

/// The `item_id`s of peer-owned items in `row`'s `sync.items`.
fn peer_item_ids(rig: &Rig, row: &Value) -> Vec<String> {
    let owners = rig.store.sync_box_owners().unwrap();
    row["sync"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| owners.get(item["owner"].as_str().unwrap()) != Some(&None))
        .map(|item| item["item_id"].as_str().unwrap().to_owned())
        .collect()
}

/// The `manage.sync_resolve` body a phone builds from `row`: `id`, `keep`, and the
/// listed `sync.items` as `{item_id, version}` (already sorted by `item_id`).
fn resolve_params(row: &Value, keep: &str) -> Value {
    let candidates: Vec<Value> = row["sync"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| json!({"item_id": item["item_id"], "version": item["version"]}))
        .collect();
    json!({"id": format!("credential:{ID}"), "keep": keep, "candidates": candidates})
}

/// Replace `sync.items` and `candidates` element order with order by the recorded
/// `item_id` (and `created_at_ms` where the member carries it, as `sync_conflict`
/// candidates do), so placeholders never inherit an order of random real ids.
fn sort_recorded_lists(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(sort_recorded_lists),
        Value::Object(members) => {
            if let Some(Value::Array(items)) = members.get_mut("items") {
                if items.iter().all(|item| item.get("item_id").is_some()) {
                    items.sort_by(|a, b| a["item_id"].as_str().cmp(&b["item_id"].as_str()));
                }
            }
            if let Some(Value::Array(items)) = members.get_mut("candidates") {
                if items.iter().all(|item| item.get("item_id").is_some()) {
                    items.sort_by(|a, b| {
                        (a["created_at_ms"].as_i64(), a["item_id"].as_str())
                            .cmp(&(b["created_at_ms"].as_i64(), b["item_id"].as_str()))
                    });
                }
            }
            members.values_mut().for_each(sort_recorded_lists);
        }
        _ => {}
    }
}

fn corpus_case<'a>(corpus: &'a Value, name: &str) -> &'a Value {
    corpus["cases"]
        .as_array()
        .unwrap_or_else(|| panic!("cases must be an array: {corpus}"))
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("no {name} case in {corpus}"))
}

/// Check the case shape shared by all three cases: method, reply frame, and the
/// fixture key's scrubbed row shape.
fn assert_case_envelope(case: &Value) {
    assert_eq!(case["request"]["method"], json!(SYNC_RESOLVE), "{case}");
    assert_eq!(case["reply"]["frame"], json!("Response"), "{case}");
    for row in [&case["row_before"], &case["row_after"]] {
        assert_eq!(row["id"], json!(ID), "{row}");
        assert!(row.get("permission_labels").is_some(), "{row}");
        assert_eq!(
            row["incarnation"],
            json!(INCARNATION),
            "incarnations are scrubbed: {row}"
        );
    }
}

/// Check that a request built from `row_before` sends that row's `sync.items` as
/// `candidates`, sorted by `item_id`, with `keep` among them. Holds for cases (a)
/// and (b); case (c) deliberately resends an older request.
fn assert_reviewed_request_matches_before(case: &Value) {
    assert_case_envelope(case);
    let params = &case["request"]["params"];
    assert_eq!(
        params["id"],
        json!(format!("credential:{ID}")),
        "the request names the fixture key: {params}"
    );
    let sent = params["candidates"].as_array().unwrap();
    let pairs: Vec<(String, u64)> = sent
        .iter()
        .map(|item| {
            assert_eq!(item.as_object().unwrap().len(), 2, "{item}");
            (
                item["item_id"].as_str().unwrap().to_owned(),
                item["version"].as_u64().unwrap(),
            )
        })
        .collect();
    let mut sorted = pairs.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(
        pairs, sorted,
        "candidates sorted by unique item_id: {params}"
    );

    let listed: Vec<(String, u64)> = case["row_before"]["sync"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["item_id"].as_str().unwrap().to_owned(),
                item["version"].as_u64().unwrap(),
            )
        })
        .collect();
    let mut listed_sorted = listed.clone();
    listed_sorted.sort();
    assert_eq!(
        listed, listed_sorted,
        "sync.items sorted by item_id: {case}"
    );
    assert_eq!(
        pairs, listed,
        "sent candidates are the row's sync.items: {case}"
    );
    assert!(
        sent.iter().any(|item| item["item_id"] == params["keep"]),
        "keep is one of the candidates: {params}"
    );
}

/// Guard the properties case (a) and case (b) exist to teach: keeping an owned item
/// raises its version under the same `item_id`, keeping a peer's item mints a new
/// `item_id` at version 1 that is no candidate's id, and no placeholder stands for
/// two different item ids. Fails if case (b)'s after-row reuses a candidate's id.
fn assert_kept_versions_follow_their_item_id_rule(corpus: &Value) {
    let own = corpus_case(corpus, "keep_own");
    assert_reviewed_request_matches_before(own);
    let own_before_items = own["row_before"]["sync"]["items"].as_array().unwrap();
    assert_eq!(own_before_items.len(), 2, "{own}");
    assert_eq!(
        own["row_before"]["sync_conflict"]["candidates"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "{own}"
    );
    assert!(own.get("confirm").is_some(), "{own}");
    assert_eq!(own["reply"]["body"]["result"]["status"], json!("resolved"));
    assert!(
        own["row_after"].get("sync_conflict").is_none(),
        "choice closed after (a): {own}"
    );
    let own_after_items = own["row_after"]["sync"]["items"].as_array().unwrap();
    assert_eq!(own_after_items.len(), 1, "{own}");
    assert_eq!(
        own_after_items[0]["item_id"], own["request"]["params"]["keep"],
        "(a) keeps this computer's own item_id"
    );
    let own_before_version = own_before_items
        .iter()
        .find(|item| item["item_id"] == own_after_items[0]["item_id"])
        .unwrap()["version"]
        .as_u64()
        .unwrap();
    assert_eq!(
        own_after_items[0]["version"].as_u64().unwrap(),
        own_before_version + 1,
        "(a) raises the kept item's version by one"
    );

    let peer = corpus_case(corpus, "keep_other_computer");
    assert_reviewed_request_matches_before(peer);
    let peer_before_items = peer["row_before"]["sync"]["items"].as_array().unwrap();
    assert_eq!(peer_before_items.len(), 2, "{peer}");
    assert_eq!(
        peer["row_before"]["sync_conflict"]["candidates"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "{peer}"
    );
    assert!(peer.get("confirm").is_some(), "{peer}");
    assert_eq!(peer["reply"]["body"]["result"]["status"], json!("resolved"));
    assert!(
        peer["row_after"].get("sync_conflict").is_none(),
        "choice closed after (b): {peer}"
    );
    let peer_after_items = peer["row_after"]["sync"]["items"].as_array().unwrap();
    assert_eq!(peer_after_items.len(), 1, "{peer}");
    let after_id = peer_after_items[0]["item_id"].as_str().unwrap();
    let mut candidate_ids: Vec<&str> = peer_before_items
        .iter()
        .map(|item| item["item_id"].as_str().unwrap())
        .collect();
    candidate_ids.sort_unstable();
    candidate_ids.dedup();
    assert_eq!(candidate_ids.len(), 2, "distinct candidates: {peer}");
    assert!(
        !candidate_ids.contains(&after_id),
        "(b) after-row must not reuse a candidate's item id ({after_id}): {peer}"
    );
    assert_eq!(
        peer_after_items[0]["version"],
        json!(1),
        "(b) mints an item at version 1: {peer}"
    );
    assert_eq!(peer_after_items[0]["in_use"], json!(true), "{peer}");
    assert_ne!(
        own_after_items[0]["item_id"], peer_after_items[0]["item_id"],
        "the own item and the newly minted item have distinct placeholders"
    );

    fn collect_item_ids(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Object(members) => {
                if let Some(id) = members.get("item_id").and_then(Value::as_str) {
                    found.push(id.to_owned());
                }
                members.values().for_each(|v| collect_item_ids(v, found));
            }
            Value::Array(items) => items.iter().for_each(|v| collect_item_ids(v, found)),
            _ => {}
        }
    }
    let mut all_ids = Vec::new();
    collect_item_ids(corpus, &mut all_ids);
    all_ids.sort();
    all_ids.dedup();
    assert_eq!(
        all_ids.len(),
        4,
        "four distinct item ids (own, two peer items, newly minted), never collapsed to one placeholder: {all_ids:?}"
    );
}

/// Guard case (c): the exact request of (b) resent after (b) leaves the row
/// unchanged and answers without prompting. Fails if case (c) changes the row.
fn assert_retry_leaves_the_row_unchanged(corpus: &Value) {
    let peer = corpus_case(corpus, "keep_other_computer");
    let retry = corpus_case(corpus, "retry_after_lost_reply");
    assert_case_envelope(retry);
    assert_eq!(
        retry["request"], peer["request"],
        "case (c) resends case (b)'s exact request"
    );
    assert_eq!(
        retry["row_before"], peer["row_after"],
        "case (c) starts from the row (b) produced"
    );
    assert_eq!(
        retry["row_after"], retry["row_before"],
        "case (c) must leave the row unchanged"
    );
    assert_eq!(
        retry["row_after"], peer["row_after"],
        "case (c)'s after-row equals case (b)'s after-row"
    );
    assert_ne!(
        peer["row_after"], peer["row_before"],
        "positive control: (b) itself changed the row, so (c)'s equality is not vacuous"
    );
    assert_eq!(
        retry["reply"]["body"]["result"]["error"]["code"],
        json!("not_found")
    );
    assert_eq!(
        retry["reply"]["body"]["result"]["error"]["class"],
        json!("permanent")
    );
    assert!(
        retry.get("confirm").is_none(),
        "a retry after the choice is closed never asks the phone to confirm: {retry}"
    );
}

#[tokio::test]
async fn manage_phone_resolve_after_samples_are_producer_generated_and_pinned() {
    let mut record = Recorder::default();
    let rig = rig(180);
    rig.store
        .set_federation_self_member_audited(
            &this_computer(),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    // This computer writes the key first, so its own sync item backs the row.
    key(&rig.store);
    apply_copy_generation(&rig.store, ID, 0, 1);
    let caller = bind_phone_route(&rig);

    let row_before_a = read_key_row(&rig, &caller, &mut record).await;
    let own_real = own_item_id(&rig, &row_before_a);
    let peers_a = peer_item_ids(&rig, &row_before_a);
    assert_eq!(peers_a.len(), 1, "{row_before_a}");
    let peer_a_real = peers_a[0].clone();
    let params_a = resolve_params(&row_before_a, &own_real);
    let given_a =
        "Two computers saved different values; keep this computer's own version; the phone confirms.";
    let mut case_a = from_phone(&rig, given_a, SYNC_RESOLVE, params_a).await;
    assert_eq!(
        case_a["reply"]["body"]["result"]["status"],
        json!("resolved")
    );
    let row_after_a = read_key_row(&rig, &caller, &mut record).await;
    assert_eq!(
        own_item_id(&rig, &row_after_a),
        own_real,
        "unscrubbed: (a) keeps the owned item id"
    );
    assert_eq!(
        row_after_a["incarnation"], row_before_a["incarnation"],
        "unscrubbed: (a) keeps incarnation"
    );
    assert_ne!(row_after_a, row_before_a, "unscrubbed: (a) changes the row");
    case_a["row_before"] = row_before_a;
    case_a["row_after"] = row_after_a;
    record.case("keep_own", case_a);

    // Another computer's different value opens a new same-name choice on the row.
    apply_copy_generation(&rig.store, ID, 1, 1);
    let row_before_b = read_key_row(&rig, &caller, &mut record).await;
    let peers_b = peer_item_ids(&rig, &row_before_b);
    assert_eq!(peers_b.len(), 1, "{row_before_b}");
    let peer_b_real = peers_b[0].clone();
    let params_b = resolve_params(&row_before_b, &peer_b_real);
    let given_b = "Keep the other computer's version; the phone confirms (the reply is then lost).";
    let mut case_b = from_phone(&rig, given_b, SYNC_RESOLVE, params_b.clone()).await;
    assert_eq!(
        case_b["reply"]["body"]["result"]["status"],
        json!("resolved")
    );
    let row_after_b = read_key_row(&rig, &caller, &mut record).await;
    assert_eq!(
        row_after_b["incarnation"], row_before_b["incarnation"],
        "unscrubbed: (b) keeps incarnation"
    );
    let minted_real = own_item_id(&rig, &row_after_b);
    assert!(
        minted_real != own_real && minted_real != peer_b_real && minted_real != peer_a_real,
        "unscrubbed: (b) mints a brand-new item id: {minted_real}"
    );
    case_b["row_before"] = row_before_b;
    case_b["row_after"] = row_after_b.clone();
    record.case("keep_other_computer", case_b);

    // (b)'s reply was lost on the way to the phone: send (b)'s exact request again.
    let row_before_c = read_key_row(&rig, &caller, &mut record).await;
    assert_eq!(row_before_c, row_after_b, "no change between (b) and (c)");
    let audit_before = audit_len(&rig.store);
    let given_c =
        "The reply to the previous request was lost; the phone sends the same request again.";
    let mut case_c = from_phone(&rig, given_c, SYNC_RESOLVE, params_b).await;
    assert_eq!(
        audit_len(&rig.store),
        audit_before,
        "(c) must write no audit record"
    );
    let row_after_c = read_key_row(&rig, &caller, &mut record).await;
    assert_eq!(
        row_after_c, row_after_b,
        "unscrubbed: (c) leaves the row unchanged"
    );
    case_c["row_before"] = row_before_c;
    case_c["row_after"] = row_after_c;
    record.case("retry_after_lost_reply", case_c);

    let id_map = [
        (own_real.as_str(), OWN_ITEM),
        (peer_a_real.as_str(), PEER_A_ITEM),
        (peer_b_real.as_str(), PEER_B_ITEM),
        (minted_real.as_str(), NEW_ITEM),
    ];
    let mut corpus = json!({
        "v": "ck-manage-resolve-after-samples/v1",
        "list_request": {"method": LIST, "params": {}},
        "cases": std::mem::take(&mut record.cases),
    });
    scrub(&mut corpus, &record.incarnations, INCARNATION);
    for (real, placeholder) in &id_map {
        scrub(&mut corpus, &[(*real).to_owned()], placeholder);
    }
    sort_recorded_lists(&mut corpus);

    assert_kept_versions_follow_their_item_id_rule(&corpus);
    assert_retry_leaves_the_row_unchanged(&corpus);

    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    for (real, _) in &id_map {
        assert!(
            !bytes.contains(real),
            "unscrubbed item id {real} in {bytes}"
        );
    }
    assert_no_material(&bytes);
    assert!(!bytes.contains(std::str::from_utf8(KEY_CANARY).unwrap()));
    assert!(!bytes.contains(TOKEN_CANARY));
    assert!(!bytes.contains("home_computer_name"));

    pin_set(
        SET,
        &[
            (
                "README.md",
                include_bytes!("../fixtures/manage-resolve-after-v1/README.md"),
            ),
            ("cases.json", bytes.as_bytes()),
        ],
    );
}

/// Guard for the mistake where (b)'s after-row reuses a candidate's `item_id`, and
/// for collapsing distinct item ids onto one placeholder. Runs on the pinned file.
#[test]
fn manage_phone_resolve_after_b_mints_a_new_item_id() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../fixtures/manage-resolve-after-v1/cases.json"
    ))
    .unwrap();
    assert_kept_versions_follow_their_item_id_rule(&corpus);
}

/// Guard for the mistake where the retry in (c) changes the row or asks the phone
/// again. Runs on the pinned file.
#[test]
fn manage_phone_resolve_after_c_retry_leaves_row_unchanged() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../fixtures/manage-resolve-after-v1/cases.json"
    ))
    .unwrap();
    assert_retry_leaves_the_row_unchanged(&corpus);
}
