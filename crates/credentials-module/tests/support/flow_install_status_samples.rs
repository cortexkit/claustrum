//! Status snapshots recorded on the same fleet vault rigs as the connection samples.

use super::*;
use crate::secret_use::serve_flow_install_status;
use credentials_core::{admin_approval::ApprovalGuard, catalog::PROVIDER_CATALOG};
use subc_protocol::Principal;

const STATUS: &str = "secret.flow_install_status";
const SET: &str = "flow-install-status-v1";

fn basal() -> Principal {
    Principal::Reserved {
        module_id: "basal".into(),
    }
}

fn params() -> Value {
    let flow = &connection_request("anthropic")["flow"];
    json!({"flow_install_id": flow["install_id"], "flow_version": flow["version"],
        "flow_code_hash": flow["code_hash"]})
}

pub(super) fn status(rig: &Rig, request: &Value, now: i64) -> Value {
    let UseAnswer::Reply(reply) =
        serve_flow_install_status(&rig.store, Some(&basal()), request, || now)
    else {
        panic!("expected a status reply for {request}");
    };
    reply
}

fn status_case(name: &str, at: i64, route: &str, reply: Value) -> Value {
    json!({"case": name, "at_ms": at, "route": route, "method": STATUS,
        "request": params(), "reply": reply})
}

fn snapshot(rig: &Rig, name: &str, now: i64) -> Value {
    status_case(name, now, "reserved:basal", status(rig, &params(), now))
}

fn signed_record(reply: &Value, key: &SigningKey) -> Vec<u8> {
    let grant = &reply["grant"];
    sign_filed_grant(
        &decoded(&grant["record_b64url"]),
        &decoded(&grant["payload_b64url"]),
        key,
    )
}

fn bind_anthropic(rig: &Rig) -> &'static str {
    let id = PROVIDER_CATALOG
        .api_key_provider("anthropic")
        .unwrap()
        .default_id;
    rig.store
        .create_login_key_with_connect_ref(
            PROVIDER_CATALOG,
            id,
            &record(),
            "new-key",
            "sample",
            None,
            ApprovalGuard::EXEMPT,
        )
        .unwrap();
    id
}

async fn mixed() -> [Value; 4] {
    let mut answers = Answers::new().await;
    answers.now = NOW;
    let rig = &answers.f.rig;
    init(rig, true);
    let empty = snapshot(rig, "empty", NOW);
    let saved = saved_key_ask(rig, 0x0202_0001);
    let entry = ask_entry(rig, &connection_request("anthropic"), 1);
    assert_statement(&entry, CONNECT_V2, Some("fleet"));
    let pending = snapshot(rig, "pending", NOW);

    approve_desktop(rig, &entry).await;
    bind_anthropic(rig);
    let good = signed_record(&saved["reply"], &answers.device);
    let other = signed_record(&saved["reply"], &device_key(77));
    let (state, reason) = answers.deliver(&with_wrong_signature(&good, &other)).await;
    assert_eq!(
        (state, reason.as_deref()),
        (ResultState::Refused, Some("signature_invalid"))
    );
    let partial = snapshot(rig, "partial", NOW);

    assert_eq!(answers.deliver(&good).await, (ResultState::Applied, None));
    let granted = snapshot(rig, "all-granted", NOW);
    [empty, pending, partial, granted]
}

async fn approve_anthropic_connection() -> Rig {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    init(&rig, true);
    let entry = ask_entry(&rig, &connection_request("anthropic"), 1);
    approve_desktop(&rig, &entry).await;
    rig
}

async fn connect_readiness() -> [Value; 4] {
    let rig = approve_anthropic_connection().await;
    let unbound = snapshot(&rig, "connect-approved-unbound", NOW);
    assert_eq!(unbound["reply"], connect_status("pending", None));

    let id = bind_anthropic(&rig);
    let bound = snapshot(&rig, "connect-bound", NOW);
    assert_eq!(bound["reply"], connect_status("granted", Some(true)));

    rig.store.mark_needs_reauth_retaining_intent(id).unwrap();
    let unavailable = snapshot(&rig, "connect-bound-key-unavailable", NOW);
    assert_eq!(unavailable["reply"], connect_status("pending", Some(true)));

    rig.store
        .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    let removed = snapshot(&rig, "connect-bound-key-removed", NOW);
    assert_eq!(removed["reply"], connect_status("ended", Some(true)));
    bind_anthropic(&rig);
    assert_eq!(status(&rig, &params(), NOW), removed["reply"]);
    [unbound, bound, unavailable, removed]
}

fn connect_status(state: &str, bound: Option<bool>) -> Value {
    let mut item = json!({"kind": "connect", "name": "anthropic", "state": state});
    if let Some(bound) = bound {
        item["bound"] = json!(bound);
    }
    json!({"items": [item]})
}

async fn connections_with_the_same_provider() -> Value {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    init(&rig, true);
    let mut subc = ScriptedSubc::attach(&rig);
    let first = ask_entry(&rig, &connection_request("anthropic"), 1);
    approve_desktop_with(&rig, &first, &mut subc).await;

    let mut another = connection_request("anthropic");
    another["name"] = json!("anthropic-other");
    another["connect_ref"] = json!("other-key");
    // A grant admits one connection per provider per flow id; status groups by install.
    another["flow"]["flow_id"] = json!("another-fetch");
    let entry = ask_entry(&rig, &another, 2);
    approve_desktop_with(&rig, &entry, &mut subc).await;

    bind_anthropic(&rig);
    let distinct = snapshot(&rig, "connect-same-provider-distinct-refs", NOW);
    assert_eq!(
        distinct["reply"]["items"],
        json!([
            {"kind": "connect", "name": "anthropic", "state": "granted", "bound": true},
            {"kind": "connect", "name": "anthropic-other", "state": "pending"}
        ])
    );
    distinct
}

fn expired_preparation() -> Value {
    let rig = Rig::new(vec![]);
    init(&rig, true);
    let saved = saved_key_ask(&rig, 0x0202_0010);
    let deadline = saved["reply"]["deliver_until_ms"].as_i64().unwrap();
    let audit_count = || {
        rig.db()
            .query_row("SELECT count(*) FROM audit_log", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    let before = audit_count();
    assert_eq!(
        status(&rig, &params(), deadline)["items"][0]["state"],
        "pending"
    );
    let ended = snapshot(&rig, "ended", deadline + 1);
    let active: bool = rig
        .db()
        .query_row("SELECT active FROM secret_prepared_records", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert!(
        active,
        "the status read must not retire an expired preparation"
    );
    assert_eq!(audit_count(), before);
    ended
}

async fn collision_and_cleanup() -> [Value; 2] {
    let mut answers = Answers::new().await;
    let rig = &answers.f.rig;
    init(rig, true);
    let entry = ask_entry(rig, &connection_request("anthropic"), 2);
    let expiry = entry["reply"]["expires_at_ms"].as_i64().unwrap();
    rig.store.create(saved_key_id(), &record()).unwrap();
    let saved = api_request(
        "openai",
        json!({"name":"anthropic", "credential":saved_key_id()}),
    );
    let saved = with_fixed_ids(0x0202_0011, || flow_ask_at(rig, &saved, expiry));
    answers.now = expiry;
    let signed = signed_record(&saved["reply"], &answers.device);
    assert_eq!(answers.deliver(&signed).await, (ResultState::Applied, None));
    let collision = snapshot(rig, "same-name-different-kinds", expiry);

    // Filing for another install runs housekeeping without changing the install under test.
    let mut another = connection_request("anthropic");
    another["flow"]["install_id"] = json!("install-B");
    assert_eq!(
        flow_ask_at(rig, &another, expiry)["reply"]["status"],
        "approval_required"
    );
    assert_eq!(
        vault_after(rig, id(&entry))["request_consumed"],
        Value::Null
    );
    let cleaned_up = snapshot(rig, "request-cleaned-up", expiry);
    [collision, cleaned_up]
}

#[tokio::test]
async fn flow_install_status_samples_are_pinned() {
    let mut cases = mixed().await.to_vec();
    cases.extend(connect_readiness().await);
    cases.push(connections_with_the_same_provider().await);
    cases.push(expired_preparation());
    cases.extend(collision_and_cleanup().await);

    let other = Rig::new(vec![]);
    init(&other, true);
    other.bind_desktop().await;
    let refused = other.request(STATUS, params()).await;
    assert_eq!(refused.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(body, crate::uniform_not_found());
    cases.push(status_case(
        "not-basal",
        NOW,
        "direct",
        body["result"].clone(),
    ));

    crate::phone_sample_pin::pin(
        SET,
        "CK_EMIT_SECRET_VECTORS",
        &json!({"samples": SET, "cases": cases}),
    );
}

#[tokio::test]
async fn flow_install_status_uses_the_grants_pin_not_the_binding() {
    let rig = approve_anthropic_connection().await;
    let id = bind_anthropic(&rig);
    let read = || status(&rig, &params(), NOW);
    assert_eq!(read(), connect_status("granted", Some(true)));

    let change = |sql| assert_eq!(rig.db().execute(sql, [id]).unwrap(), 1);
    change("UPDATE flow_connect_bindings SET replaced=1 WHERE credential_id=?1");
    assert_eq!(read(), connect_status("granted", Some(true)));
    change("UPDATE flow_entry_grants SET replaced=1 WHERE credential_id=?1");
    assert_eq!(read(), connect_status("ended", Some(true)));
}

#[tokio::test]
async fn flow_install_status_allows_64_distinct_pairs_and_refuses_65() {
    let rig = Rig::new(vec![]);
    init(&rig, true);
    saved_key_ask(&rig, 0x0202_0012);
    let seed = |first: u32, last: u32, same_name: bool| {
        rig.db().execute(
            "WITH RECURSIVE n(i) AS (SELECT ?1 UNION ALL SELECT i+1 FROM n WHERE i < ?2)
             INSERT INTO secret_prepared_records (record_id, record_digest, payload_digest, record, payload,
                deliver_until_ms, active, incarnation, binding_name, destination, flow_install_id, flow_version)
             SELECT 'history-' || i, record_digest, payload_digest, record, payload, deliver_until_ms,
                0, incarnation, CASE WHEN ?3 THEN binding_name ELSE 'item-' || i END, destination,
                flow_install_id, flow_version FROM n, secret_prepared_records WHERE active = 1",
            rusqlite::params![first, last, same_name],
        ).unwrap();
    };
    seed(1, 63, false);
    seed(64, 64, true);
    let actual = status(&rig, &params(), NOW);
    let items = actual["items"].as_array().unwrap();
    assert_eq!(items.len(), 64);
    let saved = items
        .iter()
        .find(|item| item["name"] == "fetch-key")
        .unwrap();
    assert_eq!(saved["state"], "pending", "ended history must not win");
    assert_ne!(saved["record_id"], "history-64");

    seed(65, 65, false);
    assert_eq!(
        status(&rig, &params(), NOW),
        json!({"error":{"code":"limit_exceeded","class":"context_overflow"}})
    );
}

#[tokio::test]
async fn flow_install_status_validates_closed_params_and_exact_identity() {
    let rig = Rig::new(vec![]);
    init(&rig, true);
    saved_key_ask(&rig, 0x0202_0013);
    ask_entry(&rig, &connection_request("anthropic"), 3);
    let original = params();
    assert_eq!(
        status(&rig, &original, NOW)["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    for (field, value) in [
        ("flow_install_id", json!("install-B")),
        ("flow_version", json!(8)),
        ("flow_code_hash", json!("a".repeat(64))),
    ] {
        let mut other = original.clone();
        other[field] = value;
        assert_eq!(status(&rig, &other, NOW), json!({"items": []}), "{field}");
    }

    rig.bind_basal().await;
    let mut invalid = vec![json!(null), json!([]), json!({})];
    for (field, value) in [
        ("flow_id", json!("daily-fetch")),
        ("flow_install_id", json!("")),
        ("flow_install_id", json!("a\nb")),
        ("flow_version", json!(0)),
        ("flow_version", json!(9_007_199_254_740_992_u64)),
        ("flow_version", json!(null)),
        ("flow_code_hash", json!("A".repeat(64))),
        ("flow_code_hash", json!("a".repeat(63))),
    ] {
        let mut params = original.clone();
        params[field] = value;
        invalid.push(params);
    }
    for params in invalid {
        let frame = rig.request(STATUS, params.clone()).await;
        assert_eq!(frame.header.ty, FrameType::Error, "{params}");
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["code"], "invalid_params", "{body}");
    }
}
