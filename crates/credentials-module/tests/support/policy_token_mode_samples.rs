use super::*;
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};

const AT_MS: i64 = 20;

fn pin_clock(rig: &Rig) {
    *rig.surface.policy_tokens.clock.lock().unwrap() = Some(Arc::new(|| AT_MS));
}

fn mint(mode: &str) -> Value {
    json!({
        "mode": mode, "token": "fixture-token-1", "expires_at_ms": EXPIRY_MS,
        "repositories": ["org/r"], "permissions": {"issues":"write", "pull_requests":"write"}
    })
}

async fn record(cases: &mut Vec<Value>, rig: &mut Rig, name: &str, params: Value, expected: Value) {
    let ingress = Ingress::new(rig);
    ingress.bind(rig, 1, "aft");
    ingress
        .dispatch(rig, request(OP_POLICY_TOKEN, params.clone(), 1, 1))
        .await;
    let response = frame(rig).await;
    assert_eq!(response.header.ty, FrameType::Response, "{name}");
    let reply = body(&response);
    assert_eq!(reply["result"], expected, "{name}");
    cases.push(json!({
        "name": name, "method": OP_POLICY_TOKEN, "route": "reserved:aft", "at_ms": AT_MS,
        "params": params, "frame": "response", "body": reply
    }));
}

async fn policy_cases(cases: &mut Vec<Value>) {
    let (mut rig, github, _) = setup();
    rig.store.set_authorization_mode_for_test("policy").unwrap();
    pin_clock(&rig);
    let request = params_with_action();
    record(
        cases,
        &mut rig,
        "policy_mint",
        request.clone(),
        mint("policy"),
    )
    .await;

    let mut without_version = request.clone();
    without_version
        .as_object_mut()
        .unwrap()
        .remove("policy_version");
    record(
        cases,
        &mut rig,
        "policy_without_version",
        without_version,
        policy_refusal("policy_version_not_active", "permanent"),
    )
    .await;

    rig.sql(&format!(
        "UPDATE credentials SET state = 'needs_reauth' WHERE credential_id = '{APP}'"
    ));
    record(
        cases,
        &mut rig,
        "policy_needs_reauth",
        request,
        policy_refusal("needs_reauth", "auth_required"),
    )
    .await;
    github.counts(1, 1);
}

async fn grants_cases(cases: &mut Vec<Value>) {
    let (mut rig, github, _) = setup_grants().await;
    pin_clock(&rig);
    let mut request = params_with_action();
    request.as_object_mut().unwrap().remove("policy_version");
    record(
        cases,
        &mut rig,
        "grants_mint",
        request.clone(),
        mint("grants"),
    )
    .await;

    let mut unmatched = request.clone();
    unmatched["resource"] = json!("org/unbound");
    record(
        cases,
        &mut rig,
        "grants_not_in_effect",
        unmatched,
        grants_refusal("grant_not_in_effect", "permanent"),
    )
    .await;

    pause_grants(&rig);
    record(
        cases,
        &mut rig,
        "grants_paused",
        request.clone(),
        grants_refusal("grant_paused", "transient"),
    )
    .await;
    rig.store.fleet_records_caught_up(GRANT_FLEET, 21).unwrap();

    let mut actionless = params();
    actionless.as_object_mut().unwrap().remove("policy_version");
    record(
        cases,
        &mut rig,
        "grants_action_required",
        actionless,
        grants_refusal("action_required", "permanent"),
    )
    .await;

    let mut once = request.clone();
    once["approval_request_id"] = json!("01ARZ3NDEKTSV4RRFFQ69G5FAV");
    once["request_sha256"] = json!("a".repeat(64));
    record(
        cases,
        &mut rig,
        "grants_once_approval_unavailable",
        once,
        grants_refusal("once_approval_unavailable", "permanent"),
    )
    .await;
    github.counts(1, 1);

    // Use the second granted repository so the mint for org/r cannot satisfy this request.
    request["resource"] = json!("org/s");
    github.exchange_faults.lock().unwrap().push_back((
        422,
        json!({"message":"Permission is not granted to the GitHub App"}),
    ));
    record(
        cases,
        &mut rig,
        "grants_scope_unavailable",
        request,
        grants_refusal("policy_token_scope_unavailable", "permanent"),
    )
    .await;
    github.counts(2, 2);
}

fn checksum(cases: &[u8]) -> String {
    format!("{:x}  cases.json\n", Sha256::digest(cases))
}

#[tokio::test]
async fn policy_token_mode_samples_regenerate_byte_for_byte() {
    let mut cases = Vec::new();
    policy_cases(&mut cases).await;
    grants_cases(&mut cases).await;
    let mut generated = serde_json::to_vec_pretty(&json!({"cases": cases})).unwrap();
    generated.push(b'\n');

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/policy-token-mode-v1");
    let cases_path = dir.join("cases.json");
    let sums_path = dir.join("SHA256SUMS");
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        fs::create_dir_all(&dir).unwrap();
        fs::write(cases_path, &generated).unwrap();
        fs::write(sums_path, checksum(&generated)).unwrap();
    } else {
        let pinned = fs::read(cases_path).unwrap();
        assert_eq!(fs::read_to_string(sums_path).unwrap(), checksum(&pinned));
        assert!(
            pinned == generated,
            "cases.json differs; regenerate with CK_EMIT_SECRET_VECTORS=1"
        );
    }
}
