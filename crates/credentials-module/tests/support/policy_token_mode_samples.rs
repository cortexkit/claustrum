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
async fn policy_token_grants_samples_match_the_published_cases() {
    let mut cases = Vec::new();
    grants_cases(&mut cases).await;
    let dir = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/vectors/policy-token-mode-v1");
    let pinned = fs::read(dir.join("cases.json")).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
        checksum(&pinned)
    );
    let pinned: Value = serde_json::from_slice(&pinned).unwrap();
    let surviving: Vec<_> = pinned["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["name"].as_str().unwrap().starts_with("grants_"))
        .cloned()
        .collect();
    assert_eq!(cases, surviving);
}
