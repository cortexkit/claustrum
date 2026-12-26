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
    let mut mint_params = params_with_action();
    mint_params
        .as_object_mut()
        .unwrap()
        .remove("policy_version");
    record(
        cases,
        &mut rig,
        "grants_mint",
        mint_params.clone(),
        mint("grants"),
    )
    .await;

    let mut unmatched = mint_params.clone();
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
        mint_params.clone(),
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
    // The installation holds every requested permission, so the live handler now answers
    // `reason: "repository_not_accessible"`. `policy-token-mode-v1` keeps its published
    // plain-form reply for `grants_scope_unavailable` as a superseded old form, pinned
    // below by the file checksum and an explicit assertion rather than re-recording.
    mint_params["resource"] = json!("org/s");
    github.exchange_faults.lock().unwrap().push_back((
        422,
        json!({"message":"Permission is not granted to the GitHub App"}),
    ));
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, mint_params, 1, 1))
        .await;
    let response = frame(&mut rig).await;
    assert_eq!(response.header.ty, FrameType::Response);
    let mut expected = grants_refusal("policy_token_scope_unavailable", "permanent");
    expected["error"]["reason"] = json!("repository_not_accessible");
    assert_eq!(body(&response)["result"], expected);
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
    let pinned_cases = pinned["cases"].as_array().unwrap();
    let superseded = pinned_cases
        .iter()
        .find(|case| case["name"] == "grants_scope_unavailable")
        .expect("policy-token-mode-v1 has grants_scope_unavailable");
    assert_eq!(
        superseded["body"]["result"],
        grants_refusal("policy_token_scope_unavailable", "permanent"),
        "the superseded case keeps the old plain form"
    );
    let surviving: Vec<_> = pinned_cases
        .iter()
        .filter(|case| {
            case["name"].as_str().unwrap().starts_with("grants_")
                && case["name"] != "grants_scope_unavailable"
        })
        .cloned()
        .collect();
    assert_eq!(cases, surviving);
}

async fn comment_scope_rig() -> (Rig, Arc<Github>, Value) {
    let (rig, github, _) = setup_grants().await;
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    pin_clock(&rig);
    let mut request = params_with_action();
    request.as_object_mut().unwrap().remove("policy_version");
    (rig, github, request)
}

async fn actions_scope_rig() -> (Rig, Arc<Github>, Value) {
    const V1_5: &[u8] =
        include_bytes!("../../../../test-vectors/github-vocabulary-v1.5/github-vocabulary.json");
    const RERUN: &str = "github.actions.run.rerun";
    let rig = Rig::new();
    rig.store.create(APP, &app_record(None)).unwrap();
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    let fleet = FleetGrantFixture::new(&rig);
    let github = Arc::new(Github::default());
    *rig.surface.policy_tokens.http.lock().unwrap() = Some(github.clone());
    pin_clock(&rig);

    let mut input = fixtures::grant_input("03".repeat(16), GRANT_MACHINE);
    input.rows = vec![fixtures::bot_row("agent_example_a", "20418", "org/r")];
    let vocabulary: Value = serde_json::from_slice(V1_5).unwrap();
    let test_runs = vocabulary["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["id"] == "github.group.test_runs")
        .unwrap();
    let mut group = input.rows[0]
        .groups
        .iter()
        .find(|group| test_runs["effect"].as_str() == Some(group.effect.as_str()))
        .unwrap()
        .clone();
    group.id = test_runs["id"].as_str().unwrap().into();
    group.digest = test_runs["digest"].as_str().unwrap().into();
    group.label = test_runs["label"].as_str().unwrap().into();
    input.rows[0].groups.push(group);
    let (_, signed) = fixtures::device_grant(input, GRANT_FLEET, 10, 100, &fleet.key);
    fleet.deliver(&rig, &signed).await;
    rig.store.fleet_records_caught_up(GRANT_FLEET, 20).unwrap();

    let mut request = params_with_published_action(V1_5, RERUN);
    request["kind"] = json!(RERUN);
    request.as_object_mut().unwrap().remove("policy_version");
    (rig, github, request)
}

struct ScopeReasonCase {
    name: &'static str,
    installation_permissions: Value,
    exchange_message: &'static str,
    expected_error: Value,
}

async fn record_scope_reason(
    cases: &mut Vec<Value>,
    mut rig: Rig,
    github: Arc<Github>,
    params: Value,
    case: ScopeReasonCase,
) {
    let ScopeReasonCase {
        name,
        installation_permissions,
        exchange_message,
        expected_error,
    } = case;
    *github.installation_permissions.lock().unwrap() = Some(installation_permissions);
    github.exchange_faults.lock().unwrap().push_back((
        422,
        json!({"message": exchange_message, "errors": [{"detail": "must-not-leak-provider-detail"}]}),
    ));
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "plexus");
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params.clone(), 1, 1))
        .await;
    let response = frame(&mut rig).await;
    assert_eq!(response.header.ty, FrameType::Response, "{name}");
    let reply = body(&response);
    assert_eq!(reply["result"], json!({"error": expected_error}), "{name}");
    assert!(first_uses(&rig).is_empty(), "{name}");
    github.counts(1, 1);
    cases.push(json!({
        "name": name, "method": OP_POLICY_TOKEN, "route": "reserved:plexus", "at_ms": AT_MS,
        "params": params, "frame": "response", "body": reply
    }));
}

async fn scope_reason_cases() -> Vec<Value> {
    let mut cases = Vec::new();

    let (rig, github, request) = actions_scope_rig().await;
    record_scope_reason(
        &mut cases,
        rig,
        github,
        request,
        ScopeReasonCase {
            name: "permission_not_granted_one_missing",
            installation_permissions: json!({"metadata":"read","contents":"read"}),
            exchange_message: "must-not-leak-provider-detail: Repository not found",
            expected_error: json!({
                "code":"policy_token_scope_unavailable", "class":"permanent", "mode":"grants",
                "reason":"permission_not_granted", "missing":["actions:write"]
            }),
        },
    )
    .await;

    let (rig, github, request) = comment_scope_rig().await;
    record_scope_reason(
        &mut cases,
        rig,
        github,
        request,
        ScopeReasonCase {
            name: "permission_not_granted_two_missing_one_held_lower",
            installation_permissions: json!({"pull_requests":"read","metadata":"read"}),
            exchange_message: "must-not-leak-provider-detail: Validation Failed",
            expected_error: json!({
                "code":"policy_token_scope_unavailable", "class":"permanent", "mode":"grants",
                "reason":"permission_not_granted", "missing":["issues:write","pull_requests:write"]
            }),
        },
    )
    .await;

    let (rig, github, request) = comment_scope_rig().await;
    record_scope_reason(
        &mut cases,
        rig,
        github,
        request,
        ScopeReasonCase {
            name: "repository_not_accessible",
            installation_permissions: json!({"issues":"write","pull_requests":"admin","metadata":"read"}),
            exchange_message: "must-not-leak-provider-detail: Permission is not granted to the GitHub App",
            expected_error: json!({
                "code":"policy_token_scope_unavailable", "class":"permanent", "mode":"grants",
                "reason":"repository_not_accessible"
            }),
        },
    )
    .await;

    let (rig, github, request) = comment_scope_rig().await;
    record_scope_reason(
        &mut cases,
        rig,
        github,
        request,
        ScopeReasonCase {
            name: "installation_permissions_unreadable",
            installation_permissions: Value::Null,
            exchange_message: "must-not-leak-provider-detail: Permission is not granted",
            expected_error: grants_refusal("policy_token_scope_unavailable", "permanent")["error"]
                .clone(),
        },
    )
    .await;

    cases
}

#[tokio::test]
async fn policy_token_scope_reason_samples_match_the_published_cases() {
    let cases = scope_reason_cases().await;
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"cases":cases})).unwrap()
    )
    .into_bytes();
    assert!(!String::from_utf8_lossy(&bytes).contains("must-not-leak"));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/vectors/policy-token-scope-reason-v1");
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cases.json"), &bytes).unwrap();
        fs::write(dir.join("SHA256SUMS"), checksum(&bytes)).unwrap();
        return;
    }
    let pinned = fs::read(dir.join("cases.json")).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
        checksum(&pinned)
    );
    assert_eq!(pinned, bytes);
}
