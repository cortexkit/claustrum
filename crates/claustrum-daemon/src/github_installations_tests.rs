use super::*;
use crate::{github_installations::*, handle_frame, Egress, RouteEpochs};
use credentials_core::store::{GrantOperation, SelectorKind, CORTEXKIT_GITHUB_RECORD_ID};
use subc_protocol::{Flags, Frame, Priority, PROTOCOL_VERSION};
use tokio::sync::mpsc;

const CHANNEL: u16 = 3;
const EPOCH: u32 = 1;
const REPOSITORY: &str = "Owner/Repo";
const CLONE_TOKEN_MARKER: &str = "fixture-github-clone-token-redaction-canary";
const CLOUD_RELAY_ROUTES: &[u8] = include_bytes!(
    "../../credentials-module/tests/fixtures/relay-github-installations-v1/routes.jsonl"
);

include!("../../credentials-module/tests/support/gateway_vector_pin.rs");

#[test]
fn cloud_recorded_relay_bytes_match_the_upstream_digest() {
    use sha2::{Digest, Sha256};

    assert_eq!(
        format!("{:x}", Sha256::digest(CLOUD_RELAY_ROUTES)),
        "06a1f60eebdcbf40a7819679c1927bed9924d0125f4d30f4ff97ae4dac66c7b2",
        "relay capture differs from the upstream bytes pinned in SOURCE",
    );
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedRelayCase {
    name: String,
    status: u16,
    body: String,
    retry_after: Option<String>,
    cache_control: Option<String>,
}

impl RecordedRelayCase {
    fn response(&self) -> (Step, Option<tokio::task::JoinHandle<()>>) {
        let body = self.body.as_bytes().to_vec();
        let mut headers = String::new();
        if let Some(value) = &self.retry_after {
            headers.push_str(&format!("Retry-After: {value}\r\n"));
        }
        if let Some(value) = &self.cache_control {
            headers.push_str(&format!("Cache-Control: {value}\r\n"));
        }
        if headers.is_empty() {
            return (
                Step::Response(HttpResponse {
                    status: self.status,
                    body,
                }),
                None,
            );
        }
        // Replay the captured headers through the real HTTP parser, not a
        // precomputed retry delay supplied by the mock.
        let (url, server) = loopback_bytes_reply(self.status, &headers, body);
        (Step::LoopbackPost(url), Some(server))
    }
}

fn recorded_refusal(name: &str) -> Value {
    let (code, class) = match name {
        "disabled" | "account-status-unavailable" | "relay-internal" | "github-unavailable" => {
            ("github_unavailable", "transient")
        }
        "wrong-method" | "invalid-request" => ("invalid_request", "permanent"),
        "unauthorized" => ("account_sign_in_required", "auth_required"),
        "installation-not-bound" => ("installation_not_bound", "permanent"),
        "account-inactive" => ("account_inactive", "permanent"),
        "rate-limited" => ("rate_limited", "transient"),
        "repository-not-in-installation" => ("repository_not_in_installation", "permanent"),
        "permission-not-accepted" => ("permission_not_accepted", "permanent"),
        "installation-suspended" => ("installation_suspended", "permanent"),
        _ => panic!("no expected vault reply for CLOUD case {name}"),
    };
    let mut refusal = json!({"error":{"code":code,"class":class}});
    match name {
        "disabled" => {
            refusal["error"]["message"] = json!("GitHub repository access isn't turned on yet");
        }
        "rate-limited" => refusal["error"]["retry_after_ms"] = json!(60_000),
        _ => {}
    }
    refusal
}

/// Replays the relay capture through the vault and pins the resulting token replies for
/// the Rust client. Regenerate `installation-token-v1.json` and its SHA256SUMS row with
/// `CK_EMIT_SECRET_VECTORS=1` on this test.
#[tokio::test]
async fn every_cloud_recorded_relay_case_replays_through_the_vault() {
    let (rig, _) = token_rig(vec![]);
    let mut cursor = None;
    let mut client_replies = Vec::new();
    for line in CLOUD_RELAY_ROUTES
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let case: RecordedRelayCase = serde_json::from_slice(line).unwrap();
        let name = case.name.as_str();
        let (method, params) = match name {
            "installations" => (INSTALLATIONS, json!({})),
            "repositories-page-one" => (REPOSITORIES, json!({"installation_id":73101})),
            "repositories-page-two" => (
                REPOSITORIES,
                json!({"installation_id":73101,"cursor":cursor.take().expect("first page's cursor")}),
            ),
            _ => (
                TOKEN,
                json!({"installation_id":73101,"repository":"fixture-org/example"}),
            ),
        };
        let expected: Value = match name {
            "installations" | "repositories-page-one" | "repositories-page-two" | "mint" => {
                serde_json::from_str(&case.body).unwrap()
            }
            _ => recorded_refusal(name),
        };
        if name == "mint" {
            assert!(
                expected["expires_at_ms"].as_i64().unwrap() > chrono::Utc::now().timestamp_millis(),
                "the recorded relay mint sample has expired; record fresh samples from CLOUD",
            );
        }

        let (step, server) = case.response();
        rig.http.steps.lock().unwrap().extend(script([step]));
        let routes = if method == TOKEN {
            bind(&rig, reserve("entorhinal"), false)
        } else {
            bind(&rig, Principal::Direct, true)
        };
        let (ty, actual) = request(&rig, &routes, method, params.clone()).await;
        if let Some(server) = server {
            server.await.unwrap();
        }
        assert_eq!(ty, FrameType::Response, "CLOUD case {name}");
        assert!(
            actual == json!({"result": expected}),
            "unexpected vault reply for CLOUD case {name}"
        );
        assert!(
            rig.http.steps.lock().unwrap().is_empty(),
            "CLOUD case {name} did not reach the relay"
        );
        match name {
            "repositories-page-one" => {
                cursor = Some(actual["result"]["cursor"].as_str().unwrap().to_owned())
            }
            "repositories-page-two" => assert!(actual["result"].get("cursor").is_none()),
            _ => {}
        }
        if method == TOKEN {
            client_replies.push(json!({"case":name,"params":params,"reply":actual}));
        }
    }
    let routes = bind(&rig, reserve("entorhinal"), false);
    for (name, code, response) in [
        (
            "step-up-required",
            "step_up_required",
            reply(403, json!({"error":"step_up_required"})),
        ),
        (
            "scope-mismatch",
            "scope_mismatch",
            reply(
                200,
                json!({
                    "token":CLONE_TOKEN_MARKER,
                    "expires_at_ms":4_102_444_800_000i64,
                    "repositories":["Owner/Different"],
                    "permissions":{"contents":"read","metadata":"read"},
                }),
            ),
        ),
    ] {
        rig.http.steps.lock().unwrap().extend(script([response]));
        let (_, actual) = request(&rig, &routes, TOKEN, token_params()).await;
        assert_eq!(actual["result"]["error"]["code"], code);
        client_replies.push(json!({"case":name,"params":token_params(),"reply":actual}));
    }
    rig.db.execute_batch("DROP TABLE read_grants;").unwrap();
    let (_, actual) = request(&rig, &routes, TOKEN, token_params()).await;
    assert_eq!(actual["result"]["error"]["code"], "store_error");
    client_replies.push(json!({"case":"store-error","params":token_params(),"reply":actual}));
    let missing = Rig::new(vec![], true);
    let routes = bind(&missing, reserve("entorhinal"), false);
    let (_, actual) = request(&missing, &routes, TOKEN, token_params()).await;
    assert_eq!(actual["result"]["error"]["code"], "not_found");
    client_replies.push(json!({"case":"not-found","params":token_params(),"reply":actual}));
    pin_gateway_vectors(&[(
        "installation-token-v1.json",
        serde_json::to_vec_pretty(&json!({"v":"ck-installation-token/v1","cases":client_replies}))
            .unwrap(),
    )]);
    assert_eq!(
        issue_count(&rig),
        1,
        "only the recorded mint may issue a bearer"
    );
}

fn script(steps: impl IntoIterator<Item = Step>) -> Vec<Step> {
    steps
        .into_iter()
        .flat_map(|step| exchange().into_iter().chain([step]))
        .collect()
}

fn reserve(module_id: &str) -> Principal {
    Principal::Reserved {
        module_id: module_id.into(),
    }
}

fn bind(rig: &Rig, principal: Principal, stamped: bool) -> Arc<RouteEpochs> {
    let routes = Arc::new(RouteEpochs::default());
    routes.install(CHANNEL, EPOCH);
    rig.admin.record_connector_bind(
        CHANNEL,
        EPOCH,
        principal,
        "fixture",
        stamped.then(|| crate::operator_admission::DESKTOP_APP.into()),
        None,
        None,
        None,
    );
    routes
}

fn declared_token_bind(rig: &Rig, module_id: &str, grants: Value) -> Arc<RouteEpochs> {
    use subc_protocol::peer::{CallerAttestation, CallerClaim, CallerOrigin};

    let caller = CallerAttestation::new(
        "declared-installation-token-test",
        1,
        1,
        CallerClaim::Own,
        true,
        CallerOrigin::Release,
        "approved",
    )
    .unwrap()
    .with_declaration(
        json!({"v":1,"grants":grants}).as_object().unwrap().clone(),
        "digest",
    );
    let routes = Arc::new(RouteEpochs::default());
    routes.install(CHANNEL, EPOCH);
    rig.admin.record_connector_bind(
        CHANNEL,
        EPOCH,
        reserve(module_id),
        "fixture",
        None,
        None,
        Some(&caller),
        None,
    );
    routes
}

async fn request(
    rig: &Rig,
    routes: &Arc<RouteEpochs>,
    method: &str,
    params: Value,
) -> (FrameType, Value) {
    let (control, _) = mpsc::channel(1);
    let (route, mut replies) = mpsc::channel(1);
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        CHANNEL,
        EPOCH,
        1,
        serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
    )
    .unwrap();
    handle_frame(
        frame,
        &Egress { control, route },
        &rig.read,
        &rig.admin,
        routes,
    )
    .await
    .unwrap();
    let reply = replies.recv().await.expect("route reply");
    (
        reply.header.ty,
        serde_json::from_slice(&reply.body).unwrap(),
    )
}

fn token_params() -> Value {
    json!({"installation_id":42,"repository":REPOSITORY})
}

fn token_reply() -> Value {
    json!({
        "token":CLONE_TOKEN_MARKER,
        "expires_at_ms":chrono::Utc::now().timestamp_millis() + 3_600_000,
        "repositories":[REPOSITORY],
        "permissions":{"contents":"read","metadata":"read"},
    })
}

fn grant(rig: &Rig, module: &str, operation: GrantOperation) {
    rig.store
        .create_read_grant_audited(
            "reserved",
            module,
            SelectorKind::Exact,
            CORTEXKIT_GITHUB_RECORD_ID,
            operation,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
}

fn token_rig(steps: Vec<Step>) -> (Rig, Arc<RouteEpochs>) {
    let rig = Rig::new(steps, true);
    rig.store.ensure_cortexkit_github_record().unwrap();
    grant(&rig, "entorhinal", GrantOperation::InstallationToken);
    let routes = bind(&rig, reserve("entorhinal"), false);
    (rig, routes)
}

fn issue_count(rig: &Rig) -> usize {
    rig.store
        .read_audit(None)
        .unwrap()
        .iter()
        .filter(|entry| entry.op == "credential.installation_token")
        .count()
}

#[tokio::test(start_paused = true)]
async fn grant_revoke_barrier_installation_token_respects_operator_and_declared_access() {
    let expected = token_reply();
    let (rig, routes) = token_rig(script((0..3).map(|_| reply(200, expected.clone()))));
    let mark = |provenance| {
        assert_eq!(
            rig.db
                .execute(
                    "UPDATE read_grants SET provenance=?1 WHERE operation='installation_token'",
                    [provenance],
                )
                .unwrap(),
            1
        )
    };
    mark("card");
    rig.store.grant_revoke_barrier().arm();
    let binding = rig
        .store
        .grant_revoke_barrier()
        .bind("box_installation")
        .unwrap();
    let audit = rig.store.audit_tip().unwrap();
    assert_eq!(
        request(&rig, &routes, TOKEN, token_params()).await.1,
        json!({"result":{"error":{"code":"grant_revocations_pending","class":"transient"}}})
    );
    assert!(rig.http.requests.lock().unwrap().is_empty());
    assert_eq!(issue_count(&rig), 0);
    assert_eq!(rig.store.audit_tip().unwrap(), audit);

    rig.store.grant_revoke_barrier().drained(&binding);
    assert_eq!(
        request(&rig, &routes, TOKEN, token_params()).await.1,
        json!({"result":expected})
    );
    rig.store
        .grant_revoke_barrier()
        .bind("box_installation_closed")
        .unwrap();
    mark("operator");
    let start = tokio::time::Instant::now();
    assert_eq!(
        request(&rig, &routes, TOKEN, token_params()).await.1,
        json!({"result":expected})
    );
    assert_eq!(tokio::time::Instant::now(), start);

    mark("card");
    let declared = declared_token_bind(
        &rig,
        "entorhinal",
        json!([{"exact":"opaque:cortexkit-github","operation":"installation_token"}]),
    );
    let start = tokio::time::Instant::now();
    assert_eq!(
        request(&rig, &declared, TOKEN, token_params()).await.1,
        json!({"result":expected})
    );
    assert_eq!(tokio::time::Instant::now(), start);
    assert_eq!(issue_count(&rig), 3);
}

#[tokio::test]
async fn desktop_picker_passes_through_two_pages_without_minting_a_github_token() {
    let installations = json!({"installations":[
        {"installation_id":42,"account_login":"Owner","account_type":"Organization","contents_read":true},
        {"installation_id":43,"account_login":"Person","account_type":"User","contents_read":false}
    ]});
    let mut extended = installations.clone();
    extended["installations"][0]["future_field"] = json!(17);
    let first = json!({"repositories":[{"full_name":REPOSITORY,"private":true,"default_branch":"main"}],"cursor":"opaque+/?&="});
    let last = json!({"repositories":[{"full_name":"Owner/Other","private":false,"default_branch":"master"}]});
    let mut terminal = last.clone();
    terminal["cursor"] = Value::Null;
    let rig = Rig::new(
        script([
            reply(200, extended),
            reply(200, first.clone()),
            reply(200, terminal),
        ]),
        true,
    );
    let routes = bind(&rig, Principal::Direct, true);
    for (method, params, expected) in [
        (INSTALLATIONS, json!({}), installations),
        (REPOSITORIES, json!({"installation_id":42}), first),
        (
            REPOSITORIES,
            json!({"installation_id":42,"cursor":"opaque+/?&="}),
            last,
        ),
    ] {
        assert_eq!(
            request(&rig, &routes, method, params).await,
            (FrameType::Response, json!({"result":expected}))
        );
    }
    let requests = rig.http.requests.lock().unwrap();
    assert_eq!(requests.len(), 9);
    assert_eq!(
        requests[2],
        "GET https://hooks.cortexkit.io/v1/github/installations"
    );
    assert_eq!(
        requests[5],
        "GET https://hooks.cortexkit.io/v1/github/installations/42/repositories"
    );
    assert_eq!(requests[8], "GET https://hooks.cortexkit.io/v1/github/installations/42/repositories?cursor=opaque%2B%2F%3F%26%3D");
    assert_eq!(issue_count(&rig), 0);
}

#[tokio::test]
async fn unstamped_picker_callers_are_refused_before_any_relay_lookup() {
    let rig = Rig::new(
        script([
            reply(200, json!({"installations":[]})),
            reply(200, json!({"repositories":[]})),
        ]),
        true,
    );
    for principal in [Principal::Direct, reserve("cingulate"), reserve("callosum")] {
        let routes = bind(&rig, principal, false);
        for (method, params) in [
            (INSTALLATIONS, json!({})),
            (REPOSITORIES, json!({"installation_id":42})),
        ] {
            let (ty, response) = request(&rig, &routes, method, params).await;
            assert_eq!(ty, FrameType::Error, "unstamped {method} reached relay");
            assert_eq!(response["code"], "operator_carrier_required");
        }
    }
    assert!(rig.http.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn clone_token_always_mints_and_audits_without_storing_the_bearer() {
    let mut first = token_reply();
    first["future_field"] = json!({"supported":true});
    let mut second = token_reply();
    second["token"] = json!(format!("second-{CLONE_TOKEN_MARKER}"));
    second["permissions"] = json!({"contents":"read"});
    let (rig, routes) = token_rig(script([
        reply(201, first.clone()),
        reply(200, second.clone()),
    ]));
    let logs = CapturedLogs::new();
    let _capture = logs.on_this_thread();
    first.as_object_mut().unwrap().remove("future_field");
    for expected in [first, second] {
        let (ty, result) = request(&rig, &routes, TOKEN, token_params()).await;
        assert_eq!(ty, FrameType::Response);
        assert!(
            result["result"] == expected,
            "clone token result differs from the checked relay reply"
        );
    }
    // A bearer that the vault can't hand on leaves a log line. It shows that the capture sees
    // what this path logs.
    let mut unusable = token_reply();
    unusable["repositories"] = json!(["Owner/Different"]);
    let (refusing, refusing_routes) = token_rig(script([reply(200, unusable)]));
    request(&refusing, &refusing_routes, TOKEN, token_params()).await;
    logs.assert_never_logged(
        "GitHub relay returned an unusable clone token",
        [CLONE_TOKEN_MARKER, TOKEN_MARKER],
    );
    let requests = rig.http.requests.lock().unwrap();
    assert_eq!(requests.len(), 6);
    for index in [2, 5] {
        assert_eq!(
            requests[index],
            "POST https://hooks.cortexkit.io/v1/github/installations/42/token"
        );
    }
    let audit = rig.store.read_audit(None).unwrap();
    assert!(!format!("{audit:?}").contains(CLONE_TOKEN_MARKER));
    assert_eq!(issue_count(&rig), 2);
    for entry in audit
        .iter()
        .filter(|entry| entry.op == "credential.installation_token")
    {
        assert_eq!(
            entry.credential_id.as_deref(),
            Some("opaque:cortexkit-github|42:Owner/Repo")
        );
        assert_eq!(entry.actor, "reserved:entorhinal");
        assert!(entry.payload_hash.is_none());
        assert!(!entry.alarm);
    }
    assert!(rig.store.verify_audit_chain().unwrap().is_none());
}

#[tokio::test]
async fn clone_token_refuses_a_reply_for_another_repository() {
    let mut wrong = token_reply();
    wrong["repositories"] = json!(["Owner/Different"]);
    let (rig, routes) = token_rig(script([reply(200, wrong)]));
    let (ty, response) = request(&rig, &routes, TOKEN, token_params()).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(response["result"]["error"]["code"], "scope_mismatch");
    assert_eq!(response["result"]["error"]["class"], "permanent");
    assert!(!response.to_string().contains(CLONE_TOKEN_MARKER));
    assert_eq!(issue_count(&rig), 0);
}

#[tokio::test]
async fn clone_token_refuses_permissions_expiry_and_duplicate_scope_without_logging_the_bearer() {
    let mut write = token_reply();
    write["permissions"]["contents"] = json!("write");
    let mut extra = token_reply();
    extra["permissions"]["issues"] = json!("read");
    let mut expired = token_reply();
    expired["expires_at_ms"] = json!(0);
    let duplicate = token_reply().to_string().replace(
        "\"contents\":\"read\"",
        "\"contents\":\"write\",\"contents\":\"read\"",
    );
    let (rig, routes) = token_rig(script([
        reply(200, write),
        reply(201, extra),
        reply(200, expired),
        Step::Response(HttpResponse {
            status: 201,
            body: duplicate.into_bytes(),
        }),
    ]));
    let logs = CapturedLogs::new();
    let _capture = logs.on_this_thread();
    for _ in 0..4 {
        let (ty, response) = request(&rig, &routes, TOKEN, token_params()).await;
        assert_eq!(ty, FrameType::Response);
        assert_eq!(
            response,
            json!({"result":{"error":{"code":"scope_mismatch","class":"permanent"}}})
        );
    }
    let private = [CLONE_TOKEN_MARKER, TOKEN_MARKER];
    logs.assert_never_logged("GitHub relay returned an unusable clone token", private);
    let logs = logs.text();
    assert_eq!(
        logs.matches("GitHub relay returned an unusable clone token")
            .count(),
        4
    );
    assert_eq!(logs.matches(REPOSITORY).count(), 4);
    assert!(logs.contains("scope_mismatch") && logs.contains("42"));
    assert_eq!(issue_count(&rig), 0);
}

#[tokio::test]
async fn relay_refusals_are_typed_and_retry_delays_are_preserved() {
    let cases = [
        (
            404,
            "installation_not_bound",
            "installation_not_bound",
            "permanent",
            None,
            None,
        ),
        (
            404,
            "repository_not_in_installation",
            "repository_not_in_installation",
            "permanent",
            None,
            None,
        ),
        (
            409,
            "permission_not_accepted",
            "permission_not_accepted",
            "permanent",
            None,
            None,
        ),
        (
            409,
            "installation_suspended",
            "installation_suspended",
            "permanent",
            None,
            None,
        ),
        (
            403,
            "account_inactive",
            "account_inactive",
            "permanent",
            None,
            None,
        ),
        (
            401,
            "unauthorized",
            "account_sign_in_required",
            "auth_required",
            None,
            None,
        ),
        (
            401,
            "auth_failed",
            "account_sign_in_required",
            "auth_required",
            None,
            None,
        ),
        (
            403,
            "step_up_required",
            "step_up_required",
            "auth_required",
            None,
            None,
        ),
        (
            400,
            "invalid_request",
            "invalid_request",
            "permanent",
            None,
            None,
        ),
        (
            429,
            "rate_limited",
            "rate_limited",
            "transient",
            Some(7_000),
            None,
        ),
        (
            502,
            "github_unavailable",
            "github_unavailable",
            "transient",
            Some(8_000),
            None,
        ),
        (
            503,
            "account_status_unavailable",
            "github_unavailable",
            "transient",
            None,
            Some(9),
        ),
        (
            503,
            "internal",
            "github_unavailable",
            "transient",
            None,
            None,
        ),
        (
            503,
            "relay_capacity",
            "github_unavailable",
            "transient",
            None,
            None,
        ),
        (
            503,
            "relay_security_unavailable",
            "github_unavailable",
            "transient",
            None,
            Some(10),
        ),
        (
            503,
            "exchange_disabled",
            "github_unavailable",
            "transient",
            None,
            Some(11),
        ),
        (
            404,
            "not_found",
            "github_unavailable",
            "transient",
            None,
            None,
        ),
        (
            503,
            "future_error",
            "github_unavailable",
            "transient",
            Some(12_000),
            None,
        ),
        (
            418,
            "future_error",
            "invalid_request",
            "permanent",
            None,
            None,
        ),
    ];
    let steps = cases.iter().map(|&(status, code, _, _, retry_after_ms, retry_after_s)| {
        Step::RelayReply(BoundedHttpResponse {
            status, retry_after_ms, forbidden_rate_limited: false,
            body: Some(serde_json::to_vec(&json!({"error":code,"retry_after_s":retry_after_s,"message":CLONE_TOKEN_MARKER})).unwrap()),
        })
    });
    let (rig, routes) = token_rig(script(steps));
    let logs = CapturedLogs::new();
    let _capture = logs.on_this_thread();
    for (_, upstream, code, class, header_delay, body_delay) in cases {
        let (_, response) = request(&rig, &routes, TOKEN, token_params()).await;
        let mut expected = json!({"code":code,"class":class});
        if let Some(delay) = header_delay.or(body_delay.map(|seconds| seconds * 1000)) {
            expected["retry_after_ms"] = json!(delay);
        }
        if upstream == "not_found" {
            expected["message"] = json!("GitHub repository access isn't turned on yet");
        }
        assert_eq!(response["result"]["error"], expected, "{upstream}");
    }
    assert_eq!(issue_count(&rig), 0);
    let refused = "GitHub relay refused the vault's request";
    assert_eq!(logs.text().matches(refused).count(), 1);
    logs.assert_never_logged(refused, [CLONE_TOKEN_MARKER]);
}

#[tokio::test]
async fn picker_refuses_no_machine_sign_in_transport_errors_and_malformed_relay_replies() {
    let unsigned = Rig::new(vec![], false);
    let routes = bind(&unsigned, Principal::Direct, true);
    let (_, result) = request(&unsigned, &routes, INSTALLATIONS, json!({})).await;
    assert_eq!(
        result["result"]["error"],
        json!({"code":"account_sign_in_required","class":"auth_required"})
    );
    assert!(unsigned.http.requests.lock().unwrap().is_empty());

    let rig = Rig::new(
        script([
            Step::TransportError,
            reply(
                200,
                json!({"installations":[{"installation_id":42,"account_login":"Owner","account_type":"Unknown","contents_read":true}]}),
            ),
            reply(
                200,
                json!({"repositories":[{"full_name":REPOSITORY,"private":"yes","default_branch":"main"}]}),
            ),
            reply(404, json!({"error":"installation_not_bound"})),
        ]),
        true,
    );
    let routes = bind(&rig, Principal::Direct, true);
    for (method, params) in [
        (INSTALLATIONS, json!({})),
        (INSTALLATIONS, json!({})),
        (REPOSITORIES, json!({"installation_id":42})),
    ] {
        let (_, result) = request(&rig, &routes, method, params).await;
        assert_eq!(
            result["result"]["error"],
            json!({"code":"github_unavailable","class":"transient"})
        );
    }
    let (_, result) = request(&rig, &routes, REPOSITORIES, json!({"installation_id":42})).await;
    assert_eq!(
        result["result"]["error"],
        json!({"code":"installation_not_bound","class":"permanent"})
    );
}

#[tokio::test]
async fn clone_token_only_uses_the_entorhinal_exact_installation_grant_and_fixed_record() {
    let rig = Rig::new(vec![], true);
    let denied = json!({"result":{"error":{"code":"not_found","class":"permanent"}}});
    let routes = bind(&rig, reserve("plexus"), false);
    assert_eq!(
        request(&rig, &routes, TOKEN, token_params()).await.1,
        denied
    );
    grant(&rig, "plexus", GrantOperation::InstallationToken);
    assert_eq!(
        request(&rig, &routes, TOKEN, token_params()).await.1,
        denied
    );

    let routes = bind(&rig, reserve("entorhinal"), false);
    grant(&rig, "entorhinal", GrantOperation::Read);
    rig.store.ensure_cortexkit_github_record().unwrap();
    rig.store.ensure_cortexkit_github_record().unwrap();
    assert_eq!(
        request(&rig, &routes, TOKEN, token_params()).await.1,
        denied
    );
    let record = rig.store.get(CORTEXKIT_GITHUB_RECORD_ID).unwrap();
    assert_eq!(record.kind, CredentialKind::Opaque);
    assert_eq!(record.payload.expose(), b"https://hooks.cortexkit.io");
    assert_eq!(record.record_version, 1);

    grant(&rig, "entorhinal", GrantOperation::InstallationToken);
    rig.store
        .remove_audited(CORTEXKIT_GITHUB_RECORD_ID, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    assert_eq!(
        request(&rig, &routes, TOKEN, token_params()).await.1,
        denied
    );
    assert!(rig.http.requests.lock().unwrap().is_empty());
    assert_eq!(issue_count(&rig), 0);
}

#[tokio::test]
async fn declared_installation_token_is_narrowly_admitted_and_mints() {
    let expected = token_reply();
    let rig = Rig::new(script([reply(200, expected.clone())]), true);
    rig.store.ensure_cortexkit_github_record().unwrap();
    let denied = json!({"result":{"error":{"code":"not_found","class":"permanent"}}});
    for (module_id, grants) in [
        (
            "plexus",
            json!([{"exact":"opaque:cortexkit-github","operation":"installation_token"}]),
        ),
        (
            "entorhinal",
            json!([{"category":"github-app-native","operation":"installation_token"}]),
        ),
        (
            "entorhinal",
            json!([{"exact":"opaque:other","operation":"installation_token"}]),
        ),
    ] {
        let routes = declared_token_bind(&rig, module_id, grants);
        assert_eq!(
            request(&rig, &routes, TOKEN, token_params()).await.1,
            denied
        );
    }
    assert!(rig.http.requests.lock().unwrap().is_empty());

    let routes = declared_token_bind(
        &rig,
        "entorhinal",
        json!([{"exact":"opaque:cortexkit-github","operation":"installation_token"}]),
    );
    assert_eq!(
        request(&rig, &routes, TOKEN, token_params()).await,
        (FrameType::Response, json!({"result":expected}))
    );
    assert_eq!(issue_count(&rig), 1);
    assert!(rig.store.list_read_grants().unwrap().is_empty());
    let inventory = rig.store.list_declared_grant_sets().unwrap();
    let declared = inventory
        .rows
        .iter()
        .find(|row| row.module_id == "entorhinal")
        .unwrap();
    assert_eq!(
        declared.grants.grants_json(),
        "[{\"selector_kind\":\"exact\",\"selector\":\"opaque:cortexkit-github\",\"operation\":\"installation_token\"}]"
    );
}

#[tokio::test]
async fn repository_page_accepts_100_rows_and_refuses_101() {
    let page = |rows| json!({"repositories": (0..rows).map(|i| json!({"full_name":format!("Owner/Repo{i}"),"private":false,"default_branch":"main"})).collect::<Vec<_>>()});
    let rig = Rig::new(script([reply(200, page(100)), reply(200, page(101))]), true);
    let routes = bind(&rig, Principal::Direct, true);
    let (_, actual) = request(&rig, &routes, REPOSITORIES, json!({"installation_id":42})).await;
    assert_eq!(actual["result"], page(100));
    let (_, oversized) = request(&rig, &routes, REPOSITORIES, json!({"installation_id":42})).await;
    assert_eq!(
        oversized["result"]["error"],
        json!({"code":"github_unavailable","class":"transient"})
    );
}

#[tokio::test]
async fn github_picker_samples_are_producer_generated_and_pinned() {
    fn frame_sample(ty: FrameType, body: Value) -> Value {
        let kind = match ty {
            FrameType::Response => "Response",
            FrameType::Error => "Error",
            other => panic!("unexpected picker frame: {other:?}"),
        };
        json!({"frame": kind, "body": body})
    }

    let mut samples = Vec::new();

    let two_installations = json!({"installations": [
        {"installation_id": 1101, "account_login": "example-user", "account_type": "User", "contents_read": true},
        {"installation_id": 1102, "account_login": "example-org", "account_type": "Organization", "contents_read": false},
    ]});
    let rig = Rig::new(script([reply(200, two_installations.clone())]), true);
    let routes = bind(&rig, Principal::Direct, true);
    let params = json!({});
    let (ty, body) = request(&rig, &routes, INSTALLATIONS, params.clone()).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(body, json!({"result": two_installations}));
    assert!(rig.http.steps.lock().unwrap().is_empty());
    assert!(!rig.http.requests.lock().unwrap().is_empty());
    samples.push(json!({"case": "installations-two", "request": {"method": INSTALLATIONS, "params": params}, "reply": frame_sample(ty, body)}));

    let empty_installations = json!({"installations": []});
    let rig = Rig::new(script([reply(200, empty_installations.clone())]), true);
    let routes = bind(&rig, Principal::Direct, true);
    let params = json!({});
    let (ty, body) = request(&rig, &routes, INSTALLATIONS, params.clone()).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(body, json!({"result": empty_installations}));
    assert!(rig.http.steps.lock().unwrap().is_empty());
    samples.push(json!({"case": "installations-empty", "request": {"method": INSTALLATIONS, "params": params}, "reply": frame_sample(ty, body)}));

    let first_page = json!({"repositories": [
        {"full_name": "example-org/alpha", "private": true, "default_branch": "main"},
        {"full_name": "example-org/beta", "private": false, "default_branch": "main"},
    ], "cursor": "synthetic-cursor-0001"});
    let rig = Rig::new(script([reply(200, first_page.clone())]), true);
    let routes = bind(&rig, Principal::Direct, true);
    let params = json!({"installation_id": 1102});
    let (ty, body) = request(&rig, &routes, REPOSITORIES, params.clone()).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(body, json!({"result": first_page}));
    assert_eq!(body["result"]["cursor"], json!("synthetic-cursor-0001"));
    assert!(rig.http.steps.lock().unwrap().is_empty());
    samples.push(json!({"case": "repositories-page-one", "request": {"method": REPOSITORIES, "params": params}, "reply": frame_sample(ty, body)}));

    let last_page = json!({"repositories": [
        {"full_name": "example-org/gamma", "private": false, "default_branch": "trunk"},
    ]});
    let rig = Rig::new(script([reply(200, last_page.clone())]), true);
    let routes = bind(&rig, Principal::Direct, true);
    let params = json!({"installation_id": 1102, "cursor": "synthetic-cursor-0001"});
    let (ty, body) = request(&rig, &routes, REPOSITORIES, params.clone()).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(body, json!({"result": last_page}));
    assert!(body["result"].get("cursor").is_none());
    assert!(rig
        .http
        .requests
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .ends_with("?cursor=synthetic-cursor-0001"));
    assert!(rig.http.steps.lock().unwrap().is_empty());
    samples.push(json!({"case": "repositories-page-two", "request": {"method": REPOSITORIES, "params": params}, "reply": frame_sample(ty, body)}));

    let rig = Rig::new(script([reply(404, json!({"error": "not_found"}))]), true);
    let routes = bind(&rig, Principal::Direct, true);
    let params = json!({});
    let (ty, body) = request(&rig, &routes, INSTALLATIONS, params.clone()).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(
        body["result"]["error"],
        json!({"code": "github_unavailable", "class": "transient", "message": "GitHub repository access isn't turned on yet"})
    );
    assert!(rig.http.steps.lock().unwrap().is_empty());
    samples.push(json!({"case": "installations-disabled", "request": {"method": INSTALLATIONS, "params": params}, "reply": frame_sample(ty, body)}));

    let rig = Rig::new(script([reply(401, json!({"error": "unauthorized"}))]), true);
    let routes = bind(&rig, Principal::Direct, true);
    let params = json!({});
    let (ty, body) = request(&rig, &routes, INSTALLATIONS, params.clone()).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(
        body["result"]["error"],
        json!({"code": "account_sign_in_required", "class": "auth_required"})
    );
    assert!(rig.http.steps.lock().unwrap().is_empty());
    samples.push(json!({"case": "installations-sign-in-required", "request": {"method": INSTALLATIONS, "params": params}, "reply": frame_sample(ty, body)}));

    let limited = Step::RelayReply(BoundedHttpResponse {
        status: 429,
        body: Some(serde_json::to_vec(&json!({"error": "rate_limited"})).unwrap()),
        forbidden_rate_limited: false,
        retry_after_ms: Some(60_000),
    });
    let rig = Rig::new(script([limited]), true);
    let routes = bind(&rig, Principal::Direct, true);
    let params = json!({"installation_id": 1102});
    let (ty, body) = request(&rig, &routes, REPOSITORIES, params.clone()).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(
        body["result"]["error"],
        json!({"code": "rate_limited", "class": "transient", "retry_after_ms": 60_000})
    );
    assert!(rig.http.steps.lock().unwrap().is_empty());
    samples.push(json!({"case": "repositories-rate-limited", "request": {"method": REPOSITORIES, "params": params}, "reply": frame_sample(ty, body)}));

    let rig = Rig::new(vec![], true);
    let routes = bind(&rig, Principal::Direct, false);
    let params = json!({});
    let (ty, body) = request(&rig, &routes, INSTALLATIONS, params.clone()).await;
    assert_eq!(ty, FrameType::Error);
    assert_eq!(
        body,
        json!({"code": "operator_carrier_required", "message": "This operation needs the Alfonso desktop app on a route the daemon trusts."})
    );
    assert!(rig.http.requests.lock().unwrap().is_empty());
    samples.push(json!({"case": "installations-unstamped", "request": {"method": INSTALLATIONS, "params": params}, "reply": frame_sample(ty, body)}));

    pin_picker_samples(&samples);
}

fn pin_picker_samples(samples: &[Value]) {
    use std::{fs, path::Path};
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/github-picker-v1");
    let bytes = format!("{}\n", serde_json::to_string_pretty(samples).unwrap());
    let digest: String = ring::digest::digest(&ring::digest::SHA256, bytes.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let sums = format!("{digest}  samples.json\n");
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("samples.json"), bytes).unwrap();
        fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(fs::read_to_string(dir.join("samples.json")).unwrap(), bytes);
        assert_eq!(fs::read_to_string(dir.join("SHA256SUMS")).unwrap(), sums);
    }
}
