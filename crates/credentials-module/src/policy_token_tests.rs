use super::*;
use crate::policy_token::OP_POLICY_TOKEN;
use async_trait::async_trait;
use credentials_core::{
    admin_ops::GitHubBindingChange,
    agent_policy::{
        github_default_rule_set, github_rule_set_for_test, policy_sha256, AgentPolicy, Approval,
        Class, Identity, Kind,
    },
    federation::NewRemoteRecord,
    fleet_record_guard::{
        FleetKeyBook, FleetRecordGuard, KeyBookSnapshot, ReportSink, ResultState,
    },
    oauth::OAuthCredential,
    refresh_adapters::{github_app::INSTALLATIONS_URL, HttpResponse, HttpTransport, RefreshError},
    store::{
        fleet_records::{DeviceObservation, DeviceSnapshot},
        GitHubAppCreation, GrantOperation, SelectorKind,
    },
    test_support::fleet_records as fixtures,
};
use p256::ecdsa::SigningKey;
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicI64, AtomicUsize, Ordering},
};

#[path = "installation_repositories_tests.rs"]
mod installation_repositories_tests;
#[path = "../tests/support/policy_token_mode_samples.rs"]
mod policy_token_mode_samples;
use crate::switch_samples;

const APP: &str = "github_app:plex-alfonso";
const INSTALLATIONS: &[u8] =
    include_bytes!("../../credentials-core/tests/fixtures/github_app/installations.json");
const EXPIRY_MS: i64 = 4_102_444_800_000;
type HeldPost = (oneshot::Sender<()>, oneshot::Receiver<()>);

#[derive(Default)]
struct Github {
    gets: AtomicUsize,
    posts: Mutex<Vec<Value>>,
    barriers: Mutex<VecDeque<HeldPost>>,
    exchange_faults: Mutex<VecDeque<(u16, Value)>>,
}

impl Github {
    fn stall_next_post(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (seen, arrived) = oneshot::channel();
        let (release, held) = oneshot::channel();
        self.barriers.lock().unwrap().push_back((seen, held));
        (arrived, release)
    }

    fn counts(&self, gets: usize, posts: usize) {
        assert_eq!(self.gets.load(Ordering::SeqCst), gets);
        assert_eq!(self.posts.lock().unwrap().len(), posts);
    }
}

#[async_trait]
impl HttpTransport for Github {
    async fn get(&self, url: &str, _: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        assert_eq!(url, INSTALLATIONS_URL);
        self.gets.fetch_add(1, Ordering::SeqCst);
        let mut reply: Value = serde_json::from_slice(INSTALLATIONS).unwrap();
        reply[0]["account"] = json!({"login":"Org"});
        Ok(HttpResponse {
            status: 200,
            body: serde_json::to_vec(&reply).unwrap(),
        })
    }

    async fn post(
        &self,
        url: &str,
        _: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        let installations: Value = serde_json::from_slice(INSTALLATIONS).unwrap();
        assert_eq!(url, installations[0]["access_tokens_url"].as_str().unwrap());
        assert_eq!(content_type, "application/json");
        let body: Value = serde_json::from_slice(&body).unwrap();
        let (sequence, barrier) = {
            let mut posts = self.posts.lock().unwrap();
            posts.push(body.clone());
            (posts.len(), self.barriers.lock().unwrap().pop_front())
        };
        if let Some((seen, held)) = barrier {
            seen.send(()).unwrap();
            held.await.unwrap();
        }
        if let Some((status, body)) = self.exchange_faults.lock().unwrap().pop_front() {
            return Ok(HttpResponse {
                status,
                body: serde_json::to_vec(&body).unwrap(),
            });
        }
        let repositories: Vec<_> = body["repositories"]
            .as_array()
            .unwrap()
            .iter()
            .map(|repo| json!({"full_name":format!("ORG/{}", repo.as_str().unwrap())}))
            .collect();
        let mut permissions = body["permissions"].clone();
        permissions["metadata"] = json!("read");
        let reply = json!({"token":format!("fixture-token-{sequence}"), "expires_at":"2100-01-01T00:00:00Z", "repositories":repositories, "permissions":permissions});
        Ok(HttpResponse {
            status: 201,
            body: serde_json::to_vec(&reply).unwrap(),
        })
    }
}

fn app_record(client_id: Option<&str>) -> VaultRecord {
    let installations: Value = serde_json::from_slice(INSTALLATIONS).unwrap();
    let oauth = OAuthCredential {
        access_token: "previous-broad-token".to_owned().into(),
        refresh_token: include_str!(
            "../../credentials-core/tests/fixtures/github_app/test_private_key.pem"
        )
        .to_owned()
        .into(),
        expires_at_ms: None,
        token_url: String::new(),
        client_id: Some(
            client_id
                .unwrap_or(installations[0]["client_id"].as_str().unwrap())
                .into(),
        ),
        client_secret: None,
        service_resource: None,
        scopes: vec![],
    };
    VaultRecord::new_oauth(
        "test",
        "github_app",
        oauth,
        b"previous-broad-token".to_vec(),
    )
}

fn setup_with_resources(resources: Vec<String>) -> (Rig, Arc<Github>, String) {
    setup_for_agent(resources, "agent")
}

fn setup_for_agent(resources: Vec<String>, agent: &str) -> (Rig, Arc<Github>, String) {
    setup_with_rules(resources, agent, |_| {})
}

fn setup_with_rules(
    resources: Vec<String>,
    agent: &str,
    edit_rules: impl FnOnce(&mut credentials_core::agent_policy::RuleSet),
) -> (Rig, Arc<Github>, String) {
    let rig = Rig::new();
    let key = root(&rig);
    rig.self_member();
    let manifest_bindings = resources
        .iter()
        .map(|resource| (resource.clone(), json!(agent)))
        .collect::<serde_json::Map<_, _>>();
    let digest = manifest_with_bindings(&rig, 41, Value::Object(manifest_bindings));
    let mut rules = github_default_rule_set().unwrap();
    edit_rules(&mut rules);
    let policy_text = json!({
        "schema":"ck-agent-policy/v1", "version":1, "issued_at_unix_secs":1,
        "root_key_id":key, "rule_sets":{"github":rules},
        "bindings":[{"service":"github","agent":agent,"identity":APP,"resources":resources}],
    })
    .to_string();
    apply(
        &rig.store,
        AdminOpBody::AgentPolicySign {
            v: ADMIN_OP_SCHEMA_V2,
            policy_bytes: policy_text,
            manifest_version: 41,
            approver: "operator".into(),
        },
        "test",
        credentials_core::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    ready(&rig, SELF, 41, &digest);
    rig.store.create(APP, &app_record(None)).unwrap();
    grant(&rig, "aft", APP, GrantOperation::PolicyToken);
    let github = Arc::new(Github::default());
    *rig.surface.policy_tokens.http.lock().unwrap() = Some(github.clone());
    (rig, github, digest)
}

fn setup() -> (Rig, Arc<Github>, String) {
    setup_with_resources(vec!["org/r".into(), "org/s".into()])
}

fn params() -> Value {
    json!({"identity":APP,"service":"github","kind":"add_issue_comment","resource":"org/r","policy_version":1})
}

fn policy_refusal(code: &str, class: &str) -> Value {
    let mut result = refusal(code, class);
    if code != "not_found" {
        result["error"]["mode"] = json!("policy");
    }
    result
}

fn grants_refusal(code: &str, class: &str) -> Value {
    json!({"error":{"code":code,"class":class,"mode":"grants"}})
}

fn params_with_action() -> Value {
    params_with_published_action(
        include_bytes!("../../../test-vectors/github-vocabulary-v1/github-vocabulary.json"),
        "comment",
    )
}

fn params_with_published_action(bytes: &[u8], id: &str) -> Value {
    let published: Value = serde_json::from_slice(bytes).unwrap();
    let action = published["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == id)
        .unwrap();
    let mut request = params();
    request["action"] = action["id"].clone();
    request["action_digest"] = action["definition_digest"].clone();
    request
}

fn grant(rig: &Rig, module: &str, id: &str, op: GrantOperation) {
    rig.store
        .create_read_grant_audited(
            "reserved",
            module,
            SelectorKind::Exact,
            id,
            op,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
}

fn revoke(rig: &Rig, module: &str) {
    rig.store
        .revoke_read_grant_audited(
            "reserved",
            module,
            SelectorKind::Exact,
            APP,
            GrantOperation::PolicyToken,
            AuditCtx::admin(AuditOp::GrantRevoke),
        )
        .unwrap();
}

fn first_uses(rig: &Rig) -> Vec<String> {
    Connection::open(&rig.path).unwrap().prepare(
        "SELECT principal_id FROM auth_events WHERE credential_id = ?1 AND kind = 'scoped_first_use' AND detail = 'policy_token' ORDER BY seq",
    ).unwrap().query_map([APP], |row| row.get(0)).unwrap().collect::<Result<_, _>>().unwrap()
}

fn policy_grant_provenance(rig: &Rig, module: &str, provenance: &str) {
    let rows = Connection::open(&rig.path).unwrap().execute(
        "UPDATE read_grants SET provenance=?1 WHERE principal_id=?2 AND selector=?3 AND operation='policy_token'",
        rusqlite::params![provenance, module, APP],
    ).unwrap();
    assert_eq!(rows, 1);
}

#[tokio::test(start_paused = true)]
async fn grant_revoke_barrier_policy_token_checks_both_authorities_on_mint_and_cache_hit() {
    for in_grants_mode in [false, true] {
        let (mut rig, github) = if in_grants_mode {
            let (rig, github, _) = setup_grants().await;
            (rig, github)
        } else {
            let (rig, github, _) = setup();
            (rig, github)
        };
        let request = if in_grants_mode {
            params_with_action()
        } else {
            params()
        };
        if in_grants_mode {
            assert_eq!(
                Connection::open(&rig.path)
                    .unwrap()
                    .execute("UPDATE fleet_accepted_grants SET provenance='card'", [],)
                    .unwrap(),
                1
            );
        } else {
            policy_grant_provenance(&rig, "aft", "card");
        }
        rig.store.grant_revoke_barrier().arm();
        let binding = rig.store.grant_revoke_barrier().bind("box_first").unwrap();
        let audit = rig.store.audit_tip().unwrap();
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, request.clone()).await,
            refusal("grant_revocations_pending", "transient")
        );
        assert_eq!(rig.store.audit_tip().unwrap(), audit);
        assert!(first_uses(&rig).is_empty());
        github.counts(0, 0);

        rig.store.grant_revoke_barrier().drained(&binding);
        let minted = rig.call("aft", OP_POLICY_TOKEN, request.clone()).await;
        assert!(minted["token"].is_string());
        github.counts(1, 1);
        assert_eq!(first_uses(&rig), ["aft"]);
        let audit = rig.store.audit_tip().unwrap();

        rig.store.grant_revoke_barrier().bind("box_second").unwrap();
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, request.clone()).await,
            refusal("grant_revocations_pending", "transient")
        );
        github.counts(1, 1);
        assert_eq!(rig.store.audit_tip().unwrap(), audit);

        if in_grants_mode {
            assert_eq!(
                Connection::open(&rig.path)
                    .unwrap()
                    .execute("UPDATE fleet_accepted_grants SET provenance='operator'", [],)
                    .unwrap(),
                1
            );
        } else {
            policy_grant_provenance(&rig, "aft", "operator");
        }
        let started = tokio::time::Instant::now();
        assert_eq!(rig.call("aft", OP_POLICY_TOKEN, request).await, minted);
        assert_eq!(tokio::time::Instant::now(), started);
        github.counts(1, 1);
    }
}

/// After a start the vault doesn't know yet which permissions were removed while it was
/// off. Service Connections takes a bot's repositories away when they leave this list, so
/// until then the list must be refused, not shortened.
#[tokio::test(start_paused = true)]
async fn grant_revoke_barrier_refuses_bot_grants_until_the_list_is_whole() {
    let (mut rig, _, fleet) = setup_grants().await;
    fleet.allow_repo(&rig, "02", "org/removed", None).await;
    let provenance = |rig: &Rig, provenance| {
        Connection::open(&rig.path)
            .unwrap()
            .execute(
                "UPDATE fleet_accepted_grants SET provenance=?1",
                [provenance],
            )
            .unwrap();
    };
    provenance(&rig, "card");
    let repositories = |view: &Value| view["bindings"][0]["resources"].clone();
    let before = rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await;
    assert_eq!(
        repositories(&before),
        json!(["org/r", "org/removed", "org/s"])
    );
    let recorded = |rig: &Rig| {
        Connection::open(&rig.path)
            .unwrap()
            .query_row("SELECT generation FROM bot_grants_view", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    let pending = refusal("grant_revocations_pending", "transient");

    rig.store.grant_revoke_barrier().arm();
    let first = rig.store.grant_revoke_barrier().bind("box_bot").unwrap();
    let asked = tokio::time::Instant::now();
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        pending
    );
    assert_eq!(asked.elapsed(), Duration::from_secs(2));
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "plexus");
    ingress
        .dispatch(&rig, request(OP_BOT_GRANTS_WATCH, json!({}), 1, 41))
        .await;
    assert_eq!(reply(&mut rig, 41).await, pending);

    // The removal that waited is applied before the list is served again.
    let remove = fixtures::device_revoke(
        "a1".repeat(16),
        GRANT_FLEET,
        "02".repeat(16),
        20,
        &fleet.key,
    );
    fleet.deliver(&rig, &remove).await;
    assert_eq!(json!(recorded(&rig)), before["generation"]);
    rig.store.grant_revoke_barrier().drained(&first);
    let whole = rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await;
    assert_eq!(repositories(&whole), json!(["org/r", "org/s"]));
    assert_ne!(whole["generation"], before["generation"]);

    // An open watch says nothing about a list it can't read, and tells once it can.
    ingress
        .dispatch(&rig, request(OP_BOT_GRANTS_WATCH, json!({}), 1, 42))
        .await;
    assert_eq!(
        rig.notice(1, 42, 1).await["generation"],
        whole["generation"]
    );
    let second = rig
        .store
        .grant_revoke_barrier()
        .bind("box_bot_next")
        .unwrap();
    // Long enough for its own retries. The next notice is still number 2.
    tokio::time::sleep(Duration::from_secs(120)).await;
    fleet.allow_repo(&rig, "03", "org/t", None).await;
    rig.store.grant_revoke_barrier().drained(&second);
    let notice = rig.notice(1, 42, 2).await;
    let after = rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await;
    assert_eq!(notice["generation"], after["generation"]);
    assert_eq!(repositories(&after), json!(["org/r", "org/s", "org/t"]));

    // Permissions from the command line never wait.
    provenance(&rig, "operator");
    rig.store
        .grant_revoke_barrier()
        .bind("box_bot_last")
        .unwrap();
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        after
    );
}

async fn reply(rig: &mut Rig, corr: u64) -> Value {
    let received = frame(rig).await;
    assert_eq!(
        (received.header.ty, received.header.corr),
        (FrameType::Response, corr)
    );
    body(&received)["result"].clone()
}

async fn signal(signal: oneshot::Receiver<()>) {
    tokio::time::timeout(Duration::from_secs(5), signal)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn policy_token_action_pair_and_legacy_requests_have_the_same_reply_bytes() {
    let (mut rig, github, _) = setup();
    let expected = br#"{"result":{"expires_at_ms":4102444800000,"mode":"policy","permissions":{"issues":"write","pull_requests":"write"},"repositories":["org/r"],"token":"fixture-token-1"}}"#;
    for (corr, request) in [(1, params_with_action()), (2, params())] {
        rig.request(caller("aft"), OP_POLICY_TOKEN, request, 1, corr)
            .await;
        let response = frame(&mut rig).await;
        assert_eq!(
            (response.header.ty, response.header.corr),
            (FrameType::Response, corr)
        );
        assert_eq!(response.body.as_slice(), expected);
    }
    let mut unbound = params_with_action();
    unbound["resource"] = json!("org/unbound");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, unbound).await,
        refusal("not_found", "permanent")
    );
    github.counts(1, 1);
}

async fn assert_action_refused(request: Value) {
    let (mut rig, github, _) = setup();
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, request).await,
        policy_refusal("action_digest_unsupported", "permanent")
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(0, 0);
}

#[tokio::test]
async fn policy_token_action_refuses_wrong_digest_before_policy_evaluation() {
    let mut request = params_with_action();
    request["action_digest"] = json!("synthetic-wrong-action-digest");
    request["policy_version"] = json!(2);
    assert_action_refused(request).await;
}

#[tokio::test]
async fn policy_token_action_refuses_kind_outside_action() {
    let mut request = params_with_action();
    request["kind"] = json!("update_issue_comment");
    assert_action_refused(request).await;
}

#[tokio::test]
async fn policy_token_action_refuses_unknown_action() {
    let mut request = params_with_action();
    request["action"] = json!("synthetic-unknown-action");
    assert_action_refused(request).await;
}

#[tokio::test]
async fn policy_token_action_refuses_incomplete_or_nonstring_pairs_as_invalid_params() {
    let (mut rig, github, _) = setup();
    let mut corr = 1;
    for field in ["action", "action_digest"] {
        let mut missing = params_with_action();
        missing.as_object_mut().unwrap().remove(field);
        let mut null = params_with_action();
        null[field] = Value::Null;
        let mut number = params_with_action();
        number[field] = json!(7);
        for request in [missing, null, number] {
            rig.request(caller("aft"), OP_POLICY_TOKEN, request, 1, corr)
                .await;
            let response = frame(&mut rig).await;
            assert_eq!(
                (response.header.ty, response.header.corr),
                (FrameType::Error, corr)
            );
            assert_eq!(body(&response)["code"], "invalid_params");
            assert!(body(&response).get("mode").is_none());
            corr += 1;
        }
    }
    assert!(first_uses(&rig).is_empty());
    github.counts(0, 0);
}

#[tokio::test]
async fn policy_token_action_preserves_caller_grant_and_service_refusals() {
    let (mut rig, github, _) = setup();
    grant(&rig, "other", APP, GrantOperation::PolicyToken);
    let mut request = params_with_action();
    request["action_digest"] = json!("synthetic-wrong-action-digest");
    for module in ["other", "plexus"] {
        assert_eq!(
            rig.call(module, OP_POLICY_TOKEN, request.clone()).await,
            refusal("not_found", "permanent")
        );
    }
    request["service"] = json!("other");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, request).await,
        refusal("not_found", "permanent")
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(0, 0);
}

#[tokio::test]
async fn policy_token_local_refusals_do_not_call_github_or_record_first_use() {
    let (mut rig, github, digest) = setup();
    grant(&rig, "plexus", APP, GrantOperation::Read);
    grant(&rig, "other", APP, GrantOperation::PolicyToken);
    assert_eq!(
        rig.call("other", OP_POLICY_TOKEN, params()).await,
        refusal("not_found", "permanent")
    );
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params()).await,
        refusal("not_found", "permanent")
    );
    grant(
        &rig,
        "aft",
        "github_app:unbound",
        GrantOperation::PolicyToken,
    );
    for (field, value, code) in [
        ("service", json!("other"), "not_found"),
        ("policy_version", json!(2), "policy_version_not_active"),
        ("identity", json!("github_app:unbound"), "not_found"),
        ("kind", json!("absent"), "not_found"),
        ("resource", json!("Org/R"), "not_found"),
        ("resource", json!("org/unbound"), "not_found"),
        ("resource", json!("binding"), "not_found"),
    ] {
        let mut request = params();
        request[field] = value;
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, request).await,
            policy_refusal(code, "permanent")
        );
    }
    report_version(&rig, SELF, 41, &digest, GhManifestVerdict::Invalid);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        policy_refusal("policy_version_not_active", "permanent")
    );
    ready(&rig, SELF, 41, &digest);
    rig.sql("ALTER TABLE read_grants RENAME TO unavailable_grants");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        policy_refusal("store_error", "transient")
    );
    rig.sql("ALTER TABLE unavailable_grants RENAME TO read_grants");
    assert_eq!(
        rig.call("aft", crate::OP_GET_SCOPED, json!({"credential_id": APP}))
            .await,
        refusal("not_found", "permanent")
    );
    for (state, code, class) in [
        ("needs_reauth", "needs_reauth", "auth_required"),
        ("retired", "needs_reauth", "auth_required"),
        ("corrupt", "corrupt", "permanent"),
    ] {
        rig.sql(&format!(
            "UPDATE credentials SET state = '{state}' WHERE credential_id = '{APP}'"
        ));
        let expected = refusal(code, class);
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, params()).await,
            policy_refusal(code, class)
        );
        assert_eq!(
            rig.call(
                "plexus",
                crate::OP_GET_SCOPED,
                json!({"credential_id": APP})
            )
            .await,
            expected
        );
    }
    rig.sql(&format!(
        "DELETE FROM credentials WHERE credential_id = '{APP}'"
    ));
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        policy_refusal("not_installed", "permanent")
    );
    rig.store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: APP.into(),
            home_member: OTHER.into(),
            refresh_adapter: Some("github_app".into()),
            detected_plan: None,
            identity: Default::default(),
            home_version: 1,
            categories: vec![],
        })
        .unwrap();
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        policy_refusal("not_installed", "permanent")
    );
    rig.store.remote_remove_audited(APP).unwrap();
    rig.store.create(APP, &app_record(Some(""))).unwrap();
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        policy_refusal("installation_unusable", "permanent")
    );
    rig.sql(&format!(
        "DELETE FROM credentials WHERE credential_id = '{APP}'"
    ));
    rig.store
        .create(
            APP,
            &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"not-an-app".to_vec(), None),
        )
        .unwrap();
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        policy_refusal("installation_unusable", "permanent")
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(0, 0);
}

#[tokio::test]
async fn policy_token_missing_version_is_inactive_but_wrong_types_are_invalid() {
    let (mut rig, github, _) = setup();
    rig.store.set_authorization_mode_for_test("policy").unwrap();
    let mut missing = params();
    missing.as_object_mut().unwrap().remove("policy_version");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, missing).await,
        policy_refusal("policy_version_not_active", "permanent")
    );
    for (corr, field, value) in [
        (2, "policy_version", json!("1")),
        (3, "policy_version", Value::Null),
        (4, "unknown_field", json!(1)),
    ] {
        let mut malformed = params();
        malformed[field] = value;
        rig.request(caller("aft"), OP_POLICY_TOKEN, malformed, 1, corr)
            .await;
        let response = frame(&mut rig).await;
        assert_eq!(
            (response.header.ty, response.header.corr),
            (FrameType::Error, corr)
        );
        assert_eq!(body(&response)["code"], "invalid_params");
        assert!(body(&response).get("mode").is_none());
    }
    github.counts(0, 0);
}

#[tokio::test]
async fn policy_token_bad_mode_read_has_no_mode_or_github_call() {
    let (mut rig, github, _) = setup();
    rig.store
        .set_authorization_mode_for_test("unknown")
        .unwrap();
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        refusal("store_error", "transient")
    );
    assert_eq!(
        rig.call("other", OP_POLICY_TOKEN, json!({"bad": true}))
            .await,
        refusal("not_found", "permanent")
    );
    rig.store.set_authorization_mode_for_test("policy").unwrap();
    rig.sql("ALTER TABLE settings RENAME COLUMN value TO unavailable_value");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        refusal("store_error", "transient")
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(0, 0);
}

#[tokio::test]
async fn policy_token_grants_ignores_policy_version() {
    let (mut rig, github, _) = setup();
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    for (mut request, expected) in [
        (params(), grants_refusal("action_required", "permanent")),
        (
            params_with_action(),
            grants_refusal("grant_not_in_effect", "permanent"),
        ),
    ] {
        request.as_object_mut().unwrap().remove("policy_version");
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, request.clone()).await,
            expected
        );
        request["policy_version"] = json!(2);
        assert_eq!(rig.call("aft", OP_POLICY_TOKEN, request).await, expected);
    }
    assert!(first_uses(&rig).is_empty());
    github.counts(0, 0);
}

const GRANT_FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const GRANT_MACHINE: &str = "deadbeef100000000000000000000000";
const GRANT_ROW: &str = "fleet:agent:agent_example_a|bot:github_app:20418|repository:github:org/r";

struct IgnoreReports;
impl ReportSink for IgnoreReports {
    fn enqueue(&self, _: credentials_core::fleet_record_guard::FleetReport) {}
}

struct FleetGrantFixture {
    guard: FleetRecordGuard,
    key: SigningKey,
    keys: KeyBookSnapshot,
}

impl FleetGrantFixture {
    fn new(rig: &Rig) -> Self {
        rig.store.fleet_name_current(GRANT_FLEET).unwrap();
        rig.sql(&format!(
            "UPDATE credentials SET github_app_id = '20418', github_app_agent = 'agent_example_a',
             github_app_slug = 'plex-alfonso', github_app_created_at_ms = 0 WHERE credential_id = '{APP}'"
        ));
        let device = "00000000000000000000000000000001";
        let key = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
        let public = key.verifying_key().to_encoded_point(false);
        Connection::open(&rig.path).unwrap().execute(
        "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms)
         VALUES (?1, 'fixture-pairing', zeroblob(32), ?2, 1)",
        rusqlite::params![device, public.as_bytes()],
        ).unwrap();
        Self {
            guard: FleetRecordGuard::new(GRANT_MACHINE.into()),
            key,
            keys: KeyBookSnapshot {
                devices: DeviceSnapshot {
                    devices: vec![DeviceObservation {
                        device_fingerprint: device.into(),
                        pairing_id: "fixture-pairing".into(),
                        approval_key_fingerprint: policy_sha256(public.as_bytes()),
                        approval_public_key: None,
                        fleet_records: true,
                        fleet_since_ms: 1,
                    }],
                    self_app: None,
                    removed_from_account: false,
                },
                paired_boxes: Default::default(),
                peer_versions: vec![],
                observed_at_ms: 20,
            },
        }
    }

    async fn deliver(&self, rig: &Rig, bytes: &[u8]) {
        let keys = self.keys.reconcile(&rig.store, &self.guard).unwrap();
        self.deliver_with_keys(rig, bytes, keys).await;
    }

    async fn deliver_with_keys(&self, rig: &Rig, bytes: &[u8], keys: FleetKeyBook) {
        let answer = self
            .guard
            .deliver(
                &rig.store,
                bytes,
                || 20,
                std::future::ready(Some(keys)),
                &IgnoreReports,
            )
            .await
            .unwrap();
        assert_eq!(answer.state, ResultState::Applied, "{answer:?}");
    }

    async fn allow(&self, rig: &Rig, id: &str) {
        let mut input = fixtures::grant_input(id.repeat(16), GRANT_MACHINE);
        input.rows[0]
            .actions
            .push(fixtures::action("comment", "v1"));
        let mut sibling = input.rows[0].clone();
        for (row, repo) in [(&mut input.rows[0], "org/r"), (&mut sibling, "org/s")] {
            let resource = row.resource.as_mut().unwrap();
            resource.key = format!("github:{repo}");
            resource.label = repo.into();
        }
        input.rows.push(sibling);
        let (_, bytes) = fixtures::device_grant(input, GRANT_FLEET, 10, 100, &self.key);
        self.deliver(rig, &bytes).await;
    }

    async fn allow_repo(&self, rig: &Rig, id: &str, repo: &str, expires_at_ms: Option<i64>) {
        let mut input = fixtures::grant_input(id.repeat(16), GRANT_MACHINE);
        input.expires_at_ms = expires_at_ms;
        let resource = input.rows[0].resource.as_mut().unwrap();
        resource.key = format!("github:{repo}");
        resource.label = repo.into();
        let (_, bytes) = fixtures::device_grant(input, GRANT_FLEET, 10, 100, &self.key);
        self.deliver(rig, &bytes).await;
    }
}

async fn setup_grants() -> (Rig, Arc<Github>, FleetGrantFixture) {
    let rig = Rig::new();
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    rig.store.create(APP, &app_record(None)).unwrap();
    grant(&rig, "aft", APP, GrantOperation::PolicyToken);
    let fleet = FleetGrantFixture::new(&rig);
    fleet.allow(&rig, "01").await;
    let github = Arc::new(Github::default());
    *rig.surface.policy_tokens.http.lock().unwrap() = Some(github.clone());
    *rig.surface.policy_tokens.clock.lock().unwrap() = Some(Arc::new(|| 20));
    (rig, github, fleet)
}

fn pause_grants(rig: &Rig) {
    Connection::open(&rig.path)
        .unwrap()
        .execute(
            "INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES (?1, 1)",
            [GRANT_FLEET],
        )
        .unwrap();
}

#[tokio::test]
async fn bot_grants_proposal_visible_while_paused_and_mints_a_plexus_token() {
    use credentials_core::store::{BotGrantProposalOutcome, GhManifestProposalInput};

    let (mut rig, github, _) = setup_for_agent(vec!["org/s".into()], "agent_example_a");
    let fleet = FleetGrantFixture::new(&rig);
    rig.store
        .set_manifest_one_tap_audited(true, AuditCtx::admin(AuditOp::GhManifestOneTapSet))
        .unwrap();
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    let BotGrantProposalOutcome::Pending(proposal) = rig
        .store
        .propose_bot_grant(
            &GhManifestProposalInput {
                agent_id: "agent_example_a".into(),
                app_id: 20418,
                app_slug: "plex-alfonso".into(),
                repo: "Org/R".into(),
                installation_permissions: BTreeMap::new(),
            },
            Some(GRANT_MACHINE),
            || true,
            || 10,
        )
        .unwrap()
    else {
        panic!("expected a grants-mode proposal")
    };
    let filing = rig
        .store
        .claim_bot_grant_filing(&proposal.grant_id, || 11)
        .unwrap()
        .unwrap();
    let signed =
        fixtures::sign_filed_grant(&filing.record_bytes, &filing.payload_bytes, &fleet.key);
    fleet.deliver(&rig, &signed).await;
    pause_grants(&rig);
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        json!({"mode":"grants", "generation":2, "bindings":[
            {"service":"github", "agent":"agent_example_a", "identity":APP, "resources":["org/r"]}
        ]})
    );

    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    *rig.surface.policy_tokens.clock.lock().unwrap() = Some(Arc::new(|| 20));
    let mut request = params_with_action();
    request.as_object_mut().unwrap().remove("policy_version");
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, request.clone()).await,
        grants_refusal("grant_paused", "transient")
    );
    rig.store.fleet_records_caught_up(GRANT_FLEET, 21).unwrap();
    let minted = rig.call("plexus", OP_POLICY_TOKEN, request).await;
    assert_eq!(minted["mode"], "grants");
    assert_eq!(minted["token"], "fixture-token-1");
    github.counts(1, 1);
    assert_eq!(
        github.posts.lock().unwrap()[0]["repositories"],
        json!(["r"])
    );
}

#[tokio::test]
async fn policy_watch_notices_when_the_signed_switch_commit_changes_the_served_pair() {
    let (mut rig, _, digest) = setup_with_rules(vec!["org/r".into()], "agent_example_a", |rules| {
        *rules = github_rule_set_for_test("cortexkit-defaults-2026.12.7");
    });
    let fleet = FleetGrantFixture::new(&rig);
    let keys = fleet.keys.reconcile(&rig.store, &fleet.guard).unwrap();
    let start = rig
        .store
        .start_policy_migration(true, Some(GRANT_MACHINE), || 10)
        .unwrap();
    let filing = rig
        .store
        .claim_migration_filing(&start.grant_id, || 11)
        .unwrap()
        .unwrap();
    let signed =
        fixtures::sign_filed_grant(&filing.record_bytes, &filing.payload_bytes, &fleet.key);

    let report_conn = Connection::open(&rig.path).unwrap();
    let set_digest = |digest: &str| {
        assert_eq!(
            report_conn
                .execute(
                    "UPDATE gh_manifest_activations SET payload_sha256 = ?1 WHERE member_id = ?2",
                    rusqlite::params![digest, SELF],
                )
                .unwrap(),
            1
        );
    };
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "plexus");
    let mut completed = rig.surface.watches.completed.subscribe();
    set_digest(&"0".repeat(64));
    ingress.open(&rig, 1, 41).await;
    policy_notice(&mut rig, 41, 1, ABSENT, &ABSENT).await;
    wait_count(&mut completed, 1).await;

    // Restore convergence without a store wake so signed delivery can pass its checks.
    // The test-only drop_report_on_switch trigger removes that report inside the switch
    // transaction. Only the switch commit wakes the watch; report selection would still
    // see no ready pair, while grants mode serves the frozen pair.
    set_digest(&digest);
    rig.sql(&format!(
        "CREATE TRIGGER drop_report_on_switch AFTER UPDATE OF phase ON agent_policy_migration
         WHEN NEW.phase = 'switched' BEGIN
             DELETE FROM gh_manifest_activations WHERE member_id = '{SELF}';
         END;"
    ));
    fleet.deliver_with_keys(&rig, &signed, keys).await;
    assert_eq!(rig.store.migration_status(20).unwrap().phase, "switched");
    policy_notice(
        &mut rig,
        41,
        2,
        json!(start.policy_version),
        &json!(start.policy_sha256),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn bot_grants_switch_view_samples_follow_signed_apply_and_revoke() {
    let (mut rig, _, _) = setup_with_rules(vec!["org/r".into()], "agent_example_a", |rules| {
        *rules = github_rule_set_for_test("cortexkit-defaults-2026.12.7");
    });
    let fleet = FleetGrantFixture::new(&rig);
    let active = rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await;
    assert_eq!(
        active,
        json!({"mode":"policy", "generation":null, "bindings":null})
    );
    switch_samples::pin("bot-grants-active-policy", &crate::wrap_result(active));

    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "plexus");
    ingress
        .dispatch(&rig, request(OP_BOT_GRANTS_WATCH, json!({}), 1, 41))
        .await;
    let initial = rig.notice(1, 41, 1).await;
    let pin_notice = |tag, mut notice: Value, seq, generation| {
        assert_eq!(
            notice,
            json!({"mode":"grants", "generation":generation,
            "kind":"changed", "epoch":initial["epoch"], "seq":seq})
        );
        notice["epoch"] = json!("0".repeat(32));
        switch_samples::pin(tag, &notice);
    };

    let start = rig
        .store
        .start_policy_migration(true, Some(GRANT_MACHINE), || 10)
        .unwrap();
    let filing = rig
        .store
        .claim_migration_filing(&start.grant_id, || 11)
        .unwrap()
        .unwrap();
    let signed =
        fixtures::sign_filed_grant(&filing.record_bytes, &filing.payload_bytes, &fleet.key);
    fleet.deliver(&rig, &signed).await;
    pin_notice("bot-grants-watch-switch", rig.notice(1, 41, 2).await, 2, 1);
    let active = rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await;
    assert_eq!(
        active,
        json!({"mode":"grants", "generation":1, "bindings":[
            {"service":"github", "agent":"agent_example_a", "identity":APP, "resources":["org/r"]}
        ]})
    );
    switch_samples::pin("bot-grants-active-grants", &crate::wrap_result(active));

    fleet.allow_repo(&rig, "11", "org/s", None).await;
    pin_notice("bot-grants-watch-use", rig.notice(1, 41, 3).await, 3, 2);
    let revoke = fixtures::device_revoke(
        "12".repeat(16),
        GRANT_FLEET,
        "11".repeat(16),
        20,
        &fleet.key,
    );
    fleet.deliver(&rig, &revoke).await;
    pin_notice("bot-grants-watch-revoke", rig.notice(1, 41, 4).await, 4, 3);
}

#[tokio::test(start_paused = true)]
async fn bot_grants_watch_wakes_at_expiry_only_noticing_loss_of_last_cover() {
    let mut rig = Rig::new();
    rig.store.create(APP, &app_record(None)).unwrap();
    let fleet = FleetGrantFixture::new(&rig);
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    fleet.allow_repo(&rig, "01", "org/r", Some(1_020)).await;
    fleet.allow_repo(&rig, "02", "org/r", Some(2_020)).await;

    let start = tokio::time::Instant::now();
    assert!(rig
        .surface
        .watches
        .bot_grants_clock
        .set(Box::new(move || {
            20 + u64::try_from(start.elapsed().as_millis()).unwrap()
        }))
        .is_ok());
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "plexus");
    let mut completed = rig.surface.watches.completed.subscribe();
    ingress
        .dispatch(&rig, request(OP_BOT_GRANTS_WATCH, json!({}), 1, 41))
        .await;
    let initial = rig.notice(1, 41, 1).await;
    assert_eq!(
        initial,
        json!({"kind":"changed", "epoch":initial["epoch"], "seq":1, "mode":"grants", "generation":2})
    );
    wait_count(&mut completed, 1).await;

    tokio::time::advance(Duration::from_secs(1)).await;
    wait_count(&mut completed, 2).await;
    assert!(
        rig.rx.try_recv().is_err(),
        "one unexpired grant still covers the repository"
    );
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await["generation"],
        2
    );

    let changed = tokio::time::timeout(Duration::from_secs(5), rig.notice(1, 41, 2))
        .await
        .unwrap();
    assert_eq!(
        changed,
        json!({"kind":"changed", "epoch":initial["epoch"], "seq":2, "mode":"grants", "generation":3})
    );
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        json!({"mode":"grants", "generation":3, "bindings":[]})
    );
}

#[tokio::test(start_paused = true)]
async fn bot_grants_generation_counts_apply_and_revoke_with_or_without_a_watch() {
    let mut rig = Rig::new();
    rig.store.create(APP, &app_record(None)).unwrap();
    let fleet = FleetGrantFixture::new(&rig);
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    let baseline = rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await;
    assert_eq!(
        baseline,
        json!({"mode":"grants", "generation":1, "bindings":[]})
    );

    let apply_and_revoke = async |rig: &Rig, suffix: &str, revoke: &str| {
        fleet.allow_repo(rig, suffix, "org/r", None).await;
        let revoke = fixtures::device_revoke(
            revoke.repeat(16),
            GRANT_FLEET,
            suffix.repeat(16),
            20,
            &fleet.key,
        );
        fleet.deliver(rig, &revoke).await;
    };
    apply_and_revoke(&rig, "11", "12").await;
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        json!({"mode":"grants", "generation":3, "bindings":[]})
    );

    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "plexus");
    ingress
        .dispatch(&rig, request(OP_BOT_GRANTS_WATCH, json!({}), 1, 41))
        .await;
    let first = rig.notice(1, 41, 1).await;
    assert_eq!(first["generation"], 3);
    apply_and_revoke(&rig, "13", "14").await;
    let next = tokio::time::timeout(Duration::from_secs(5), rig.notice(1, 41, 2))
        .await
        .unwrap();
    assert_eq!(
        next,
        json!({"kind":"changed", "epoch":first["epoch"], "seq":2, "mode":"grants", "generation":5})
    );
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        json!({"mode":"grants", "generation":5, "bindings":[]})
    );
}

#[tokio::test]
async fn bot_grants_active_persists_expiry_without_a_watch() {
    let mut rig = Rig::new();
    rig.store.create(APP, &app_record(None)).unwrap();
    let fleet = FleetGrantFixture::new(&rig);
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    fleet.allow_repo(&rig, "01", "org/r", Some(80)).await;
    let clock = Arc::new(AtomicUsize::new(79));
    let read_clock = Arc::clone(&clock);
    assert!(rig
        .surface
        .watches
        .bot_grants_clock
        .set(Box::new(move || read_clock.load(Ordering::SeqCst) as u64))
        .is_ok());
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        json!({"mode":"grants", "generation":2, "bindings":[
            {"service":"github", "agent":"agent_example_a", "identity":APP, "resources":["org/r"]}
        ]})
    );
    clock.store(80, Ordering::SeqCst);
    for _ in 0..2 {
        assert_eq!(
            rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
            json!({"mode":"grants", "generation":3, "bindings":[]})
        );
    }
    let (generation, digest, dirty): (i64, String, bool) = Connection::open(&rig.path)
        .unwrap()
        .query_row(
            "SELECT generation, digest, dirty FROM bot_grants_view",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (generation, digest, dirty),
        (3, policy_sha256(b"[]"), false)
    );
}

#[tokio::test]
async fn policy_token_grants_requests_only_the_kind_scope_and_reports_missing_app_permission() {
    let (mut rig, github, _) = setup_grants().await;
    let mut request = params_with_action();
    request["resource"] = json!("Org/R");
    request.as_object_mut().unwrap().remove("policy_version");
    pause_grants(&rig);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, request.clone()).await,
        grants_refusal("grant_paused", "transient")
    );
    github.counts(0, 0);
    rig.store.fleet_records_caught_up(GRANT_FLEET, 21).unwrap();

    github.exchange_faults.lock().unwrap().push_back((
        422,
        json!({"message":"Permission is not granted to the GitHub App"}),
    ));
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, request).await,
        grants_refusal("policy_token_scope_unavailable", "permanent")
    );
    github.counts(1, 1);
    assert_eq!(
        github.posts.lock().unwrap()[0],
        json!({
            "repositories":["r"],"permissions":{"issues":"write","pull_requests":"write"}
        })
    );
    assert!(first_uses(&rig).is_empty());
}

#[tokio::test]
async fn policy_token_grants_workflow_writes_need_their_group_and_rerun_mints_only_actions_write() {
    const V1_5: &[u8] =
        include_bytes!("../../../test-vectors/github-vocabulary-v1.5/github-vocabulary.json");
    const RERUN: &str = "github.actions.run.rerun";
    const DISPATCH: &str = "github.actions.workflow.dispatch";
    let request = |kind| {
        let mut request = params_with_published_action(V1_5, kind);
        request["kind"] = json!(kind);
        request.as_object_mut().unwrap().remove("policy_version");
        request
    };

    let mut rig = Rig::new();
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    rig.store.create(APP, &app_record(None)).unwrap();
    grant(&rig, "aft", APP, GrantOperation::PolicyToken);
    let fleet = FleetGrantFixture::new(&rig);
    let github = Arc::new(Github::default());
    *rig.surface.policy_tokens.http.lock().unwrap() = Some(github.clone());
    *rig.surface.policy_tokens.clock.lock().unwrap() = Some(Arc::new(|| 20));

    let mut input = fixtures::grant_input("01".repeat(16), GRANT_MACHINE);
    input.rows = vec![fixtures::bot_row("agent_example_a", "20418", "org/r")];
    let (_, signed) = fixtures::device_grant(input.clone(), GRANT_FLEET, 10, 100, &fleet.key);
    fleet.deliver(&rig, &signed).await;
    rig.store.fleet_records_caught_up(GRANT_FLEET, 20).unwrap();

    let not_granted = grants_refusal("grant_not_in_effect", "permanent");
    for kind in [
        "github.actions.run.cancel",
        "github.actions.run.force_cancel",
        RERUN,
        "github.actions.run.rerun_failed",
        "github.actions.job.rerun",
        DISPATCH,
    ] {
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, request(kind)).await,
            not_granted,
            "{kind} is not granted by Read, Change or Send"
        );
    }
    github.counts(0, 0);

    let fallback = rig
        .call("aft", OP_POLICY_TOKEN, request("github.repo.read_other"))
        .await;
    assert_eq!(fallback["permissions"]["actions"], "read");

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
    input.grant_id = "02".repeat(16);
    input.rows[0].groups.push(group);
    let (_, signed) = fixtures::device_grant(input, GRANT_FLEET, 10, 100, &fleet.key);
    fleet.deliver(&rig, &signed).await;

    let rerun = rig.call("aft", OP_POLICY_TOKEN, request(RERUN)).await;
    assert_eq!(rerun["mode"], "grants");
    assert_eq!(rerun["repositories"], json!(["org/r"]));
    assert_eq!(rerun["permissions"], json!({"actions":"write"}));
    assert_eq!(
        github.posts.lock().unwrap()[1],
        json!({"repositories":["r"],"permissions":{"actions":"write"}})
    );
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, request(DISPATCH)).await,
        not_granted
    );
    assert_eq!(github.posts.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn policy_token_grants_preserves_common_check_order() {
    let (mut rig, github, _) = setup();
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    let request = params_with_action();
    let mut unsupported = request.clone();
    unsupported["action_digest"] = json!("0".repeat(64));

    let not_found = refusal("not_found", "permanent");
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, unsupported.clone())
            .await,
        not_found
    );
    let mut wrong_service = unsupported.clone();
    wrong_service["service"] = json!("other");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, wrong_service).await,
        not_found
    );

    for (corr, field) in [(1, "action"), (2, "action_digest")] {
        let mut malformed = request.clone();
        malformed.as_object_mut().unwrap().remove(field);
        rig.request(caller("aft"), OP_POLICY_TOKEN, malformed, 1, corr)
            .await;
        let response = frame(&mut rig).await;
        assert_eq!(
            (response.header.ty, response.header.corr),
            (FrameType::Error, corr)
        );
        assert_eq!(body(&response)["code"], "invalid_params", "missing {field}");
        assert!(body(&response).get("mode").is_none());
    }
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, unsupported.clone()).await,
        grants_refusal("action_digest_unsupported", "permanent")
    );
    use_remote_home(&rig);
    rig.sql("ALTER TABLE read_grants RENAME TO unavailable_grants");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, unsupported).await,
        not_found
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(0, 0);
}

#[tokio::test]
async fn policy_token_treats_retired_proof_members_as_unknown() {
    let (mut rig, github, _) = setup();
    for mode in ["policy", "grants"] {
        rig.store.set_authorization_mode_for_test(mode).unwrap();
        let mut request = params_with_action();
        request["unknown_member"] = json!(true);
        rig.request(caller("aft"), OP_POLICY_TOKEN, request, 1, 1)
            .await;
        let unknown = frame(&mut rig).await;
        assert_eq!(unknown.header.ty, FrameType::Error);
        assert_eq!(body(&unknown)["code"], "invalid_params");
        for (field, value) in [
            ("approval_request_id", json!("01ARZ3NDEKTSV4RRFFQ69G5FAV")),
            ("request_sha256", json!("a".repeat(64))),
        ] {
            let mut request = params_with_action();
            request[field] = value;
            rig.request(caller("aft"), OP_POLICY_TOKEN, request, 1, 2)
                .await;
            let reply = frame(&mut rig).await;
            assert_eq!(reply.header.ty, unknown.header.ty, "{mode} {field}");
            assert_eq!(reply.body, unknown.body, "{mode} {field}");
        }
    }
    github.counts(0, 0);
}

#[tokio::test]
async fn policy_token_mints_for_a_local_app_on_a_non_home_fleet_vault() {
    let (mut rig, github, _) = setup();
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    use_remote_home(&rig);
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params()).await,
        refusal("not_found", "permanent")
    );
    github.counts(0, 0);

    rig.sql("UPDATE secret_permission_state SET mode = 'fleet' WHERE singleton = 1");
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params()).await["token"],
        "fixture-token-1"
    );
    github.counts(1, 1);
}

#[tokio::test]
async fn policy_token_routes_hide_role_failures_and_never_relay() {
    let (mut rig, github, _) = setup();
    let ingress = Ingress::new(&rig);
    let not_found = refusal("not_found", "permanent");
    use_remote_home(&rig);
    for corr in [2, 3] {
        ingress.bind(&rig, 1, "aft");
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, corr))
            .await;
        assert_eq!(reply(&mut rig, corr).await, not_found);
        if corr == 2 {
            rig.sql(&format!(
                "DELETE FROM settings WHERE name = '{}'",
                credentials_core::federation::SELF_MEMBER_SETTING
            ));
        }
    }
    rig.sql(&format!(
        "UPDATE settings SET value = 'broken' WHERE name = '{}'",
        credentials_core::store::SECRET_HOME_SETTING
    ));
    for (corr, module, expected) in [
        (4, "other", not_found),
        (5, "aft", policy_refusal("store_error", "transient")),
    ] {
        ingress.bind(&rig, 1, module);
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, json!({"bad":true}), 1, corr))
            .await;
        assert_eq!(reply(&mut rig, corr).await, expected);
    }
    assert!(first_uses(&rig).is_empty());
    github.counts(0, 0);
}

#[tokio::test]
async fn policy_token_returns_exact_scope_and_a_cache_hit_still_needs_a_grant() {
    let (mut rig, github, _) = setup();
    let expected_permissions = json!({"issues":"write", "pull_requests":"write"});
    rig.request(caller("aft"), OP_POLICY_TOKEN, params(), 1, 1)
        .await;
    let response = frame(&mut rig).await;
    assert_eq!(response.header.ty, FrameType::Response);
    assert_eq!(response.body.as_slice(), br#"{"result":{"expires_at_ms":4102444800000,"mode":"policy","permissions":{"issues":"write","pull_requests":"write"},"repositories":["org/r"],"token":"fixture-token-1"}}"#);
    let first = body(&response)["result"].clone();
    assert_eq!(
        first,
        json!({"token":"fixture-token-1","expires_at_ms":EXPIRY_MS,"mode":"policy","repositories":["org/r"],"permissions":expected_permissions})
    );
    assert_eq!(
        github.posts.lock().unwrap()[0],
        json!({"repositories":["r"],"permissions":expected_permissions})
    );
    assert_eq!(rig.call("aft", OP_POLICY_TOKEN, params()).await, first);
    let mut same_scope = params();
    same_scope["kind"] = json!("update_issue_comment");
    assert_eq!(rig.call("aft", OP_POLICY_TOKEN, same_scope).await, first);
    grant(&rig, "other", APP, GrantOperation::PolicyToken);
    for module in ["plexus", "other"] {
        assert_eq!(
            rig.call(module, OP_POLICY_TOKEN, params()).await,
            refusal("not_found", "permanent")
        );
    }
    let mut stale = params();
    stale["policy_version"] = json!(2);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, stale).await,
        policy_refusal("policy_version_not_active", "permanent")
    );
    assert_eq!(first_uses(&rig), ["aft"]);
    github.counts(1, 1);

    let mut whole = params();
    whole["kind"] = json!("node_repository");
    whole["resource"] = json!("binding");
    let result = rig.call("aft", OP_POLICY_TOKEN, whole).await;
    assert_eq!(result["repositories"], json!(["org/r", "org/s"]));
    assert_eq!(
        github.posts.lock().unwrap()[1]["repositories"],
        json!(["r", "s"])
    );
    assert_ne!(result["permissions"], expected_permissions);
    let mut other_repo = params();
    other_repo["resource"] = json!("org/s");
    let result = rig.call("aft", OP_POLICY_TOKEN, other_repo).await;
    assert_eq!(result["repositories"], json!(["org/s"]));
    assert_eq!(result["permissions"], expected_permissions);
    assert_eq!(
        github.posts.lock().unwrap()[2]["repositories"],
        json!(["s"])
    );
    let mut other_permissions = params();
    other_permissions["kind"] = json!("node_repository");
    let result = rig.call("aft", OP_POLICY_TOKEN, other_permissions).await;
    assert_eq!(result["repositories"], json!(["org/r"]));
    assert_ne!(result["permissions"], expected_permissions);
    assert_eq!(first_uses(&rig), ["aft"]);
    github.counts(4, 4);
}

#[tokio::test]
async fn policy_token_narrows_create_pull_request_to_repository_and_ref_permissions() {
    let (mut rig, github, _) = setup();
    let mut request = params();
    request["kind"] = json!("create_pull_request");
    let result = rig.call("aft", OP_POLICY_TOKEN, request).await;
    let permissions = json!({"contents":"read", "pull_requests":"write"});
    assert_eq!(result["repositories"], json!(["org/r"]));
    assert_eq!(result["permissions"], permissions);
    assert_eq!(
        github.posts.lock().unwrap().as_slice(),
        &[json!({"repositories":["r"],"permissions":permissions})]
    );
}

#[tokio::test]
async fn policy_token_narrows_workflow_runs_to_one_repository_and_actions_read() {
    let (mut rig, github, _) = setup();
    let mut request = params();
    request["kind"] = json!("github.actions.workflow.runs");
    let result = rig.call("aft", OP_POLICY_TOKEN, request).await;
    let permissions = json!({"actions":"read"});
    assert_eq!(result["repositories"], json!(["org/r"]));
    assert_eq!(result["permissions"], permissions);
    assert_eq!(
        github.posts.lock().unwrap().as_slice(),
        &[json!({"repositories":["r"],"permissions":permissions})]
    );
}

#[tokio::test]
async fn policy_token_narrows_pull_request_files_to_one_repository_and_read_permissions() {
    let (mut rig, github, _) = setup();
    let mut request = params();
    request["kind"] = json!("github.pull_request.files");
    let result = rig.call("aft", OP_POLICY_TOKEN, request).await;
    let permissions = json!({"contents":"read","pull_requests":"read"});
    assert_eq!(result["repositories"], json!(["org/r"]));
    assert_eq!(result["permissions"], permissions);
    assert_eq!(
        github.posts.lock().unwrap().as_slice(),
        &[json!({"repositories":["r"],"permissions":permissions})]
    );
}

#[tokio::test]
async fn policy_token_fallback_read_gets_exactly_the_seven_read_permissions() {
    let (mut rig, github, _) = setup_with_rules(vec!["org/r".into()], "agent", |rules| {
        *rules = github_rule_set_for_test("cortexkit-defaults-2026.12.7");
    });
    // The caller may also name the published action. It doesn't change the scope.
    let mut request = params_with_published_action(
        include_bytes!("../../../test-vectors/github-vocabulary-v1.3/github-vocabulary.json"),
        "github.repo.read_other",
    );
    request["kind"] = json!("github.repo.read_other");
    let result = rig.call("aft", OP_POLICY_TOKEN, request).await;
    let permissions = json!({
        "actions":"read", "checks":"read", "contents":"read", "issues":"read",
        "metadata":"read", "pull_requests":"read", "statuses":"read",
    });
    assert_eq!(result["repositories"], json!(["org/r"]));
    assert_eq!(result["permissions"], permissions);
    assert_eq!(
        github.posts.lock().unwrap().as_slice(),
        &[json!({"repositories":["r"],"permissions":permissions})]
    );
}

#[tokio::test]
async fn policy_token_fallback_read_is_refused_under_a_policy_without_the_kind() {
    let (mut rig, github, _) = setup();
    let mut request = params();
    request["kind"] = json!("github.repo.read_other");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, request).await,
        refusal("not_found", "permanent")
    );
    github.counts(0, 0);
}

#[tokio::test]
async fn credential_policy_token_refuses_every_v1_4_denied_kind_without_minting() {
    // Signed through the real policy sign admin operation: release 2026.12.8 is accepted.
    let (mut rig, github, _) = setup_with_rules(vec!["org/r".into()], "agent", |rules| {
        *rules = github_rule_set_for_test("cortexkit-defaults-2026.12.8");
    });
    for kind in [
        "github.denied.access",
        "github.denied.hooks",
        "github.denied.runners",
        "github.denied.secrets",
        "github.denied.security_findings",
        "github.denied.traffic",
    ] {
        let mut request = params();
        request["kind"] = json!(kind);
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, request).await,
            refusal("not_found", "permanent"),
            "{kind} by name"
        );

        let mut with_action = params_with_published_action(
            include_bytes!("../../../test-vectors/github-vocabulary-v1.4/github-vocabulary.json"),
            "github.repo.read_other",
        );
        with_action["kind"] = json!(kind);
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, with_action).await,
            policy_refusal("action_digest_unsupported", "permanent"),
            "{kind} cannot ride an action"
        );
    }

    rig.store.set_authorization_mode_for_test("grants").unwrap();
    for kind in [
        "github.denied.access",
        "github.denied.hooks",
        "github.denied.runners",
        "github.denied.secrets",
        "github.denied.security_findings",
        "github.denied.traffic",
    ] {
        let mut request = params();
        request["kind"] = json!(kind);
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, request).await,
            grants_refusal("action_required", "permanent"),
            "{kind} in grants mode without an action"
        );

        let mut with_action = params_with_published_action(
            include_bytes!("../../../test-vectors/github-vocabulary-v1.4/github-vocabulary.json"),
            "github.repo.read_other",
        );
        with_action["kind"] = json!(kind);
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, with_action).await,
            grants_refusal("action_digest_unsupported", "permanent"),
            "{kind} in grants mode with the fallback action"
        );
    }
    github.counts(0, 0);
    assert!(first_uses(&rig).is_empty());
}

#[tokio::test]
async fn policy_token_refuses_anonymous_and_denied_kinds_without_github() {
    let (mut rig, github, _) = setup();
    let active = rig.store.active_agent_policy().unwrap().1.unwrap();
    let mut policy = AgentPolicy::parse_canonical(active.policy_text.as_bytes()).unwrap();
    policy.version = 2;
    let rules = policy.rule_sets.get_mut("github").unwrap();
    let requests = serde_json::from_value(
        json!([{"rest":{"method":"GET","host":rules.hosts[0],"path":"/test-public-only"}}]),
    )
    .unwrap();
    let kinds = &mut rules.kinds;
    kinds.push(Kind {
        kind: "anonymous_read".into(),
        class: Class::Read,
        approval: Approval::None,
        identity: Identity::Anonymous,
        credential: None,
        ownership: None,
        requests,
        consent: None,
        fallback: false,
    });
    kinds.push(Kind {
        kind: "denied_read".into(),
        class: Class::Denied,
        approval: Approval::None,
        identity: Identity::Agent,
        credential: None,
        ownership: None,
        requests: vec![],
        consent: None,
        fallback: false,
    });
    let bytes = policy.canonical_bytes().unwrap();
    AgentPolicy::parse_canonical(&bytes).unwrap();
    let digest = manifest_with_bindings(&rig, 42, json!({"org/r":"agent", "org/s":"agent"}));
    // The policy signer only accepts kinds in the installed default. Insert the
    // model-valid fixture directly to exercise the read gates for these other kinds.
    Connection::open(&rig.path).unwrap().execute(
        "INSERT INTO agent_policies (version, policy_bytes, policy_sha256, key_id, signature, signed_at_ms, source, approval_seq, manifest_version) \
         SELECT 2, ?1, ?2, key_id, signature, signed_at_ms, source, approval_seq, 42 FROM agent_policies WHERE version = 1",
        rusqlite::params![bytes, credentials_core::agent_policy::policy_sha256(&bytes)],
    ).unwrap();
    ready(&rig, SELF, 42, &digest);
    for kind in ["anonymous_read", "denied_read"] {
        let mut request = params();
        request["policy_version"] = json!(2);
        request["kind"] = json!(kind);
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, request).await,
            refusal("not_found", "permanent")
        );
    }
    github.counts(0, 0);
    assert!(first_uses(&rig).is_empty());
}

#[tokio::test]
async fn policy_token_shared_mint_checks_each_recipient_and_uses_the_accepted_principal() {
    let (mut rig, github, _) = setup();
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    ingress.bind(&rig, 2, "plexus");
    let (posted, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, 10))
        .await;
    signal(posted).await;
    let (joined, waiting) = oneshot::channel();
    *rig.surface.policy_tokens.joined.lock().unwrap() = Some(joined);
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 2, 11))
        .await;
    signal(waiting).await;
    revoke(&rig, "aft");
    ingress.bind(&rig, 1, "plexus");
    release.send(()).unwrap();
    let mut results = BTreeMap::new();
    for _ in 0..2 {
        let received = frame(&mut rig).await;
        assert_eq!(received.header.ty, FrameType::Response);
        results.insert(received.header.corr, body(&received)["result"].clone());
    }
    assert_eq!(results[&10], refusal("not_found", "permanent"));
    assert_eq!(results[&11]["token"], "fixture-token-1");
    assert_eq!(first_uses(&rig), ["plexus"]);
    github.counts(1, 1);
}

#[tokio::test]
async fn policy_token_rebind_does_not_lend_a_grant_or_record_first_use() {
    let (mut rig, github, _) = setup();
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    let (posted, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, 10))
        .await;
    signal(posted).await;
    revoke(&rig, "aft");
    ingress.bind(&rig, 1, "plexus");
    release.send(()).unwrap();
    assert_eq!(reply(&mut rig, 10).await, refusal("not_found", "permanent"));
    assert!(first_uses(&rig).is_empty());
    github.counts(1, 1);
}

#[tokio::test]
async fn policy_token_handoff_rechecks_the_home_role_and_reports_grant_query_failure() {
    for role_changed in [false, true] {
        let (mut rig, github, _) = setup();
        rig.store
            .set_secret_home_audited(Some("self"), AuditCtx::admin(AuditOp::SecretHomeSet))
            .unwrap();
        let ingress = Ingress::new(&rig);
        ingress.bind(&rig, 1, "aft");
        let (posted, release) = github.stall_next_post();
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, 10))
            .await;
        signal(posted).await;
        let expected = if role_changed {
            use_remote_home(&rig);
            refusal("not_found", "permanent")
        } else {
            rig.sql("ALTER TABLE read_grants RENAME TO unavailable_grants");
            policy_refusal("store_error", "transient")
        };
        release.send(()).unwrap();
        assert_eq!(reply(&mut rig, 10).await, expected);
        assert!(first_uses(&rig).is_empty());
        github.counts(1, 1);
    }
}

#[tokio::test]
async fn policy_token_uses_handoff_mode_after_a_switch_during_mint() {
    let (mut rig, github, _) = setup();
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    let (posted, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, 10))
        .await;
    signal(posted).await;
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    release.send(()).unwrap();
    assert_eq!(
        reply(&mut rig, 10).await,
        grants_refusal("action_required", "permanent")
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(1, 1);
    rig.store.set_authorization_mode_for_test("policy").unwrap();
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await["token"],
        "fixture-token-2"
    );
    github.counts(2, 2);
}

#[tokio::test]
async fn policy_token_success_uses_the_committed_handoff_mode() {
    for (before, after) in [("policy", "grants"), ("grants", "policy")] {
        let (mut rig, github, _) = setup_for_agent(vec!["org/r".into()], "agent_example_a");
        FleetGrantFixture::new(&rig).allow(&rig, "01").await;
        *rig.surface.policy_tokens.clock.lock().unwrap() = Some(Arc::new(|| 20));
        rig.store.set_authorization_mode_for_test(before).unwrap();
        let ingress = Ingress::new(&rig);
        ingress.bind(&rig, 1, "aft");
        let (posted, release) = github.stall_next_post();
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
            .await;
        signal(posted).await;
        rig.store.set_authorization_mode_for_test(after).unwrap();
        release.send(()).unwrap();
        let result = reply(&mut rig, 10).await;
        assert_eq!(result["token"], "fixture-token-1");
        assert_eq!(result["mode"], after);
        assert_eq!(first_uses(&rig), ["aft"]);
        github.counts(1, 1);
    }
}

fn remove_grant_locally(store: &credentials_core::EncryptedStore) {
    assert_eq!(
        store
            .secret_permissions_revoke_on_machine(
                GRANT_ROW,
                "reserved:cingulate",
                20,
                Some(GRANT_MACHINE)
            )
            .unwrap(),
        json!({"outcome":"revoked"})
    );
}

#[derive(Clone, Copy, Debug)]
enum GrantInterruption {
    SignedRemoval,
    LocalRemoval,
    Pause,
}

#[tokio::test]
async fn policy_token_grants_handoff_rechecks_removal_and_pause_without_caching() {
    use GrantInterruption::*;

    for interruption in [SignedRemoval, LocalRemoval, Pause] {
        let (mut rig, github, fleet) = setup_grants().await;
        let ingress = Ingress::new(&rig);
        ingress.bind(&rig, 1, "aft");
        let (posted, release) = github.stall_next_post();
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
            .await;
        signal(posted).await;

        // These writes must commit while GitHub is still holding the token response.
        let expected = match interruption {
            SignedRemoval => {
                let bytes = fixtures::device_revoke(
                    "02".repeat(16),
                    GRANT_FLEET,
                    "01".repeat(16),
                    20,
                    &fleet.key,
                );
                fleet.deliver(&rig, &bytes).await;
                grants_refusal("grant_not_in_effect", "permanent")
            }
            LocalRemoval => {
                remove_grant_locally(&rig.store);
                grants_refusal("grant_not_in_effect", "permanent")
            }
            Pause => {
                pause_grants(&rig);
                grants_refusal("grant_paused", "transient")
            }
        };
        release.send(()).unwrap();
        assert_eq!(reply(&mut rig, 10).await, expected, "{interruption:?}");
        assert!(first_uses(&rig).is_empty());
        github.counts(1, 1);

        match interruption {
            SignedRemoval | LocalRemoval => fleet.allow(&rig, "03").await,
            Pause => rig.store.fleet_records_caught_up(GRANT_FLEET, 21).unwrap(),
        }
        // Authorization is restored without changing the cache key. The withheld token
        // must not be used by the next request for the same scope.
        let result = rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await;
        assert_eq!(result["token"], "fixture-token-2", "{interruption:?}");
        assert_eq!(result["mode"], "grants");
        github.counts(2, 2);
    }
}

#[tokio::test]
async fn policy_token_grants_removal_after_handoff_does_not_withhold_the_reply() {
    let (mut rig, github, _) = setup_grants().await;
    let store = rig.store.clone();
    *rig.surface.policy_tokens.after_handoff.lock().unwrap() = Some(Box::new(move || {
        remove_grant_locally(&store);
    }));

    let result = rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await;
    assert_eq!(result["token"], "fixture-token-1");
    assert_eq!(result["mode"], "grants");
    assert_eq!(first_uses(&rig), ["aft"]);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await,
        grants_refusal("grant_not_in_effect", "permanent")
    );
    github.counts(1, 1);
}

#[tokio::test]
async fn policy_token_failed_first_use_commit_withholds_fresh_and_cached_tokens() {
    let (mut rig, github, _) = setup();
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    rig.sql("CREATE TRIGGER fail_policy_first_use BEFORE INSERT ON auth_events WHEN NEW.kind = 'scoped_first_use' AND NEW.detail = 'policy_token' AND NEW.principal_id = 'plexus' BEGIN SELECT RAISE(ABORT, 'audit write failed'); END");
    let expected = policy_refusal("store_error", "transient");
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params()).await,
        expected
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(1, 1);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await["token"],
        "fixture-token-2"
    );
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params()).await,
        expected
    );
    assert_eq!(first_uses(&rig), ["aft"]);
    github.counts(2, 2);
}

#[tokio::test]
async fn policy_token_mint_failures_are_opaque_and_never_cached() {
    let (mut rig, github, _) = setup();
    let invalid_scope = json!({"token":"must-not-leak", "expires_at":"2100-01-01T00:00:00Z", "repositories":[{"full_name":"org/other"}], "permissions":{"issues":"write","pull_requests":"write"}});
    let provider_error = json!({"message":"must-not-leak suspended"});
    for (status, body, code, class) in [
        (
            201,
            invalid_scope,
            "policy_token_scope_mismatch",
            "permanent",
        ),
        (
            422,
            provider_error.clone(),
            "policy_token_scope_unavailable",
            "permanent",
        ),
        (403, provider_error, "github_unavailable", "transient"),
    ] {
        github
            .exchange_faults
            .lock()
            .unwrap()
            .push_back((status, body));
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, params()).await,
            policy_refusal(code, class)
        );
    }
    github.counts(3, 3);
    assert!(first_uses(&rig).is_empty());
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await["token"],
        "fixture-token-4"
    );
    assert_eq!(first_uses(&rig), ["aft"]);
}

#[tokio::test]
async fn policy_token_cache_uses_strict_five_minute_margin_and_handoff_checks_expiry() {
    let (mut rig, github, _) = setup();
    let clock = Arc::new(AtomicI64::new(EXPIRY_MS - 300_001));
    let now = Arc::clone(&clock);
    *rig.surface.policy_tokens.clock.lock().unwrap() =
        Some(Arc::new(move || now.load(Ordering::SeqCst)));
    let first = rig.call("aft", OP_POLICY_TOKEN, params()).await;
    assert_eq!(first["token"], "fixture-token-1");
    assert_eq!(rig.call("aft", OP_POLICY_TOKEN, params()).await, first);
    github.counts(1, 1);
    clock.store(EXPIRY_MS - 300_000, Ordering::SeqCst);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await["token"],
        "fixture-token-2"
    );
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await["token"],
        "fixture-token-3"
    );
    github.counts(3, 3);

    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "plexus");
    let (posted, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, 10))
        .await;
    signal(posted).await;
    clock.store(EXPIRY_MS, Ordering::SeqCst);
    release.send(()).unwrap();
    assert_eq!(
        reply(&mut rig, 10).await,
        policy_refusal("github_unavailable", "transient")
    );
    assert_eq!(first_uses(&rig), ["aft"]);
    github.counts(4, 4);
}

fn replace_record(rig: &Rig, recreate: bool) {
    if recreate {
        rig.sql(&format!(
            "DELETE FROM credentials WHERE credential_id = '{APP}'"
        ));
        rig.store.create(APP, &app_record(None)).unwrap();
    } else {
        rig.store
            .overwrite_unconditional_audited(APP, &app_record(None), AuditCtx::admin(AuditOp::Put))
            .unwrap();
    }
}

#[tokio::test]
async fn policy_token_mints_for_a_vault_created_app_before_any_ordinary_refresh() {
    let agent = "agent_ab64ea0873bbee0c";
    let (mut rig, github, _) = setup_for_agent(vec!["org/r".into()], agent);
    let oauth = app_record(None).oauth.unwrap();
    rig.store
        .remove_audited(APP, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    let absent = rig.call("aft", OP_POLICY_TOKEN, params()).await;
    rig.store
        .create_github_app_audited(
            GitHubAppCreation {
                slug: "plex-alfonso",
                agent,
                app_id: 20,
                pem: &oauth.refresh_token,
                client_id: oauth.client_id.as_deref().unwrap(),
                relay: None,
            },
            "test",
        )
        .unwrap();
    assert_eq!(rig.call("aft", OP_POLICY_TOKEN, params()).await, absent);
    github.counts(0, 0);
    assert_eq!(
        rig.store.meta(APP).unwrap().state,
        credentials_core::record::RecordState::Active
    );
    let app = rig.store.github_app_install_material(APP, agent).unwrap();
    rig.store
        .publish_github_app_installation(&app, agent, "test")
        .unwrap();
    let before = rig.store.get(APP).unwrap();
    assert!(before.payload.expose().is_empty());
    let result = rig.call("aft", OP_POLICY_TOKEN, params()).await;
    assert!(
        result["token"] == "fixture-token-1",
        "first narrowed mint failed"
    );
    github.counts(1, 1);
    assert_eq!(
        github.posts.lock().unwrap()[0]["repositories"],
        json!(["r"])
    );
    let after = rig.store.get(APP).unwrap();
    assert_eq!(before.record_version, after.record_version);
    assert!(after.payload.expose().is_empty());
}

#[tokio::test]
async fn policy_token_retries_a_failed_mint_only_for_an_authorized_replacement() {
    for (replaced, revoked) in [(true, false), (false, false), (true, true)] {
        let (mut rig, github, _) = setup();
        let ingress = Ingress::new(&rig);
        ingress.bind(&rig, 1, "aft");
        let (posted, release) = github.stall_next_post();
        github
            .exchange_faults
            .lock()
            .unwrap()
            .push_back((503, json!({})));
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, 10))
            .await;
        signal(posted).await;
        if replaced {
            replace_record(&rig, false);
        }
        if revoked {
            revoke(&rig, "aft");
        }
        release.send(()).unwrap();
        let current = reply(&mut rig, 10).await;
        if replaced && !revoked {
            assert!(
                current["token"] == "fixture-token-2",
                "replacement mint failed"
            );
            github.counts(2, 2);
        } else {
            assert!(current.get("token").is_none());
            if !replaced {
                assert_eq!(current["error"]["code"], "github_unavailable");
            }
            github.counts(1, 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn policy_token_shared_mint_accepts_29999_ms_and_times_out_at_30000_ms() {
    for timed_out in [false, true] {
        let (mut rig, github, _) = setup();
        let ingress = Ingress::new(&rig);
        ingress.bind(&rig, 1, "aft");
        let (posted, release) = github.stall_next_post();
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, 10))
            .await;
        posted.await.unwrap();
        tokio::time::advance(std::time::Duration::from_millis(if timed_out {
            30_000
        } else {
            29_999
        }))
        .await;
        if !timed_out {
            release.send(()).unwrap();
        }
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), reply(&mut rig, 10))
            .await
            .expect("shared mint must resolve at its deadline");
        if timed_out {
            assert_eq!(result["error"]["code"], "github_unavailable");
        } else {
            assert!(result["token"] == "fixture-token-1");
        }
        github.counts(1, 1);
    }
}

#[tokio::test]
async fn policy_token_record_replacement_invalidates_warm_cache_and_held_mints() {
    for recreate in [false, true] {
        let (mut rig, github, _) = setup();
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, params()).await["token"],
            "fixture-token-1"
        );
        replace_record(&rig, recreate);
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, params()).await["token"],
            "fixture-token-2"
        );
        github.counts(2, 2);

        let (mut rig, github, _) = setup();
        let ingress = Ingress::new(&rig);
        ingress.bind(&rig, 1, "aft");
        let (posted, release) = github.stall_next_post();
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, 10))
            .await;
        signal(posted).await;
        replace_record(&rig, recreate);
        release.send(()).unwrap();
        let current = reply(&mut rig, 10).await;
        assert_eq!(current["token"], "fixture-token-2");
        assert_eq!(rig.call("aft", OP_POLICY_TOKEN, params()).await, current);
        github.counts(2, 2);
    }
}

fn reuse_slug_for_another_agent(rig: &Rig) {
    rig.store
        .remove_audited(APP, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    let refreshed = app_record(None);
    let oauth = refreshed.oauth.as_ref().unwrap();
    rig.store
        .create_visible_github_app_for_test(
            GitHubAppCreation {
                slug: APP.strip_prefix("github_app:").unwrap(),
                app_id: 20,
                agent: "agent_ab64ea0873bbee0c",
                pem: &oauth.refresh_token,
                client_id: oauth.client_id.as_deref().unwrap(),
                relay: None,
            },
            "test",
        )
        .unwrap();
    // Model an ordinary refresh so an empty access payload cannot be the thing
    // that prevents the replacement App from serving the old binding.
    let incarnation: String = Connection::open(&rig.path)
        .unwrap()
        .query_row(
            "SELECT incarnation FROM credentials WHERE credential_id = ?1",
            [APP],
            |row| row.get(0),
        )
        .unwrap();
    rig.store
        .commit_refresh(APP, 1, &incarnation, &refreshed, None)
        .unwrap();
    revoke(rig, "aft");
    grant(rig, "aft", APP, GrantOperation::PolicyToken);
}

#[tokio::test]
async fn policy_token_slug_reuse_for_another_agent_hides_mismatch_even_with_warm_cache() {
    let (mut rig, github, _) = setup();
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await["token"],
        "fixture-token-1"
    );
    reuse_slug_for_another_agent(&rig);
    let mut wrong_version = params();
    wrong_version["policy_version"] = json!(2);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, wrong_version).await,
        policy_refusal("policy_version_not_active", "permanent")
    );
    let before = first_uses(&rig);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        refusal("not_found", "permanent")
    );
    assert_eq!(first_uses(&rig), before);
    github.counts(1, 1);
}

#[tokio::test]
async fn policy_token_slug_reuse_for_another_agent_does_not_retry_an_inflight_mint() {
    let (mut rig, github, _) = setup();
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    let (posted, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, 10))
        .await;
    signal(posted).await;
    reuse_slug_for_another_agent(&rig);
    release.send(()).unwrap();
    assert_eq!(reply(&mut rig, 10).await, refusal("not_found", "permanent"));
    assert!(first_uses(&rig).is_empty());
    github.counts(1, 1);
}

#[tokio::test]
async fn policy_token_retries_a_changed_record_only_once() {
    let (mut rig, github, _) = setup();
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    let (posted, release) = github.stall_next_post();
    let (posted_again, release_again) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, 10))
        .await;
    signal(posted).await;
    replace_record(&rig, false);
    release.send(()).unwrap();
    signal(posted_again).await;
    replace_record(&rig, true);
    release_again.send(()).unwrap();
    assert_eq!(
        reply(&mut rig, 10).await,
        policy_refusal("github_unavailable", "transient")
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(2, 2);
}

#[tokio::test]
async fn policy_token_cache_checks_current_state_and_exact_sealed_bytes() {
    use credentials_core::envelope::{seal, RecordBinding};

    let (mut rig, github, _) = setup();
    let original = rig.call("aft", OP_POLICY_TOKEN, params()).await;
    assert_eq!(original["token"], "fixture-token-1");
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    for (state, code, class) in [
        ("needs_reauth", "needs_reauth", "auth_required"),
        ("corrupt", "corrupt", "permanent"),
    ] {
        rig.sql(&format!(
            "UPDATE credentials SET state = '{state}' WHERE credential_id = '{APP}'"
        ));
        assert_eq!(
            rig.call("plexus", OP_POLICY_TOKEN, params()).await,
            policy_refusal(code, class)
        );
    }
    rig.sql(&format!(
        "UPDATE credentials SET state = 'active' WHERE credential_id = '{APP}'"
    ));
    assert_eq!(rig.call("aft", OP_POLICY_TOKEN, params()).await, original);
    rig.sql(&format!(
        "UPDATE credentials SET envelope = X'0011' WHERE credential_id = '{APP}'"
    ));
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params()).await,
        policy_refusal("corrupt", "permanent")
    );
    let conn = Connection::open(&rig.path).unwrap();
    let (state, version): (String, i64) = conn
        .query_row(
            "SELECT state, record_version FROM credentials WHERE credential_id = ?1",
            [APP],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(state, "active", "policy_token must not quarantine the row");
    let other_key = MasterKey::from_bytes([203; MASTER_KEY_LEN]);
    let blob = seal(
        &other_key,
        &app_record(None).encode().unwrap(),
        &RecordBinding {
            credential_id: APP,
            record_version: u64::try_from(version).expect("stored record version is nonnegative"),
        },
    )
    .unwrap();
    conn.execute(
        "UPDATE credentials SET envelope = ?1 WHERE credential_id = ?2",
        rusqlite::params![blob, APP],
    )
    .unwrap();
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params()).await,
        policy_refusal("vault_locked", "transient")
    );
    assert_eq!(first_uses(&rig), ["aft"]);
    github.counts(1, 1);
}

#[tokio::test]
async fn policy_token_oversized_binding_refuses_before_github() {
    let resources = (0..501).map(|i| format!("org/r{i:03}")).collect();
    let (mut rig, github, _) = setup_with_resources(resources);
    let mut request = params();
    request["kind"] = json!("node_repository");
    request["resource"] = json!("binding");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, request).await,
        policy_refusal("policy_token_scope_unavailable", "permanent")
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(0, 0);
}

fn sign_rollout(rig: &Rig, manifest_version: i64, policy: &AgentPolicy) {
    apply(
        &rig.store,
        AdminOpBody::AgentPolicySign {
            v: ADMIN_OP_SCHEMA_V2,
            policy_bytes: String::from_utf8(policy.canonical_bytes().unwrap()).unwrap(),
            manifest_version,
            approver: "operator".into(),
        },
        "test",
        credentials_core::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
}

fn rollout_policy(rig: &Rig) -> AgentPolicy {
    let ready = rig.store.active_agent_policy().unwrap().1.unwrap();
    let mut policy = AgentPolicy::parse_canonical(ready.policy_text.as_bytes()).unwrap();
    policy.version += 1;
    policy
}

fn change_comment_permissions(
    rules: &mut credentials_core::agent_policy::RuleSet,
    values: &[(&str, &str)],
) {
    rules
        .kinds
        .iter_mut()
        .find(|entry| entry.kind == "add_issue_comment")
        .unwrap()
        .credential
        .as_mut()
        .unwrap()
        .github_permissions = values
        .iter()
        .map(|(key, value)| ((*key).into(), (*value).into()))
        .collect();
}

fn remove_rollout_binding(rig: &Rig, repo: &str) -> (i64, String) {
    commit_rollout_binding(rig, GitHubBindingChange::Remove { repo: repo.into() })
}

fn commit_rollout_binding(rig: &Rig, change: GitHubBindingChange) -> (i64, String) {
    let v = ADMIN_OP_SCHEMA_V2;
    let preview = apply(
        &rig.store,
        AdminOpBody::GitHubBindingPreview {
            v,
            change: change.clone(),
        },
        "test",
        credentials_core::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    let result = apply(
        &rig.store,
        AdminOpBody::GitHubBindingCommit {
            v,
            change,
            base: serde_json::from_value(preview["base"].clone()).unwrap(),
        },
        "test",
        credentials_core::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    (
        result["manifest"]["version"].as_i64().unwrap(),
        result["manifest"]["manifest_sha256"]
            .as_str()
            .unwrap()
            .into(),
    )
}

const ROLLOUT_AGENT: &str = "agent_1b2869a7c0239401";

fn approve_added_rollout_binding(rig: &Rig, repo: &str) -> (i64, String) {
    use credentials_core::{
        gh_manifest::{ManifestBindingEnvelope, MANIFEST_BINDING_ENVELOPE_V1_TAG},
        store::{DesktopApprovalCheck, DesktopApprovalOp, GhManifestProposalInput},
    };
    rig.store
        .set_manifest_one_tap_audited(true, AuditCtx::admin(AuditOp::GhManifestOneTapSet))
        .unwrap();
    rig.store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let prepared = rig
        .store
        .prepare_gh_manifest_proposal(GhManifestProposalInput {
            agent_id: ROLLOUT_AGENT.into(),
            app_id: 42,
            app_slug: APP.strip_prefix("github_app:").unwrap().into(),
            repo: repo.into(),
            installation_permissions: [("issues".into(), "write".into())].into(),
        })
        .unwrap();
    let now = crate::read_surface::now_ms();
    let proposal = rig
        .store
        .propose_gh_manifest_binding(&prepared, "reserved:plexus", || true, || now)
        .unwrap();
    let envelope = ManifestBindingEnvelope {
        v: String::from_utf8(MANIFEST_BINDING_ENVELOPE_V1_TAG.to_vec()).unwrap(),
        proposal_id: proposal.proposal_id,
        statement_sha256: proposal.statement_sha256,
        decision: "allow".into(),
        device_fingerprint: SELF.strip_prefix("fed-computer:").unwrap().into(),
        issued_at_ms: now as u64,
    }
    .canonical_bytes()
    .unwrap();
    let DesktopApprovalCheck::Confirm(checked) = rig
        .store
        .check_desktop_approval(DesktopApprovalOp::Manifest, envelope, None, now)
        .unwrap()
    else {
        panic!("a pending proposal must ask for confirmation");
    };
    let approved = rig.store.commit_desktop_approval(checked, || now).unwrap();
    (
        approved["version"].as_i64().unwrap(),
        approved["manifest_sha256"].as_str().unwrap().into(),
    )
}

#[tokio::test]
async fn policy_token_rollout_allows_unchanged_and_delays_one_tap_addition_until_every_report() {
    let (mut rig, github, old) =
        setup_for_agent(vec!["org/r".into(), "org/s".into()], ROLLOUT_AGENT);
    admit_peer(&rig);
    ready(&rig, OTHER, 41, &old);
    rig.request(caller("aft"), OP_POLICY_TOKEN, params(), 1, 1)
        .await;
    let original = frame(&mut rig).await.body;
    let (next, digest) = approve_added_rollout_binding(&rig, "Org/New");
    ready(&rig, SELF, next, &digest);
    rig.request(caller("aft"), OP_POLICY_TOKEN, params(), 1, 2)
        .await;
    assert_eq!(
        frame(&mut rig).await.body,
        original,
        "an offline computer cannot block an unchanged binding"
    );
    let mut new = params();
    new["resource"] = json!("org/new");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, new.clone()).await,
        refusal("not_found", "permanent")
    );
    new["policy_version"] = json!(2);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, new.clone()).await,
        policy_refusal("policy_version_not_active", "permanent")
    );
    github.counts(1, 1);
    ready(&rig, OTHER, next, &digest);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, new).await["repositories"],
        json!(["org/new"])
    );
    github.counts(2, 2);
}

#[tokio::test]
async fn policy_token_rollout_removal_stops_cached_tokens_and_intermediate_removal_blocks_readdition(
) {
    let (mut rig, github, old) =
        setup_for_agent(vec!["org/r".into(), "org/s".into()], ROLLOUT_AGENT);
    admit_peer(&rig);
    ready(&rig, OTHER, 41, &old);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await["token"],
        "fixture-token-1"
    );
    let (removed, removal_digest) = remove_rollout_binding(&rig, "Org/R");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        refusal("not_found", "permanent")
    );
    ready(&rig, SELF, removed, &removal_digest);
    let (new, newest_digest) = approve_added_rollout_binding(&rig, "Org/R");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        refusal("not_found", "permanent")
    );
    github.counts(1, 1);
    let mut whole = params();
    whole["kind"] = json!("node_repository");
    whole["resource"] = json!("binding");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, whole).await["repositories"],
        json!(["org/s"])
    );
    ready(&rig, SELF, new, &newest_digest);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await["token"],
        "fixture-token-1"
    );
    github.counts(2, 2);
}

#[tokio::test]
async fn policy_token_rollout_refuses_unpaired_newest_or_reported_manifest() {
    let (mut rig, github, old) = setup();
    admit_peer(&rig);
    ready(&rig, OTHER, 41, &old);
    let policy = rollout_policy(&rig);
    let manifest =
        |rig: &Rig, v| manifest_with_bindings(rig, v, json!({"org/r":"agent", "org/s":"agent"}));
    let unpaired = manifest(&rig, 42);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        policy_refusal("policy_version_not_active", "permanent")
    );
    let paired = manifest(&rig, 43);
    sign_rollout(&rig, 43, &policy);
    ready(&rig, SELF, 42, &unpaired);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        policy_refusal("policy_version_not_active", "permanent")
    );
    github.counts(0, 0);
    ready(&rig, SELF, 43, &paired);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await["token"],
        "fixture-token-1"
    );
}

async fn check_rollout_permissions(
    from: &[(&str, &str)],
    to: &[(&str, &str)],
    want: Option<Value>,
) {
    let (mut rig, github, old) = setup_with_rules(vec!["org/r".into()], "agent", |rules| {
        change_comment_permissions(rules, from)
    });
    admit_peer(&rig);
    ready(&rig, OTHER, 41, &old);
    let mut policy = rollout_policy(&rig);
    change_comment_permissions(policy.rule_sets.get_mut("github").unwrap(), to);
    let next = manifest(&rig, 42);
    sign_rollout(&rig, 42, &policy);
    ready(&rig, SELF, 42, &next);
    let result = rig.call("aft", OP_POLICY_TOKEN, params()).await;
    if let Some(want) = want {
        assert_eq!(result["permissions"], want);
        assert_eq!(github.posts.lock().unwrap()[0]["permissions"], want);
    } else {
        assert_eq!(
            result,
            policy_refusal("policy_token_scope_unavailable", "permanent")
        );
        github.counts(0, 0);
    }
}

#[tokio::test]
async fn policy_token_rollout_widening_keeps_the_ready_permission() {
    check_rollout_permissions(
        &[("issues", "read")],
        &[("issues", "write")],
        Some(json!({"issues":"read"})),
    )
    .await;
}

#[tokio::test]
async fn policy_token_rollout_narrowing_uses_the_newer_lower_permission() {
    check_rollout_permissions(
        &[("issues", "write")],
        &[("issues", "read")],
        Some(json!({"issues":"read"})),
    )
    .await;
}

#[tokio::test]
async fn policy_token_rollout_refuses_an_empty_permission_intersection() {
    check_rollout_permissions(&[("issues", "write")], &[("pull_requests", "write")], None).await;
}

#[tokio::test]
async fn policy_token_rollout_refuses_an_empty_whole_binding_intersection() {
    let (mut rig, github, _) = setup_for_agent(vec!["org/r".into()], ROLLOUT_AGENT);
    remove_rollout_binding(&rig, "Org/R");
    approve_added_rollout_binding(&rig, "Org/S");
    let mut whole = params();
    whole["kind"] = json!("node_repository");
    whole["resource"] = json!("binding");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, whole).await,
        policy_refusal("policy_token_scope_unavailable", "permanent")
    );
    github.counts(0, 0);
}

#[tokio::test]
async fn policy_token_rollout_requires_the_same_app_in_both_pairs() {
    let (mut rig, github, _) = setup();
    let alternate = "github_app:replacement";
    rig.store.create(alternate, &app_record(None)).unwrap();
    grant(&rig, "aft", alternate, GrantOperation::PolicyToken);
    let (version, digest) = commit_rollout_binding(
        &rig,
        GitHubBindingChange::App {
            agent: "agent".into(),
            slug: "replacement".into(),
        },
    );
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        refusal("not_found", "permanent")
    );
    let mut request = params();
    request["identity"] = json!(alternate);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, request.clone()).await,
        refusal("not_found", "permanent")
    );
    github.counts(0, 0);
    ready(&rig, SELF, version, &digest);
    request["policy_version"] = json!(2);
    let request = serde_json::from_value(request).unwrap();
    let (plan, _) = rig
        .store
        .prepare_policy_token("aft", Some(&request), crate::read_surface::now_ms)
        .unwrap();
    assert_eq!(plan.repositories, ["org/r"]);
}

#[tokio::test]
async fn policy_token_rollout_rechecks_provider_and_cached_scope_at_the_writer_fence() {
    let (mut rig, github, _) = setup();
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    let (arrived, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params(), 1, 1))
        .await;
    signal(arrived).await;
    let mut policy = rollout_policy(&rig);
    change_comment_permissions(
        policy.rule_sets.get_mut("github").unwrap(),
        &[("issues", "read")],
    );
    manifest_with_bindings(&rig, 42, json!({"org/r":"agent","org/s":"agent"}));
    sign_rollout(&rig, 42, &policy);
    release.send(()).unwrap();
    assert_eq!(
        reply(&mut rig, 1).await,
        policy_refusal("policy_token_scope_unavailable", "permanent")
    );
    assert!(first_uses(&rig).is_empty());
    let narrow = rig.call("aft", OP_POLICY_TOKEN, params()).await;
    assert_eq!(narrow["permissions"], json!({"issues":"read"}));
    assert_eq!(rig.call("aft", OP_POLICY_TOKEN, params()).await, narrow);
    github.counts(2, 2);
}

#[tokio::test]
async fn policy_token_rollout_requires_newer_approval_even_before_it_is_ready() {
    let (mut rig, github, _) = setup();
    let mut policy = rollout_policy(&rig);
    policy
        .rule_sets
        .get_mut("github")
        .unwrap()
        .kinds
        .iter_mut()
        .find(|kind| kind.kind == "add_issue_comment")
        .unwrap()
        .approval = Approval::Once;
    manifest_with_bindings(&rig, 42, json!({"org/r":"agent","org/s":"agent"}));
    sign_rollout(&rig, 42, &policy);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params()).await,
        policy_refusal("approval_required", "permanent")
    );
    github.counts(0, 0);
}

async fn ask(rig: &mut Rig) -> Value {
    rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await
}

#[tokio::test]
async fn policy_token_is_refused_on_a_removed_computer_and_given_again_after_its_return() {
    let (mut rig, github, _fleet) = setup_grants().await;
    let token = ask(&mut rig).await["token"].clone();
    assert!(token.is_string());
    pause_grants(&rig);
    rig.store.record_removal_from_account(true).unwrap();
    assert_eq!(
        ask(&mut rig).await,
        grants_refusal("grant_not_in_effect", "permanent")
    );
    rig.store.record_removal_from_account(false).unwrap();
    assert_eq!(
        ask(&mut rig).await,
        grants_refusal("grant_paused", "transient")
    );
    rig.store.fleet_records_caught_up(GRANT_FLEET, 21).unwrap();
    assert_eq!(ask(&mut rig).await["token"], token);
    github.counts(1, 1);
}
