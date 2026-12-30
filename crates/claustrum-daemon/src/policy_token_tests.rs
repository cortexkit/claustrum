use super::*;
use crate::policy_token::OP_POLICY_TOKEN;
use async_trait::async_trait;
use credentials_core::{
    agent_policy::{canonical_legacy_policy_for_test, github_default_rule_set, policy_sha256},
    fleet_record_guard::{
        FleetKeyBook, FleetRecordGuard, KeyBookSnapshot, ReportSink, ResultState,
    },
    oauth::OAuthCredential,
    record::VaultRecord,
    refresh_adapters::{github_app::INSTALLATIONS_URL, HttpResponse, HttpTransport, RefreshError},
    store::{
        fleet_records::{DeviceObservation, DeviceSnapshot},
        GitHubAppCreation, GrantOperation, SelectorKind,
    },
    test_support::fleet_records as fixtures,
    EncryptedStore,
};
use p256::ecdsa::SigningKey;
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicI64, AtomicUsize, Ordering},
};

#[path = "installation_repositories_tests.rs"]
mod installation_repositories_tests;
#[path = "../../credentials-module/tests/support/policy_token_mode_samples.rs"]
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
    /// Overrides `permissions` in the installation reply: `Some(Value::Null)` omits the
    /// member, and `None` leaves the fixture's permissions unchanged.
    installation_permissions: Mutex<Option<Value>>,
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
        if let Some(permissions) = self.installation_permissions.lock().unwrap().clone() {
            if permissions.is_null() {
                reply[0].as_object_mut().unwrap().remove("permissions");
            } else {
                reply[0]["permissions"] = permissions;
            }
        }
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
        mcp_token_auth: None,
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

fn setup_app() -> (Rig, Arc<Github>) {
    let rig = Rig::new();
    rig.store.create(APP, &app_record(None)).unwrap();
    grant(&rig, "aft", APP, GrantOperation::PolicyToken);
    let github = Arc::new(Github::default());
    *rig.surface.policy_tokens.http.lock().unwrap() = Some(github.clone());
    *rig.surface.policy_tokens.clock.lock().unwrap() = Some(Arc::new(|| 20));
    (rig, github)
}

fn seed_signed_legacy_policy(rig: &Rig) {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use credentials_core::signing::{public_key_ed25519, sign_ed25519};

    rig.self_member();
    let key =
        ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(key.as_ref())
    );
    let identity = public_key_ed25519(&pem).unwrap();
    rig.store
        .put_policy_root_for_tests(
            credentials_core::store::GH_MANIFEST_ROOT_KEY_ID,
            &VaultRecord::new_static(
                credentials_core::record::CredentialKind::SigningKey,
                "test",
                pem.as_bytes().to_vec(),
                None,
            ),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();

    let manifest = b"{\n  \"manifest_version\": 41,\n  \"issued_at_unix_secs\": 1,\n  \"bindings\": {\n    \"org/r\": \"agent_example_a\"\n  }\n}\n";
    let manifest_digest = policy_sha256(manifest);
    let manifest_signature = STANDARD
        .decode(sign_ed25519(&pem, manifest).unwrap().signature_b64)
        .unwrap();
    let policy = canonical_legacy_policy_for_test(&json!({
        "schema":"ck-agent-policy/v1", "version":1, "issued_at_unix_secs":1,
        "root_key_id":identity.key_id, "rule_sets":{"github":github_default_rule_set().unwrap()},
        "bindings":[{"service":"github","agent":"agent_example_a","identity":APP,"resources":["org/r"]}]
    }));
    let input = [b"ck-agent-policy/v1\0".as_slice(), &policy].concat();
    let policy_signature = STANDARD
        .decode(sign_ed25519(&pem, &input).unwrap().signature_b64)
        .unwrap();
    let mut conn = Connection::open(&rig.path).unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute(
        "INSERT INTO gh_manifests VALUES (41, ?1, ?2, ?3, ?4, 10, 'import', NULL)",
        rusqlite::params![
            manifest,
            manifest_digest,
            identity.key_id,
            manifest_signature
        ],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO agent_policies VALUES (1, ?1, ?2, ?3, ?4, 10, 'ceremony', 1, 41)",
        rusqlite::params![
            policy,
            policy_sha256(&policy),
            identity.key_id,
            policy_signature
        ],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO gh_manifest_activations (member_id, version, payload_sha256, verdict, reported_at_ms)
         VALUES (?1, 41, ?2, 'valid', 10)",
        rusqlite::params![SELF, manifest_digest],
    )
    .unwrap();
    tx.commit().unwrap();
}

fn params() -> Value {
    json!({"identity":APP,"service":"github","kind":"add_issue_comment","resource":"org/r","policy_version":1})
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

#[tokio::test(start_paused = true)]
async fn grant_revoke_barrier_policy_token_checks_both_authorities_on_mint_and_cache_hit() {
    let (mut rig, github, _) = setup_grants().await;
    let request = params_with_action();
    rig.sql("UPDATE fleet_accepted_grants SET provenance='card'");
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

    rig.sql("UPDATE fleet_accepted_grants SET provenance='operator'");
    let started = tokio::time::Instant::now();
    assert_eq!(rig.call("aft", OP_POLICY_TOKEN, request).await, minted);
    assert_eq!(tokio::time::Instant::now(), started);
    github.counts(1, 1);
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
async fn policy_token_grants_ignores_policy_version() {
    let (mut rig, github) = setup_app();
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
        rig.store.fleet_records_caught_up(GRANT_FLEET, 0).unwrap();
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
                    own_apps: Vec::new(),
                    self_app: None,
                    removed_from_account: false,
                    left_out: Default::default(),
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
        input.rows[0]
            .actions
            .push(fixtures::action("comment", "v1"));
        input.expires_at_ms = expires_at_ms;
        let resource = input.rows[0].resource.as_mut().unwrap();
        resource.key = format!("github:{repo}");
        resource.label = repo.into();
        let (_, bytes) = fixtures::device_grant(input, GRANT_FLEET, 10, 100, &self.key);
        self.deliver(rig, &bytes).await;
    }
}

async fn setup_grants() -> (Rig, Arc<Github>, FleetGrantFixture) {
    let (rig, github) = setup_app();
    let fleet = FleetGrantFixture::new(&rig);
    fleet.allow(&rig, "01").await;
    (rig, github, fleet)
}

fn pause_grants(rig: &Rig) {
    Connection::open(&rig.path)
        .unwrap()
        .execute(
            "UPDATE fleet_paused_fleets SET paused = 1 WHERE fleet_id = ?1",
            [GRANT_FLEET],
        )
        .unwrap();
}

fn use_admission_book(store: &EncryptedStore, hold: Option<&str>) {
    use credentials_core::store::fleet_guard_state::GuardBook;

    let book = GuardBook::decode(
        &json!({"box_id": GRANT_MACHINE, "fleet_id": GRANT_FLEET, "membership": "test",
                "devices": [], "computers": [], "hold": hold}),
        GRANT_MACHINE,
    )
    .unwrap();
    store
        .submit_fleet_guard_book(&book, || store.retry_fleet_guard_mark())
        .unwrap();
    if let Some(hold) = hold {
        assert_eq!(store.fleet_guard_hold_ack().unwrap().unwrap().hold, hold);
    }
}

fn use_admission_catch_up(store: &EncryptedStore) {
    use_admission_book(store, None);
    store
        .fleet_guard_rechecked(store.fleet_guard_book_epoch().unwrap())
        .unwrap();
    let request = store.fleet_guard_catch_up_request().unwrap().unwrap();
    store
        .record_fleet_caught_up(Some(GRANT_FLEET), 22, Some(&request))
        .unwrap();
}

#[tokio::test]
async fn signed_policy_with_matching_rules_never_mints_without_an_approved_card() {
    use credentials_core::store::{BotGrantListInput, InstallationRepository};

    let (mut rig, github) = setup_app();
    seed_signed_legacy_policy(&rig);
    let fleet = FleetGrantFixture::new(&rig);
    rig.store.set_authorization_mode_for_test("policy").unwrap();
    *rig.surface.policy_tokens.clock.lock().unwrap() = Some(Arc::new(|| 20));

    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await,
        grants_refusal("grant_not_in_effect", "permanent")
    );
    github.counts(0, 0);
    assert!(first_uses(&rig).is_empty());
    let before = rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await;
    assert_eq!(before["mode"], "grants");
    assert_eq!(before["bindings"], json!([]));

    let proposal = rig
        .store
        .propose_bot_grants(
            &BotGrantListInput {
                agent_id: "agent_example_a".into(),
                app_id: 20418,
                app_slug: "plex-alfonso".into(),
                repos: vec![("org/r".into(), InstallationRepository::Usable)],
                installation_permissions: BTreeMap::from([
                    ("issues".into(), "write".into()),
                    ("pull_requests".into(), "write".into()),
                ]),
            },
            Some(GRANT_MACHINE),
            || true,
            || 10,
        )
        .unwrap()
        .card
        .expect("a card for the repository");
    let filing = rig
        .store
        .claim_bot_grant_filing(&proposal.grant_id, || 11)
        .unwrap()
        .unwrap();
    let signed =
        fixtures::sign_filed_grant(&filing.record_bytes, &filing.payload_bytes, &fleet.key);
    fleet.deliver(&rig, &signed).await;

    let after = rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await;
    assert_eq!(
        after["bindings"],
        json!([{"service":"github","agent":"agent_example_a","identity":APP,"resources":["org/r"]}])
    );
    let minted = rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await;
    assert_eq!(minted["mode"], "grants");
    assert_eq!(minted["token"], "fixture-token-1");
    github.counts(1, 1);
}

#[tokio::test]
async fn bot_grants_proposal_visible_while_paused_and_mints_a_plexus_token() {
    let (mut rig, github) = setup_app();
    let fleet = FleetGrantFixture::new(&rig);
    fleet.allow_repo(&rig, "01", "org/r", None).await;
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

#[tokio::test(start_paused = true)]
async fn bot_grants_switch_view_samples_follow_signed_apply_and_revoke() {
    let (mut rig, _) = setup_app();
    let fleet = FleetGrantFixture::new(&rig);
    // The sample follows a vault that switched from policy at generation zero.
    Connection::open(&rig.path)
        .unwrap()
        .execute(
            "UPDATE bot_grants_view SET generation = 0, digest = ?1, dirty = 0",
            [policy_sha256(b"[]")],
        )
        .unwrap();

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

    fleet.allow_repo(&rig, "10", "org/r", None).await;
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
async fn bot_grants_watch_wakes_on_hold_and_catch_up_without_losing_bindings() {
    let (mut rig, _) = setup_app();
    let fleet = FleetGrantFixture::new(&rig);
    fleet.allow_repo(&rig, "01", "org/r", None).await;
    fleet.allow_repo(&rig, "02", "org/s", None).await;
    rig.sql(&format!(
        "UPDATE fleet_accepted_grants SET provenance = 'operator' WHERE grant_id = '{}'",
        "01".repeat(16)
    ));

    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "plexus");
    ingress
        .dispatch(&rig, request(OP_BOT_GRANTS_WATCH, json!({}), 1, 41))
        .await;
    let initial = rig.notice(1, 41, 1).await;
    let before = rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await;
    assert_eq!(
        before["bindings"][0]["resources"],
        json!(["org/r", "org/s"])
    );

    use_admission_book(&rig.store, Some("inventory-hold"));
    assert_eq!(
        rig.notice(1, 41, 2).await["generation"],
        initial["generation"]
    );
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        before
    );

    assert_eq!(
        rig.store
            .secret_permissions_revoke_on_machine(
                "fleet:agent:agent_example_a|bot:github_app:20418|repository:github:org/s",
                "reserved:cingulate",
                20,
                Some(GRANT_MACHINE),
            )
            .unwrap(),
        json!({"outcome":"revoked"}),
    );
    let changed = rig.notice(1, 41, 3).await;
    let during = rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await;
    assert_ne!(changed["generation"], initial["generation"]);
    assert_eq!(changed["generation"], during["generation"]);
    assert_eq!(during["bindings"][0]["resources"], json!(["org/r"]));

    use_admission_catch_up(&rig.store);
    assert_eq!(
        rig.notice(1, 41, 4).await["generation"],
        changed["generation"]
    );
    assert_eq!(
        rig.call("plexus", OP_BOT_GRANTS_ACTIVE, json!({})).await,
        during
    );
}

#[tokio::test(start_paused = true)]
async fn bot_grants_watch_wakes_at_expiry_only_noticing_loss_of_last_cover() {
    async fn wait_count(completed: &mut tokio::sync::watch::Receiver<u64>, count: u64) {
        completed.wait_for(|done| *done >= count).await.unwrap();
    }
    let mut rig = Rig::new();
    rig.store.create(APP, &app_record(None)).unwrap();
    let fleet = FleetGrantFixture::new(&rig);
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

    // The fixture installation holds both requested permissions (`issues:write` and
    // `pull_requests:write`), so a 422 exchange refusal is about repository access
    // even though GitHub's message talks about permission.
    github.exchange_faults.lock().unwrap().push_back((
        422,
        json!({"message":"Permission is not granted to the GitHub App"}),
    ));
    let mut repository_reason = grants_refusal("policy_token_scope_unavailable", "permanent");
    repository_reason["error"]["reason"] = json!("repository_not_accessible");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, request.clone()).await,
        repository_reason
    );

    // With `issues` held only at `read`, the missing `write` permission is named.
    *github.installation_permissions.lock().unwrap() =
        Some(json!({"issues":"read","pull_requests":"write","metadata":"read"}));
    github
        .exchange_faults
        .lock()
        .unwrap()
        .push_back((422, json!({"message":"Validation Failed"})));
    let mut missing_issue_write = grants_refusal("policy_token_scope_unavailable", "permanent");
    missing_issue_write["error"]["reason"] = json!("permission_not_granted");
    missing_issue_write["error"]["missing"] = json!(["issues:write"]);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, request).await,
        missing_issue_write
    );
    github.counts(2, 2);
    assert_eq!(
        github.posts.lock().unwrap()[0],
        json!({
            "repositories":["r"],"permissions":{"issues":"write","pull_requests":"write"}
        })
    );
    assert!(first_uses(&rig).is_empty());
}

#[tokio::test]
async fn policy_token_scope_unavailable_reasons_only_after_422_with_readable_permissions() {
    let (mut rig, github, _) = setup_grants().await;
    let request = params_with_action();
    let scope_refusal = |reason: Option<Value>| {
        let mut refusal = grants_refusal("policy_token_scope_unavailable", "permanent");
        if let Some(reason) = reason {
            refusal["error"]["reason"] = reason["reason"].clone();
            if reason.get("missing").is_some() {
                refusal["error"]["missing"] = reason["missing"].clone();
            }
        }
        refusal
    };

    let cases = [
        (
            json!({"issues":"write","pull_requests":"read","metadata":"read"}),
            422,
            "must-not-leak: Repository not found",
            Some(json!({"reason":"permission_not_granted","missing":["pull_requests:write"]})),
        ),
        (
            json!({"pull_requests":"read","metadata":"read"}),
            422,
            "must-not-leak: Repository not found or not accessible",
            Some(
                json!({"reason":"permission_not_granted","missing":["issues:write","pull_requests:write"]}),
            ),
        ),
        (
            json!({"issues":"admin","pull_requests":"write","metadata":"read"}),
            422,
            "must-not-leak: Permission is not granted to the GitHub App",
            Some(json!({"reason":"repository_not_accessible"})),
        ),
        (
            Value::Null,
            422,
            "must-not-leak: Permission is not granted",
            None,
        ),
        (
            json!({"issues":"owner","pull_requests":"write"}),
            422,
            "must-not-leak: Permission is not granted",
            None,
        ),
        (
            json!("unreadable"),
            422,
            "must-not-leak: Permission is not granted",
            None,
        ),
        (
            json!({"issues":"read"}),
            403,
            "must-not-leak: Permission is not granted",
            None,
        ),
        (
            json!({"issues":"read"}),
            500,
            "must-not-leak: Permission is not granted",
            None,
        ),
        (
            json!({"issues":"read"}),
            503,
            "must-not-leak: Permission is not granted",
            None,
        ),
    ];
    for (installation_permissions, status, message, reason) in &cases {
        *github.installation_permissions.lock().unwrap() = Some(installation_permissions.clone());
        github.exchange_faults.lock().unwrap().push_back((
            *status,
            json!({"message":message,"errors":[{"detail":"must-not-leak"}]}),
        ));
        let expected = if *status == 422 {
            scope_refusal(reason.clone())
        } else {
            grants_refusal("github_unavailable", "transient")
        };
        let actual = rig.call("aft", OP_POLICY_TOKEN, request.clone()).await;
        assert_eq!(
            actual, expected,
            "status {status}, permissions {installation_permissions}"
        );
        assert!(!actual.to_string().contains("must-not-leak"));
    }
    github.counts(cases.len(), cases.len());
    assert!(first_uses(&rig).is_empty());
}

#[tokio::test]
async fn policy_token_shared_mint_scope_refusal_reaches_every_waiter_with_members() {
    let (mut rig, github, _) = setup_grants().await;
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    *github.installation_permissions.lock().unwrap() =
        Some(json!({"issues":"write","metadata":"read"}));
    github.exchange_faults.lock().unwrap().push_back((
        422,
        json!({"message":"must-not-leak: Repository not found"}),
    ));
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    ingress.bind(&rig, 2, "plexus");
    let (posted, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
        .await;
    signal(posted).await;
    let (joined, waiting) = oneshot::channel();
    *rig.surface.policy_tokens.joined.lock().unwrap() = Some(joined);
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 2, 11))
        .await;
    signal(waiting).await;
    release.send(()).unwrap();

    let mut expected = grants_refusal("policy_token_scope_unavailable", "permanent");
    expected["error"]["reason"] = json!("permission_not_granted");
    expected["error"]["missing"] = json!(["pull_requests:write"]);
    let mut results = BTreeMap::new();
    for _ in 0..2 {
        let received = frame(&mut rig).await;
        assert_eq!(received.header.ty, FrameType::Response);
        let body = body(&received);
        assert!(!body.to_string().contains("must-not-leak"));
        results.insert(received.header.corr, body["result"].clone());
    }
    assert_eq!(results.len(), 2);
    assert_eq!(results[&10], expected);
    assert_eq!(results[&11], expected);
    assert!(first_uses(&rig).is_empty());
    github.counts(1, 1);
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
    let (mut rig, github) = setup_app();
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
    let (mut rig, github) = setup_app();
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
        assert_eq!(reply.header.ty, unknown.header.ty, "{field}");
        assert_eq!(reply.body, unknown.body, "{field}");
    }
    github.counts(0, 0);
}

#[tokio::test]
async fn policy_token_mints_for_a_local_app_on_a_non_home_fleet_vault() {
    let (mut rig, github, _) = setup_grants().await;
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    use_remote_home(&rig);
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params_with_action())
            .await,
        refusal("not_found", "permanent")
    );
    github.counts(0, 0);

    rig.sql("UPDATE secret_permission_state SET mode = 'fleet' WHERE singleton = 1");
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params_with_action())
            .await["token"],
        "fixture-token-1"
    );
    github.counts(1, 1);
}

#[tokio::test]
async fn policy_token_routes_hide_role_failures_and_never_relay() {
    let (mut rig, github) = setup_app();
    let ingress = Ingress::new(&rig);
    let not_found = refusal("not_found", "permanent");
    use_remote_home(&rig);
    for corr in [2, 3] {
        ingress.bind(&rig, 1, "aft");
        ingress
            .dispatch(
                &rig,
                request(OP_POLICY_TOKEN, params_with_action(), 1, corr),
            )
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
        (5, "aft", grants_refusal("store_error", "transient")),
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
async fn credential_policy_token_refuses_every_v1_4_denied_kind_without_minting() {
    let (mut rig, github) = setup_app();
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
async fn policy_token_shared_mint_checks_each_recipient_and_uses_the_accepted_principal() {
    let (mut rig, github, _) = setup_grants().await;
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    ingress.bind(&rig, 2, "plexus");
    let (posted, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
        .await;
    signal(posted).await;
    let (joined, waiting) = oneshot::channel();
    *rig.surface.policy_tokens.joined.lock().unwrap() = Some(joined);
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 2, 11))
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
    let (mut rig, github, _) = setup_grants().await;
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    let (posted, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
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
        let (mut rig, github, _) = setup_grants().await;
        rig.self_member();
        rig.store
            .set_secret_home_audited(Some("self"), AuditCtx::admin(AuditOp::SecretHomeSet))
            .unwrap();
        let ingress = Ingress::new(&rig);
        ingress.bind(&rig, 1, "aft");
        let (posted, release) = github.stall_next_post();
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
            .await;
        signal(posted).await;
        let expected = if role_changed {
            use_remote_home(&rig);
            refusal("not_found", "permanent")
        } else {
            rig.sql("ALTER TABLE read_grants RENAME TO unavailable_grants");
            grants_refusal("store_error", "transient")
        };
        release.send(()).unwrap();
        assert_eq!(reply(&mut rig, 10).await, expected);
        assert!(first_uses(&rig).is_empty());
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
async fn policy_token_grants_handoff_checks_a_published_hold_after_cache_and_provider() {
    let (mut rig, github, _) = setup_grants().await;
    let warm = ask(&mut rig).await;
    assert_eq!(warm["token"], "fixture-token-1");
    let mut other = params_with_action();
    other["resource"] = json!("org/s");
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    let (posted, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, other.clone(), 1, 10))
        .await;
    signal(posted).await;

    // The warm request passes the initial plan, reaches the cache, then sees the
    // same published hold as the request still blocked in the provider.
    let store = rig.store.clone();
    *rig.surface.policy_tokens.before_handoff.lock().unwrap() = Some(Box::new(move || {
        use_admission_book(&store, Some("shared-use-hold"));
    }));
    let paused = grants_refusal("grant_paused", "transient");
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 11))
        .await;
    assert_eq!(reply(&mut rig, 11).await, paused);
    assert_eq!(ask(&mut rig).await, paused);

    release.send(()).unwrap();
    assert_eq!(reply(&mut rig, 10).await, paused);
    github.counts(2, 2);

    use_admission_catch_up(&rig.store);
    assert_eq!(ask(&mut rig).await, warm);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, other).await["token"],
        "fixture-token-3"
    );
    github.counts(3, 3);
}

#[tokio::test]
async fn policy_token_provider_failure_during_a_published_hold_reports_the_pause() {
    let (mut rig, github, _) = setup_grants().await;
    let warm = ask(&mut rig).await;
    assert_eq!(warm["token"], "fixture-token-1");
    let mut other = params_with_action();
    other["resource"] = json!("org/s");
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    let (posted, release) = github.stall_next_post();
    github
        .exchange_faults
        .lock()
        .unwrap()
        .push_back((503, json!({})));
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, other.clone(), 1, 10))
        .await;
    signal(posted).await;
    use_admission_book(&rig.store, Some("provider-failure-hold"));
    release.send(()).unwrap();
    assert_eq!(
        reply(&mut rig, 10).await,
        grants_refusal("grant_paused", "transient")
    );

    use_admission_catch_up(&rig.store);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, other).await["token"],
        "fixture-token-3"
    );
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
    let (mut rig, github, _) = setup_grants().await;
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    rig.sql("CREATE TRIGGER fail_policy_first_use BEFORE INSERT ON auth_events WHEN NEW.kind = 'scoped_first_use' AND NEW.detail = 'policy_token' AND NEW.principal_id = 'plexus' BEGIN SELECT RAISE(ABORT, 'audit write failed'); END");
    let expected = grants_refusal("store_error", "transient");
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params_with_action())
            .await,
        expected
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(1, 1);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await["token"],
        "fixture-token-2"
    );
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params_with_action())
            .await,
        expected
    );
    assert_eq!(first_uses(&rig), ["aft"]);
    github.counts(2, 2);
}

#[tokio::test]
async fn policy_token_mint_failures_are_opaque_and_never_cached() {
    let (mut rig, github, _) = setup_grants().await;
    let invalid_scope = json!({"token":"must-not-leak", "expires_at":"2100-01-01T00:00:00Z", "repositories":[{"full_name":"org/other"}], "permissions":{"issues":"write","pull_requests":"write"}});
    let provider_error = json!({"message":"must-not-leak suspended"});
    for (status, body, code, class, reason) in [
        (
            201,
            invalid_scope,
            "policy_token_scope_mismatch",
            "permanent",
            None,
        ),
        (
            422,
            provider_error.clone(),
            "policy_token_scope_unavailable",
            "permanent",
            Some("repository_not_accessible"),
        ),
        (403, provider_error, "github_unavailable", "transient", None),
    ] {
        github
            .exchange_faults
            .lock()
            .unwrap()
            .push_back((status, body));
        let mut expected = grants_refusal(code, class);
        if let Some(reason) = reason {
            expected["error"]["reason"] = json!(reason);
        }
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await,
            expected
        );
    }
    github.counts(3, 3);
    assert!(first_uses(&rig).is_empty());
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await["token"],
        "fixture-token-4"
    );
    assert_eq!(first_uses(&rig), ["aft"]);
}

#[tokio::test]
async fn policy_token_cache_uses_strict_five_minute_margin_and_handoff_checks_expiry() {
    let (mut rig, github, _) = setup_grants().await;
    let clock = Arc::new(AtomicI64::new(EXPIRY_MS - 300_001));
    let now = Arc::clone(&clock);
    *rig.surface.policy_tokens.clock.lock().unwrap() =
        Some(Arc::new(move || now.load(Ordering::SeqCst)));
    let first = rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await;
    assert_eq!(first["token"], "fixture-token-1");
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await,
        first
    );
    github.counts(1, 1);
    clock.store(EXPIRY_MS - 300_000, Ordering::SeqCst);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await["token"],
        "fixture-token-2"
    );
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await["token"],
        "fixture-token-3"
    );
    github.counts(3, 3);

    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "plexus");
    let (posted, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
        .await;
    signal(posted).await;
    clock.store(EXPIRY_MS, Ordering::SeqCst);
    release.send(()).unwrap();
    assert_eq!(
        reply(&mut rig, 10).await,
        grants_refusal("github_unavailable", "transient")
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
    rig.sql(&format!("UPDATE credentials SET github_app_id = '20418', github_app_agent = 'agent_example_a', github_app_slug = 'plex-alfonso', github_app_created_at_ms = 0 WHERE credential_id = '{APP}'"));
}

#[tokio::test]
async fn policy_token_retries_a_failed_mint_only_for_an_authorized_replacement() {
    for (replaced, revoked) in [(true, false), (false, false), (true, true)] {
        let (mut rig, github, _) = setup_grants().await;
        let ingress = Ingress::new(&rig);
        ingress.bind(&rig, 1, "aft");
        let (posted, release) = github.stall_next_post();
        github
            .exchange_faults
            .lock()
            .unwrap()
            .push_back((503, json!({})));
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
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
        let (mut rig, github, _) = setup_grants().await;
        let ingress = Ingress::new(&rig);
        ingress.bind(&rig, 1, "aft");
        let (posted, release) = github.stall_next_post();
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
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
        let (mut rig, github, _) = setup_grants().await;
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await["token"],
            "fixture-token-1"
        );
        replace_record(&rig, recreate);
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await["token"],
            "fixture-token-2"
        );
        github.counts(2, 2);

        let (mut rig, github, _) = setup_grants().await;
        let ingress = Ingress::new(&rig);
        ingress.bind(&rig, 1, "aft");
        let (posted, release) = github.stall_next_post();
        ingress
            .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
            .await;
        signal(posted).await;
        replace_record(&rig, recreate);
        release.send(()).unwrap();
        let current = reply(&mut rig, 10).await;
        assert_eq!(current["token"], "fixture-token-2");
        assert_eq!(
            rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await,
            current
        );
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
                agent: "agent_0123456789abcdef",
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
    let (mut rig, github, _) = setup_grants().await;
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await["token"],
        "fixture-token-1"
    );
    reuse_slug_for_another_agent(&rig);
    let before = first_uses(&rig);
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await,
        grants_refusal("grant_not_in_effect", "permanent")
    );
    assert_eq!(first_uses(&rig), before);
    github.counts(1, 1);
}

#[tokio::test]
async fn policy_token_slug_reuse_for_another_agent_does_not_retry_an_inflight_mint() {
    let (mut rig, github, _) = setup_grants().await;
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    let (posted, release) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
        .await;
    signal(posted).await;
    reuse_slug_for_another_agent(&rig);
    release.send(()).unwrap();
    assert_eq!(
        reply(&mut rig, 10).await,
        grants_refusal("grant_not_in_effect", "permanent")
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(1, 1);
}

#[tokio::test]
async fn policy_token_retries_a_changed_record_only_once() {
    let (mut rig, github, _) = setup_grants().await;
    let ingress = Ingress::new(&rig);
    ingress.bind(&rig, 1, "aft");
    let (posted, release) = github.stall_next_post();
    let (posted_again, release_again) = github.stall_next_post();
    ingress
        .dispatch(&rig, request(OP_POLICY_TOKEN, params_with_action(), 1, 10))
        .await;
    signal(posted).await;
    replace_record(&rig, false);
    release.send(()).unwrap();
    signal(posted_again).await;
    replace_record(&rig, true);
    release_again.send(()).unwrap();
    assert_eq!(
        reply(&mut rig, 10).await,
        grants_refusal("github_unavailable", "transient")
    );
    assert!(first_uses(&rig).is_empty());
    github.counts(2, 2);
}

#[tokio::test]
async fn policy_token_cache_checks_current_state_and_exact_sealed_bytes() {
    use credentials_core::envelope::{seal, RecordBinding};

    let (mut rig, github, _) = setup_grants().await;
    let original = rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await;
    assert_eq!(original["token"], "fixture-token-1");
    grant(&rig, "plexus", APP, GrantOperation::PolicyToken);
    for state in ["needs_reauth", "corrupt"] {
        rig.sql(&format!(
            "UPDATE credentials SET state = '{state}' WHERE credential_id = '{APP}'"
        ));
        assert_eq!(
            rig.call("plexus", OP_POLICY_TOKEN, params_with_action())
                .await,
            grants_refusal("grant_not_in_effect", "permanent")
        );
    }
    rig.sql(&format!(
        "UPDATE credentials SET state = 'active' WHERE credential_id = '{APP}'"
    ));
    assert_eq!(
        rig.call("aft", OP_POLICY_TOKEN, params_with_action()).await,
        original
    );
    rig.sql(&format!(
        "UPDATE credentials SET envelope = X'0011' WHERE credential_id = '{APP}'"
    ));
    assert_eq!(
        rig.call("plexus", OP_POLICY_TOKEN, params_with_action())
            .await,
        grants_refusal("corrupt", "permanent")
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
        rig.call("plexus", OP_POLICY_TOKEN, params_with_action())
            .await,
        grants_refusal("vault_locked", "transient")
    );
    assert_eq!(first_uses(&rig), ["aft"]);
    github.counts(1, 1);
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
