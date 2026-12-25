use super::*;

#[path = "manifest_binding_vectors_tests.rs"]
pub(crate) mod manifest_binding_vectors;
use crate::manifest_identity::{decode_identity_reply, IdentityCheckError, IdentityReply};
use async_trait::async_trait;
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    oauth::OAuthCredential,
    record::{CredentialKind, VaultRecord},
    refresh_adapters::{HttpResponse, RefreshError},
    store::{GhManifestSource, GhManifestVersion},
};
use rusqlite::{types::Value as SqlValue, Connection};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};

const INSTALLATIONS: &[u8] =
    include_bytes!("../../credentials-core/tests/fixtures/github_app/installations.json");
const TOKENS: &[u8] =
    include_bytes!("../../credentials-core/tests/fixtures/github_app/access_tokens.json");
const V28: &[u8] = include_bytes!("../../credentials-core/tests/fixtures/gh-manifest-v28.json");
const AGENT: &str = "agent_4444444444444444";
const REPO: &str = "Octo-Owner/New-Repo";
const NOW: i64 = 1_794_355_300_123;

struct Rig {
    store: Arc<EncryptedStore>,
    surface: Arc<crate::ReadSurface>,
    path: std::path::PathBuf,
    _root: credentials_core::test_support::TestTempDir,
}

impl Rig {
    fn with_raw_conn<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> rusqlite::Result<T> {
        f(&Connection::open(&self.path)?)
    }
}

fn rig(missing: &str) -> Rig {
    let (surface, store, path, root) = crate::tests::tmp_surface_with_store(201);
    let without = |part: &str| missing == part || missing == "all policy setup";
    if !without("root") {
        store
            .put_legacy_manifest_root_for_tests(
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    b"unused root".to_vec(),
                    None,
                ),
                credentials_core::audit::AuditCtx::admin(credentials_core::audit::AuditOp::Put),
            )
            .unwrap();
    }
    if !without("member") {
        store
            .set_federation_self_member_audited(
                "fed-computer:22222222222222222222222222222222",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
    }
    if !without("version") {
        store_bytes(&store, 28, V28);
    }
    if !without("one-tap") {
        store
            .set_manifest_one_tap_audited(true, AuditCtx::admin(AuditOp::GhManifestOneTapSet))
            .unwrap();
    }
    create_app(&store);
    Rig {
        store,
        surface,
        path,
        _root: root,
    }
}

fn create_app(store: &EncryptedStore) {
    let installations: Value = serde_json::from_slice(INSTALLATIONS).unwrap();
    let credential = OAuthCredential {
        access_token: "previous-token".to_owned().into(),
        refresh_token: include_str!(
            "../../credentials-core/tests/fixtures/github_app/test_private_key.pem"
        )
        .to_owned()
        .into(),
        expires_at_ms: Some(0),
        token_url: String::new(),
        client_id: Some(installations[0]["client_id"].as_str().unwrap().into()),
        client_secret: None,
        service_resource: None,
        scopes: vec![],
    };
    store
        .create(
            "github_app:plex-alfonso",
            &VaultRecord::new_oauth("test", "github_app", credential, b"previous-token".to_vec()),
        )
        .unwrap();
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn store_bytes(store: &EncryptedStore, version: i64, bytes: &[u8]) {
    store
        .store_gh_manifest(
            &GhManifestVersion {
                version,
                manifest_bytes: bytes,
                manifest_sha256: &hash(bytes),
                key_id: "0123456789abcdef",
                signature: &[7; 64],
                signed_at_ms: NOW,
                source: GhManifestSource::Import,
                approval_audit_seq: None,
            },
            AuditCtx::admin(AuditOp::GhManifestStore),
        )
        .unwrap();
}

fn snapshot(rig: &Rig) -> Vec<Vec<Vec<SqlValue>>> {
    rig.with_raw_conn(|conn| {
        [
            "gh_manifests",
            "gh_manifest_proposals",
            "gh_manifest_activations",
            "gh_manifest_activation_audits",
            "audit_log",
            "credentials",
        ]
        .iter()
        .map(|table| {
            let mut stmt = conn.prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))?;
            let count = stmt.column_count();
            let rows = stmt
                .query_map([], |row| {
                    (0..count)
                        .map(|i| row.get(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .collect()
    })
    .unwrap()
}

fn params() -> Value {
    json!({"agent_id":AGENT,"app_id":4617236,"app_slug":"plex-alfonso","repo":"octo-owner/new-repo"})
}
fn plexus() -> Principal {
    Principal::Reserved {
        module_id: "plexus".into(),
    }
}
fn identity_reply() -> Value {
    let vectors: Value = serde_json::from_slice(include_bytes!(
        "../tests/vectors/agent-github-identity-v1/github-identity.json"
    ))
    .unwrap();
    let mut reply = vectors[0]["reply"].clone();
    reply["result"]["github_identity"]["app_id"] = json!(4617236);
    reply["result"]["github_identity"]["app_slug"] = json!("plex-alfonso");
    reply["result"]["github_identity"]["credential_ref"] = json!("github_app:plex-alfonso");
    reply
}

struct IdentityStub {
    reply: Value,
    calls: AtomicUsize,
    hang: bool,
    exhaust: bool,
}
impl IdentityStub {
    fn new(reply: Value) -> Self {
        Self {
            reply,
            calls: AtomicUsize::new(0),
            hang: false,
            exhaust: false,
        }
    }
    fn good() -> Self {
        Self::new(identity_reply())
    }
}
#[async_trait]
impl GithubIdentitySource for IdentityStub {
    async fn github_identity(
        &self,
        agent: &str,
        budget: Duration,
    ) -> Result<IdentityReply, IdentityCheckError> {
        assert_eq!(agent, AGENT);
        assert!(budget <= PROPOSE_DEADLINE);
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.exhaust {
            tokio::time::advance(budget).await;
        }
        if self.hang {
            std::future::pending().await
        } else {
            decode_identity_reply(self.reply.clone()).map_err(|_| IdentityCheckError::Unavailable)
        }
    }
}

struct HttpStub {
    responses: Mutex<VecDeque<HttpResponse>>,
    calls: AtomicUsize,
    hang: bool,
}
impl HttpStub {
    fn new(replies: Vec<(u16, Vec<u8>)>) -> Self {
        Self {
            responses: Mutex::new(
                replies
                    .into_iter()
                    .map(|(status, body)| HttpResponse { status, body })
                    .collect(),
            ),
            calls: AtomicUsize::new(0),
            hang: false,
        }
    }
    fn good() -> Self {
        Self::new(vec![
            (200, INSTALLATIONS.to_vec()),
            (201, TOKENS.to_vec()),
            (200, page(1, &[REPO])),
        ])
    }
    async fn next(&self) -> Result<HttpResponse, RefreshError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.hang {
            std::future::pending().await
        } else {
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected outbound call"))
        }
    }
}
#[async_trait]
impl HttpTransport for HttpStub {
    async fn get(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
    ) -> Result<HttpResponse, RefreshError> {
        self.next().await
    }
    async fn post(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _content_type: &str,
        _body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        self.next().await
    }
}
fn page(total: usize, names: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&json!({"total_count":total,"repositories":names.iter().map(|name| json!({"full_name":name})).collect::<Vec<_>>()})).unwrap()
}

async fn propose(rig: &Rig, identity: &IdentityStub, http: &HttpStub) -> ProposeAnswer {
    let p = match preflight(&rig.store, Some(&plexus()), &params()) {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    checked_proposal(
        Arc::clone(&rig.store),
        p,
        identity,
        Ok(http),
        (Instant::now() + PROPOSE_DEADLINE).into(),
        || NOW,
        None,
    )
    .await
}

#[tokio::test]
async fn manifest_propose_rechecks_one_tap_after_preflight_before_inserting() {
    let rig = rig("");
    let Ok(params) = preflight(&rig.store, Some(&plexus()), &params()) else {
        panic!("proposal must pass preflight while one-tap is on");
    };
    rig.store
        .set_manifest_one_tap_audited(false, AuditCtx::admin(AuditOp::GhManifestOneTapSet))
        .unwrap();
    let before = snapshot(&rig);
    let identity = IdentityStub::good();
    let http = HttpStub::good();
    let answer = checked_proposal(
        Arc::clone(&rig.store),
        params,
        &identity,
        Ok(&http),
        (Instant::now() + PROPOSE_DEADLINE).into(),
        || NOW,
        None,
    )
    .await;
    assert_refusal(answer, "one_tap_disabled", "transient");
    assert_eq!(http.calls.load(Ordering::SeqCst), 3);
    assert_eq!(snapshot(&rig), before);
}
fn reply(answer: ProposeAnswer) -> Value {
    match answer {
        ProposeAnswer::Reply(reply) => reply,
        ProposeAnswer::InvalidParams => panic!("unexpected invalid_params"),
    }
}
fn assert_refusal(answer: ProposeAnswer, code: &str, class: &str) {
    assert_eq!(reply(answer), json!({"error":{"code":code,"class":class}}));
}

#[tokio::test]
async fn manifest_propose_grammar_boundaries() {
    let rig = rig("");
    let (phone, _) = crate::recovery_passkey_phone::tests::fixture();
    for (field, value) in [
        ("agent_id", json!("a".repeat(128))),
        ("app_slug", json!("a".repeat(100))),
        (
            "repo",
            json!(format!("{}/{}", "a".repeat(100), "b".repeat(100))),
        ),
        ("app_id", json!(i64::MAX)),
        ("agent_id", json!("A_0-z")),
        ("repo", json!("Owner_1./Repo-2")),
    ] {
        let mut p = params();
        p[field] = value;
        assert!(preflight(&rig.store, Some(&plexus()), &p).is_ok(), "{p}");
    }
    let before = snapshot(&rig);
    let mut bad = vec![
        json!({}),
        json!({"agent_id":AGENT,"app_id":1,"app_slug":"plex-alfonso","repo":REPO,"extra":true}),
    ];
    for (field, value) in [
        ("agent_id", json!("a".repeat(129))),
        ("agent_id", json!("")),
        ("agent_id", json!("bad/id")),
        ("agent_id", json!("à")),
        ("agent_id", json!("bad.id")),
        ("agent_id", json!(0)),
        ("app_slug", json!("a".repeat(101))),
        ("app_slug", json!("")),
        ("app_slug", json!("Upper")),
        ("app_slug", json!("under_score")),
        ("app_slug", json!("a:b")),
        ("app_slug", json!("é")),
        ("app_id", json!(0)),
        ("app_id", json!(-1)),
        ("app_id", json!(1.5)),
        ("app_id", json!("1")),
        ("repo", json!(format!("{}/b", "a".repeat(101)))),
        ("repo", json!(format!("a/{}", "b".repeat(101)))),
        ("repo", json!("./name")),
        ("repo", json!("../name")),
        ("repo", json!("owner/.")),
        ("repo", json!("owner/..")),
        ("repo", json!("a/b/c")),
        ("repo", json!("a/")),
        ("repo", json!("/b")),
        ("repo", json!("a/é")),
    ] {
        let mut p = params();
        p[field] = value;
        bad.push(p);
    }
    for p in bad {
        assert!(
            matches!(
                serve(
                    Arc::clone(&rig.store),
                    None,
                    &phone,
                    None,
                    Some(&plexus()),
                    &p
                )
                .await,
                ProposeAnswer::InvalidParams
            ),
            "{p}"
        );
    }
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test]
async fn manifest_propose_disabled_and_role_gates_never_call_out() {
    let (phone, _) = crate::recovery_passkey_phone::tests::fixture();
    for setting in [None, Some("false"), Some("garbled"), Some("1")] {
        let rig = rig("");
        rig.with_raw_conn(|conn| {
            conn.execute("DELETE FROM settings WHERE name='manifest.one_tap'", [])?;
            if let Some(setting) = setting { conn.execute("INSERT INTO settings (name,value,updated_at_ms) VALUES ('manifest.one_tap',?1,0)", [setting])?; }
            Ok(())
        }).unwrap();
        let before = snapshot(&rig);
        let identity = IdentityStub::good();
        let http = HttpStub::new(vec![]);
        assert_refusal(
            propose(&rig, &identity, &http).await,
            "one_tap_disabled",
            "transient",
        );
        assert_refusal(
            serve(Arc::clone(&rig.store), None, &phone, None, None, &json!({})).await,
            "not_found",
            "permanent",
        );
        assert_eq!(identity.calls.load(Ordering::SeqCst), 0);
        assert_eq!(http.calls.load(Ordering::SeqCst), 0);
        assert_eq!(snapshot(&rig), before);
    }
    for (role, self_id, code, class) in [
        (
            "fed-computer:33333333333333333333333333333333",
            true,
            "not_found",
            "permanent",
        ),
        (
            "fed-computer:33333333333333333333333333333333",
            false,
            "not_found",
            "permanent",
        ),
        ("bad role", true, "store_error", "transient"),
    ] {
        let rig = rig("");
        rig.with_raw_conn(|conn| {
            if !self_id { conn.execute("DELETE FROM settings WHERE name='federation.self_member'", [])?; }
            conn.execute("INSERT OR REPLACE INTO settings (name,value,updated_at_ms) VALUES ('secrets.home_member',?1,0)", [role])?;
            Ok(())
        }).unwrap();
        let identity = IdentityStub::good();
        let http = HttpStub::new(vec![]);
        let before = snapshot(&rig);
        assert_refusal(propose(&rig, &identity, &http).await, code, class);
        assert_eq!(identity.calls.load(Ordering::SeqCst), 0);
        assert_eq!(http.calls.load(Ordering::SeqCst), 0);
        assert_eq!(snapshot(&rig), before);
    }
}

#[tokio::test]
async fn manifest_propose_setup_and_credential_refusals_write_nothing() {
    for missing in ["root", "version", "member"] {
        let rig = rig(missing);
        let identity = IdentityStub::good();
        let http = HttpStub::new(vec![]);
        let before = snapshot(&rig);
        assert_refusal(
            propose(&rig, &identity, &http).await,
            "manifest_setup_incomplete",
            "permanent",
        );
        assert_eq!(identity.calls.load(Ordering::SeqCst), 0);
        assert_eq!(http.calls.load(Ordering::SeqCst), 0);
        assert_eq!(snapshot(&rig), before);
    }
    let bare = rig("all policy setup");
    let before = snapshot(&bare);
    let http = HttpStub::new(vec![]);
    assert_refusal(
        propose(&bare, &IdentityStub::good(), &http).await,
        "one_tap_disabled",
        "transient",
    );
    assert_eq!(http.calls.load(Ordering::SeqCst), 0);
    assert_eq!(snapshot(&bare), before);
    for change in [
        "DELETE FROM credentials WHERE credential_id='github_app:plex-alfonso'",
        "UPDATE credentials SET state='needs_reauth' WHERE credential_id='github_app:plex-alfonso'",
        "UPDATE credentials SET envelope=x'00' WHERE credential_id='github_app:plex-alfonso'",
    ] {
        let rig = rig("");
        rig.with_raw_conn(|conn| conn.execute(change, [])).unwrap();
        let before = snapshot(&rig);
        let http = HttpStub::new(vec![]);
        assert_refusal(
            propose(&rig, &IdentityStub::good(), &http).await,
            if change.contains("envelope") {
                "store_error"
            } else if change.contains("needs_reauth") {
                "installation_unusable"
            } else {
                "not_installed"
            },
            if change.contains("envelope") {
                "transient"
            } else {
                "permanent"
            },
        );
        assert_eq!(http.calls.load(Ordering::SeqCst), 0);
        assert_eq!(snapshot(&rig), before);
    }
}

#[tokio::test]
async fn manifest_propose_refuses_an_app_attested_for_another_agent() {
    let rig = rig("");
    let id = "github_app:plex-alfonso";
    let oauth = rig.store.get(id).unwrap().oauth.unwrap();
    rig.store
        .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    rig.store
        .create_visible_github_app_for_test(
            credentials_core::store::GitHubAppCreation {
                slug: "plex-alfonso",
                agent: "agent_1111111111111111",
                app_id: 123,
                pem: &oauth.refresh_token,
                client_id: oauth.client_id.as_deref().unwrap(),
                relay: None,
            },
            "test",
        )
        .unwrap();
    let before = snapshot(&rig);
    let http = HttpStub::good();
    assert_refusal(
        propose(&rig, &IdentityStub::good(), &http).await,
        "identity_mismatch",
        "permanent",
    );
    assert_eq!(http.calls.load(Ordering::SeqCst), 0);
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test]
async fn manifest_propose_refuses_a_github_app_id_with_another_adapter() {
    let rig = rig("");
    let id = "github_app:plex-alfonso";
    let mut record = rig.store.get(id).unwrap();
    record.refresh_adapter = Some("anthropic".into());
    rig.store
        .overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Put))
        .unwrap();
    let before = snapshot(&rig);
    let http = HttpStub::good();
    assert_refusal(
        propose(&rig, &IdentityStub::good(), &http).await,
        "installation_unusable",
        "permanent",
    );
    assert_eq!(http.calls.load(Ordering::SeqCst), 0);
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test]
async fn manifest_propose_replaces_pending_approval_when_installation_permissions_change() {
    let rig = rig("");
    let identity = IdentityStub::good();
    let old = reply(propose(&rig, &identity, &HttpStub::good()).await);
    let permissions = json!({"contents":"read"});
    let new = reply(
        propose(
            &rig,
            &identity,
            &http_with_installation_permissions(permissions.clone()),
        )
        .await,
    );
    assert_eq!(new["status"], "approval_required");
    assert_ne!(new["proposal_id"], old["proposal_id"]);
    assert_eq!(
        reply(
            propose(
                &rig,
                &identity,
                &http_with_installation_permissions(permissions)
            )
            .await
        ),
        new
    );
    let state: String = rig
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT state FROM gh_manifest_proposals WHERE proposal_id=?1",
                [old["proposal_id"].as_str().unwrap()],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(state, "superseded");
}

#[tokio::test]
async fn manifest_propose_identity_refusals_precede_installation() {
    let vectors: Value = serde_json::from_slice(include_bytes!(
        "../tests/vectors/agent-github-identity-v1/github-identity.json"
    ))
    .unwrap();
    let mut replies: Vec<(Value, &str)> = vectors.as_array().unwrap()[2..]
        .iter()
        .map(|record| (record["reply"].clone(), "identity_mismatch"))
        .collect();
    replies.push((
        json!({"code":"invalid_request","message":"invalid request"}),
        "identity_mismatch",
    ));
    replies.push((json!({"bad":"shape"}), "identity_unavailable"));
    for (field, value) in [
        ("app_id", json!(42)),
        ("app_slug", json!("other")),
        ("credential_ref", json!("github_app:other")),
    ] {
        let mut r = identity_reply();
        r["result"]["github_identity"][field] = value;
        replies.push((r, "identity_mismatch"));
    }
    for (body, code) in replies {
        let rig = rig("");
        let before = snapshot(&rig);
        let identity = IdentityStub::new(body);
        let http = HttpStub::new(vec![]);
        assert_refusal(
            propose(&rig, &identity, &http).await,
            code,
            if code == "identity_mismatch" {
                "permanent"
            } else {
                "transient"
            },
        );
        assert_eq!(identity.calls.load(Ordering::SeqCst), 1);
        assert_eq!(http.calls.load(Ordering::SeqCst), 0);
        assert_eq!(snapshot(&rig), before);
    }
}

#[tokio::test]
async fn manifest_propose_installation_refusals_use_typed_checker() {
    let installation: Value = serde_json::from_slice(INSTALLATIONS).unwrap();
    let mut several = installation.clone();
    several
        .as_array_mut()
        .unwrap()
        .push(installation[0].clone());
    let mut mismatch = installation.clone();
    mismatch[0]["app_slug"] = json!("other");
    let mut suspended = installation.clone();
    suspended[0]["suspended_at"] = json!("2026-01-01T00:00:00Z");
    let mut all = installation.clone();
    all[0]["repository_selection"] = json!("all");
    let mut cases = vec![
        (vec![(200, b"[]".to_vec())], "not_installed", "permanent"),
        (
            vec![(200, serde_json::to_vec(&several).unwrap())],
            "installation_unusable",
            "permanent",
        ),
        (
            vec![(200, serde_json::to_vec(&mismatch).unwrap())],
            "installation_unusable",
            "permanent",
        ),
        (
            vec![(200, serde_json::to_vec(&suspended).unwrap())],
            "installation_unusable",
            "permanent",
        ),
        (
            vec![
                (200, serde_json::to_vec(&all).unwrap()),
                (201, TOKENS.to_vec()),
                (200, page(1, &[REPO])),
            ],
            "installation_all",
            "permanent",
        ),
    ];
    for (pages, code, class) in [
        (
            vec![(200, page(1001, &[]))],
            "installation_too_large",
            "permanent",
        ),
        (
            vec![(200, page(1, &["Other/Repo"]))],
            "not_installed",
            "permanent",
        ),
        (
            vec![(403, b"{}".to_vec())],
            "github_unavailable",
            "transient",
        ),
        (
            vec![(429, b"{}".to_vec())],
            "github_unavailable",
            "transient",
        ),
        (
            vec![(200, page(2, &["Other/One"])), (500, b"{}".to_vec())],
            "github_unavailable",
            "transient",
        ),
        (
            vec![(200, page(2, &["Other/One"])), (200, page(2, &[]))],
            "github_unavailable",
            "transient",
        ),
        (
            vec![
                (200, page(2, &["Other/One"])),
                (200, page(3, &["Other/Two"])),
            ],
            "github_unavailable",
            "transient",
        ),
        (
            vec![(200, page(1, &["Other/One", "Other/Two"]))],
            "github_unavailable",
            "transient",
        ),
        (
            (0..10).map(|_| (200, page(20, &["Other/One"]))).collect(),
            "github_unavailable",
            "transient",
        ),
    ] {
        let mut replies = vec![(200, INSTALLATIONS.to_vec()), (201, TOKENS.to_vec())];
        replies.extend(pages);
        cases.push((replies, code, class));
    }
    for (responses, code, class) in cases {
        let rig = rig("");
        let before = snapshot(&rig);
        let http = HttpStub::new(responses);
        assert_refusal(
            propose(&rig, &IdentityStub::good(), &http).await,
            code,
            class,
        );
        assert_eq!(snapshot(&rig), before);
    }
}

fn http_with_installation_permissions(permissions: Value) -> HttpStub {
    let mut installation: Value = serde_json::from_slice(INSTALLATIONS).unwrap();
    installation[0]["permissions"] = permissions;
    HttpStub::new(vec![
        (200, serde_json::to_vec(&installation).unwrap()),
        (201, TOKENS.to_vec()),
        (200, page(1, &[REPO])),
    ])
}

#[tokio::test]
async fn manifest_propose_permission_refusals_are_golden_and_match_contract() {
    let code = "installation_permissions_invalid";
    let doc = include_str!("../../../docs/wire-contract-v1.md");
    let section = doc.split("### Domain refusals").last().unwrap();
    // Both propose operations read the installation, and both refuse such a map for good.
    for op in [OP_PROPOSE_BINDING, bindings::OP] {
        let permanent_row = section
            .lines()
            .find(|line| line.starts_with(&format!("| `{op}` | `permanent` |")))
            .unwrap();
        assert_eq!(permanent_row.matches(&format!("`{code}`")).count(), 1);
    }
    assert_eq!(section.matches(&format!("`{code}`")).count(), 2);

    let too_many: serde_json::Map<String, Value> = (0..65)
        .map(|index| (format!("permission_{index}"), json!("read")))
        .collect();
    let mut cases = vec![json!({}), Value::Object(too_many)];
    for name in [
        "contents\u{2028}",
        "contents\u{2029}",
        "\u{202e}contents",
        "Contents",
        "pull-requests",
        "",
        "😀",
        "\u{e000}",
        &"a".repeat(65),
    ] {
        cases.push(json!({name: "read"}));
    }
    for permissions in cases {
        let rig = rig("");
        let before = snapshot(&rig);
        let http = http_with_installation_permissions(permissions);
        assert_refusal(
            propose(&rig, &IdentityStub::good(), &http).await,
            code,
            "permanent",
        );
        assert_eq!(http.calls.load(Ordering::SeqCst), 3);
        assert_eq!(snapshot(&rig), before);
    }
}

#[tokio::test]
async fn manifest_propose_unknown_permission_level_remains_github_unavailable() {
    let rig = rig("");
    let before = snapshot(&rig);
    let http = http_with_installation_permissions(json!({"contents": "unknown"}));
    assert_refusal(
        propose(&rig, &IdentityStub::good(), &http).await,
        "github_unavailable",
        "transient",
    );
    assert_eq!(http.calls.load(Ordering::SeqCst), 2);
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test]
async fn manifest_propose_accepts_real_permissions_and_boundary_maps() {
    let at_count_limit: serde_json::Map<String, Value> = (0..64)
        .map(|index| (format!("permission_{index}"), json!("read")))
        .collect();
    for permissions in [
        json!({"organization_personal_access_token_requests": "admin", "pull_requests": "write", "metadata": "read"}),
        Value::Object(at_count_limit),
        json!({"a".repeat(64): "read"}),
    ] {
        let rig = rig("");
        let http = http_with_installation_permissions(permissions.clone());
        let answer = reply(propose(&rig, &IdentityStub::good(), &http).await);
        assert_eq!(answer["status"], "approval_required");
        let statement: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(answer["statement_b64url"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(statement["installation_permissions"], permissions);
    }
}

#[tokio::test]
async fn manifest_propose_manifest_refusals_follow_both_outbound_checks() {
    for (case, code, class) in [
        ("same", "already_bound", "permanent"),
        ("other", "bound_to_other_agent", "permanent"),
        ("ahead", "stale_base", "transient"),
        ("format", "not_reproducible", "permanent"),
    ] {
        let rig = rig("");
        let mut manifest: Value = serde_json::from_slice(V28).unwrap();
        manifest["manifest_version"] = json!(30);
        if case == "same" || case == "other" {
            manifest["bindings"][REPO] = json!(if case == "same" { AGENT } else { "agent_other" });
        }
        let bytes = serde_json::to_vec(&manifest).unwrap();
        if case != "ahead" {
            store_bytes(&rig.store, 30, &bytes);
        }
        if case == "ahead" {
            rig.with_raw_conn(|conn| conn.execute("INSERT INTO gh_manifest_activations (member_id,version,payload_sha256,verdict,reason,reported_at_ms) VALUES ('fed-computer:33333333333333333333333333333333',31,?1,'valid',NULL,0)",["a".repeat(64)])).unwrap();
        }
        let before = snapshot(&rig);
        let identity = IdentityStub::good();
        let http = HttpStub::good();
        let answer = reply(propose(&rig, &identity, &http).await);
        if case == "same" {
            assert_eq!(
                answer,
                json!({"error":{"code":code,"class":class,"version":30,"manifest_sha256":hash(&bytes)}})
            );
        } else {
            assert_eq!(answer, json!({"error":{"code":code,"class":class}}));
        }
        assert_eq!(identity.calls.load(Ordering::SeqCst), 1);
        assert_eq!(http.calls.load(Ordering::SeqCst), 3);
        assert_eq!(snapshot(&rig), before);
    }
}

#[tokio::test]
async fn manifest_propose_success_preserves_build_and_installation_permissions() {
    let rig = rig("");
    let http = HttpStub::good();
    let answer = reply(propose(&rig, &IdentityStub::good(), &http).await);
    assert_eq!(answer["status"], "approval_required");
    assert_eq!(
        answer
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec![
            "expires_at_ms",
            "manifest_sha256",
            "manifest_version",
            "proposal_id",
            "statement_b64url",
            "status"
        ]
    );
    assert_eq!(answer["manifest_version"], 29);
    assert_eq!(answer["expires_at_ms"], NOW + 86_400_000);
    let statement = URL_SAFE_NO_PAD
        .decode(answer["statement_b64url"].as_str().unwrap())
        .unwrap();
    let decoded: Value = serde_json::from_slice(&statement).unwrap();
    let installations: Value = serde_json::from_slice(INSTALLATIONS).unwrap();
    assert_eq!(
        decoded["installation_permissions"],
        installations[0]["permissions"]
    );
    assert_eq!(decoded["repo"], REPO);
    assert_eq!(decoded["agent_id"], AGENT);
    assert_eq!(decoded["prior_version"], 28);
    assert_eq!(decoded["manifest_sha256"], answer["manifest_sha256"]);
    rig.with_raw_conn(|conn| {
        let (bytes,permissions,stored_statement):(Vec<u8>,Vec<u8>,Vec<u8>)=conn.query_row("SELECT manifest_bytes,installation_permissions,statement_bytes FROM gh_manifest_proposals",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?;
        assert_eq!(stored_statement,statement);
        assert_eq!(permissions,br#"{"contents":"read","issues":"write","metadata":"read","pull_requests":"write"}"#);
        assert_eq!(hash(&bytes),answer["manifest_sha256"]);
        let expected=std::str::from_utf8(V28).unwrap()
            .replace("\"manifest_version\": 28","\"manifest_version\": 29")
            .replace("\"issued_at_unix_secs\": 1794355200","\"issued_at_unix_secs\": 1794355300")
            .replace("\"cortexkit/opencode-sidebar\": \"agent_3333333333333333\"\n", &format!("\"cortexkit/opencode-sidebar\": \"agent_3333333333333333\",\n    \"{REPO}\": \"{AGENT}\"\n"));
        assert_eq!(bytes,expected.as_bytes());
        let mut built:Value=serde_json::from_slice(&bytes).unwrap();
        let old:Value=serde_json::from_slice(V28).unwrap();
        assert_eq!(built["manifest_version"],29);assert_eq!(built["issued_at_unix_secs"],NOW/1000);
        assert_eq!(built["bindings"].as_object_mut().unwrap().remove(REPO),Some(json!(AGENT)));
        built["manifest_version"]=old["manifest_version"].clone();built["issued_at_unix_secs"]=old["issued_at_unix_secs"].clone();
        assert_eq!(built,old);
        Ok(())
    }).unwrap();
    let before = snapshot(&rig);
    assert_eq!(
        reply(propose(&rig, &IdentityStub::good(), &HttpStub::good()).await),
        answer
    );
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test(start_paused = true)]
async fn manifest_propose_deadlines_classify_identity_and_installation() {
    for stage in ["identity", "installation"] {
        let rig = rig("");
        let before = snapshot(&rig);
        let mut identity = IdentityStub::good();
        let mut http = HttpStub::good();
        identity.hang = stage == "identity";
        http.hang = stage == "installation";
        assert_refusal(
            propose(&rig, &identity, &http).await,
            if stage == "identity" {
                "identity_unavailable"
            } else {
                "github_unavailable"
            },
            "transient",
        );
        assert_eq!(
            http.calls.load(Ordering::SeqCst),
            if stage == "identity" { 0 } else { 1 }
        );
        assert_eq!(snapshot(&rig), before);
    }
}

#[tokio::test(start_paused = true)]
async fn manifest_propose_identity_completing_at_deadline_is_still_identity_unavailable() {
    let rig = rig("");
    let before = snapshot(&rig);
    let mut identity = IdentityStub::good();
    identity.exhaust = true;
    let http = HttpStub::new(vec![]);
    assert_refusal(
        propose(&rig, &identity, &http).await,
        "identity_unavailable",
        "transient",
    );
    assert_eq!(http.calls.load(Ordering::SeqCst), 0);
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test(start_paused = true)]
async fn manifest_propose_writer_lock_past_deadline_never_inserts_later() {
    let rig = rig("");
    let before = snapshot(&rig);
    let competing = Connection::open(&rig.path).unwrap();
    competing.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (started, writer_started) = tokio::sync::oneshot::channel();
    let (release_writer, release) = std::sync::mpsc::channel();
    let deadline = Instant::now() + PROPOSE_DEADLINE;
    let store = Arc::clone(&rig.store);
    let job = tokio::spawn(async move {
        let p = preflight(&store, Some(&plexus()), &params()).ok().unwrap();
        checked_proposal(
            store,
            p,
            &IdentityStub::good(),
            Ok(&HttpStub::good()),
            deadline.into(),
            || NOW,
            Some(WriterGate { started, release }),
        )
        .await
    });
    // HTTP completion precedes blocking preparation, so wait for the writer
    // gate instead. Hold it until rollback so SQLite's real-time busy timeout
    // cannot determine whether the job is pending at the deadline.
    writer_started
        .await
        .expect("the blocking writer must start");
    assert!(Instant::now() < deadline);
    tokio::time::advance(PROPOSE_DEADLINE).await;
    assert!(
        !job.is_finished(),
        "the blocking writer must be awaited, not detached at expiry"
    );
    competing.execute_batch("ROLLBACK").unwrap();
    release_writer.send(()).unwrap();
    assert_refusal(job.await.unwrap(), "github_unavailable", "transient");
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test(start_paused = true)]
async fn manifest_propose_admitted_before_deadline_returns_committed_reply() {
    let rig = rig("");
    let deadline = Instant::now() + PROPOSE_DEADLINE;
    tokio::time::advance(PROPOSE_DEADLINE - Duration::from_millis(1)).await;
    let (admitted_tx, admitted_rx) = tokio::sync::oneshot::channel();
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();
    let store = Arc::clone(&rig.store);
    let job = tokio::spawn(async move {
        let p = preflight(&store, Some(&plexus()), &params()).ok().unwrap();
        checked_proposal(
            store,
            p,
            &IdentityStub::good(),
            Ok(&HttpStub::good()),
            deadline.into(),
            move || {
                admitted_tx.send(()).unwrap();
                finish_rx.recv().unwrap();
                NOW
            },
            None,
        )
        .await
    });
    admitted_rx.await.unwrap();
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(
        !job.is_finished(),
        "an admitted write must finish even when the budget expires"
    );
    finish_tx.send(()).unwrap();
    assert_eq!(reply(job.await.unwrap())["status"], "approval_required");
    assert_eq!(snapshot(&rig)[1].len(), 1);
}

pub(crate) const GRANT_MACHINE: &str = "0000000000000000000000000000000a";
pub(crate) const GRANT_FLEET: &str = "0000000000000000000000000000000f";

use crate::switch_samples;

fn seed_bot_holder(rig: &Rig) {
    rig.with_raw_conn(record_fonso_and_fleet).unwrap();
}

fn record_fonso_and_fleet(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE credentials SET github_app_id = '4617236', github_app_agent = ?1,
                        github_app_slug = 'plex-alfonso', github_app_created_at_ms = 0
                      WHERE credential_id = 'github_app:plex-alfonso'",
        [AGENT],
    )?;
    conn.execute(
        "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0)",
        [GRANT_FLEET],
    )?;
    Ok(())
}

#[tokio::test]
async fn manifest_propose_cutover_after_preparation_never_inserts_a_manifest_proposal() {
    use crate::tests::federation_fixture_support::wait_for_signal;

    let rig = rig("");
    seed_bot_holder(&rig);
    let before = snapshot(&rig);
    let (started, writer_started) = tokio::sync::oneshot::channel();
    let (release_writer, release) = std::sync::mpsc::channel();
    let store = Arc::clone(&rig.store);
    let job = tokio::spawn(async move {
        let p = preflight(&store, Some(&plexus()), &params()).ok().unwrap();
        checked_proposal(
            store,
            p,
            &IdentityStub::good(),
            Ok(&HttpStub::good()),
            ProposalTarget {
                deadline: Instant::now() + PROPOSE_DEADLINE,
                machine: Some(GRANT_MACHINE),
                broker: None,
            },
            || NOW,
            Some(WriterGate { started, release }),
        )
        .await
    });
    wait_for_signal(writer_started).await.unwrap();
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    release_writer.send(()).unwrap();
    let reply = reply(job.await.unwrap());
    let id = reply["grant_id"].as_str().unwrap();
    let p = rig.store.open_bot_grant_proposal(id, NOW).unwrap().unwrap();
    assert_eq!(
        reply,
        json!({"status":"pending", "proposal_id":p.proposal_id, "grant_id": id, "card_id":null})
    );
    assert_eq!(snapshot(&rig), before);
}

/// Sign a filed card's record as a paired phone does when the person approves it, then
/// deliver it to this vault.
pub(crate) async fn deliver_approved(store: &Arc<EncryptedStore>, record: &[u8], payload: &[u8]) {
    deliver_approved_at(store, record, payload, NOW as u64).await;
}

pub(crate) async fn deliver_approved_at(
    store: &Arc<EncryptedStore>,
    record: &[u8],
    payload: &[u8],
    now: u64,
) {
    use credentials_core::{
        fleet_record_guard::{
            FleetRecordGuard, FleetReport, KeyBookSnapshot, ReportSink, ResultState,
        },
        store::fleet_records::{DeviceObservation, DeviceSnapshot},
        test_support::fleet_records::sign_filed_grant,
    };

    struct IgnoreReports;
    impl ReportSink for IgnoreReports {
        fn enqueue(&self, _: FleetReport) {}
    }

    let key = p256::ecdsa::SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let public = key.verifying_key().to_encoded_point(false);
    let guard = FleetRecordGuard::new(GRANT_MACHINE.into());
    let keys = KeyBookSnapshot {
        devices: DeviceSnapshot {
            devices: vec![DeviceObservation {
                device_fingerprint: "1".repeat(32),
                pairing_id: "proposal-fixture".into(),
                approval_key_fingerprint: credentials_core::agent_policy::policy_sha256(
                    public.as_bytes(),
                ),
                approval_public_key: Some(public.as_bytes().to_vec()),
                fleet_records: true,
                fleet_since_ms: 1,
            }],
            self_app: None,
            removed_from_account: false,
        },
        paired_boxes: Default::default(),
        peer_versions: vec![],
        observed_at_ms: now,
    }
    .reconcile(store, &guard)
    .unwrap();
    let signed = sign_filed_grant(record, payload, &key);
    let result = guard
        .deliver(
            store,
            &signed,
            || now,
            std::future::ready(Some(keys)),
            &IgnoreReports,
        )
        .await
        .unwrap();
    assert_eq!(result.state, ResultState::Applied, "{result:?}");
}

fn grants_target<'a>(
    broker: Option<(&'a OutboundClient, &'a Arc<PhoneRequests>)>,
) -> ProposalTarget<'a> {
    ProposalTarget {
        deadline: Instant::now() + PROPOSE_DEADLINE,
        machine: Some(GRANT_MACHINE),
        broker,
    }
}

fn policy_setup_rows(rig: &Rig) -> i64 {
    rig.with_raw_conn(|conn| {
        conn.query_row(
            "SELECT (SELECT COUNT(*) FROM credentials WHERE credential_id LIKE 'signing:policy-root:%'
                       OR credential_id LIKE 'signing:gh-manifest-root:%')
                  + (SELECT COUNT(*) FROM gh_manifests) + (SELECT COUNT(*) FROM gh_manifest_proposals)
                  + (SELECT COUNT(*) FROM agent_policies) + (SELECT COUNT(*) FROM agent_policy_migration)
                  + (SELECT COUNT(*) FROM settings
                     WHERE name IN ('manifest.one_tap', 'policy_root_credential'))",
            [],
            |row| row.get(0),
        )
    })
    .unwrap()
}

async fn plexus_reads(rig: &Rig, method: &str) -> Value {
    let caller = crate::federation::ingress::ScopedCaller::hand_only(Some(plexus()));
    let caller = crate::federation::RouteCaller::Principal(caller);
    serde_json::from_slice(&wire(rig, caller, method, json!({})).await.1).unwrap()
}

/// From an empty directory over a real start of the vault to a card that waits for the
/// person, with no signing command, root key, list or stored setting on the way.
#[tokio::test]
async fn a_proposal_on_a_new_computer_reaches_the_card_after_one_start() {
    use crate::tests::federation_fixture_support::{self as support, Reply, SharedCallosumStandIn};

    let home = crate::new_vault_mode::tests::Home::new();
    home.start_once_without_a_root().await;
    let store = Arc::new(home.open().await);
    create_app(&store);
    record_fonso_and_fleet(&Connection::open(home.path()).unwrap()).unwrap();

    let root = support::temp_root("new-computer-proposal");
    let stand = SharedCallosumStandIn::start(&root).await;
    stand.set_catalog_modules(vec![
        json!({"module_id":"cingulate", "capabilities":{"provides":["grant-payload-v2/v1"]}}),
    ]);
    stand.answer(
        support::TARGET_MODULE,
        "consent.request",
        Reply::Ok(json!({"elicitation_id":"grant-card-1"})),
    );
    let outbound =
        OutboundClient::for_daemon(stand.connection_file(), "claustrum", Some("access-nonce"));
    let (phone, _) = crate::recovery_passkey_phone::tests::fixture();
    let previous_clock = crate::secret_phone::APPROVAL_TEST_CLOCK_MS.replace(Some(NOW));
    let Ok(p) = preflight(&store, Some(&plexus()), &params()) else {
        panic!("a new vault needs no policy setup");
    };
    let filed = reply(
        checked_proposal(
            Arc::clone(&store),
            p,
            &IdentityStub::good(),
            Ok(&HttpStub::good()),
            grants_target(Some((&outbound, &phone))),
            || NOW,
            None,
        )
        .await,
    );
    crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(previous_clock);
    assert_eq!(
        (&filed["status"], &filed["card_id"]),
        (&json!("pending"), &json!("grant-card-1")),
        "{filed}"
    );
}

#[tokio::test]
async fn manifest_propose_grants_mode_goes_from_proposal_to_plan_without_policy_setup() {
    use crate::tests::federation_fixture_support::{self as support, Reply, SharedCallosumStandIn};
    use credentials_core::store::{
        AuthorizationMode, GrantOperation, MigrationCardAnswer, PolicyTokenRequest, SelectorKind,
    };

    let rig = rig("all policy setup");
    seed_bot_holder(&rig);
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    assert_eq!(policy_setup_rows(&rig), 0);
    let nothing =
        json!({"version":null,"policy_sha256":null,"manifest_version":null,"policy_text":null});
    assert_eq!(
        plexus_reads(&rig, "policy.active").await,
        json!({"result": nothing})
    );

    let root = support::temp_root("grants-without-policy-setup");
    let stand = SharedCallosumStandIn::start(&root).await;
    stand.set_catalog_modules(vec![
        json!({"module_id":"cingulate", "capabilities":{"provides":["grant-payload-v2/v1"]}}),
    ]);
    stand.answer(
        support::TARGET_MODULE,
        "consent.request",
        Reply::Ok(json!({"elicitation_id":"grant-card-1"})),
    );
    let outbound =
        OutboundClient::for_daemon(stand.connection_file(), "claustrum", Some("access-nonce"));
    let (phone, _) = crate::recovery_passkey_phone::tests::fixture();
    let propose = || async {
        let Ok(p) = preflight(&rig.store, Some(&plexus()), &params()) else {
            panic!("grants mode needs no policy setup");
        };
        reply(
            checked_proposal(
                Arc::clone(&rig.store),
                p,
                &IdentityStub::good(),
                Ok(&HttpStub::good()),
                grants_target(Some((&outbound, &phone))),
                || NOW,
                None,
            )
            .await,
        )
    };

    let previous_clock = crate::secret_phone::APPROVAL_TEST_CLOCK_MS.replace(Some(NOW));
    let filed = propose().await;
    let id = filed["grant_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{filed}"));
    assert_eq!(
        (&filed["status"], &filed["card_id"]),
        (&json!("pending"), &json!("grant-card-1"))
    );
    assert_eq!(propose().await, filed, "a repeat reuses the open card");
    crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(previous_clock);

    rig.store
        .apply_consent_answers_page(
            0,
            1,
            true,
            &[],
            &[MigrationCardAnswer::Answered {
                card_id: "grant-card-1",
                grant_id: Some(id),
                declined: false,
            }],
            || NOW,
        )
        .unwrap();
    let (record, payload): (Vec<u8>, Vec<u8>) = rig
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT record_bytes, payload_bytes FROM bot_grant_proposals WHERE grant_id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
        .unwrap();
    deliver_approved(&rig.store, &record, &payload).await;
    assert_eq!(propose().await, json!({"status":"already_bound"}));

    let app = "github_app:plex-alfonso";
    let repo = REPO.to_ascii_lowercase();
    let active = plexus_reads(&rig, "bot_grants.active").await;
    assert_eq!(active["result"]["mode"], "grants");
    assert_eq!(
        active["result"]["bindings"],
        json!([{"service":"github", "agent":AGENT, "identity":app, "resources":[repo]}])
    );
    let permission = format!("fleet:agent:{AGENT}|bot:github_app:4617236|repository:github:{repo}");
    let listed = rig.store.secret_permissions_list(None, NOW).unwrap();
    assert!(
        listed["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == permission),
        "{listed}"
    );

    rig.store
        .create_read_grant_audited(
            "reserved",
            "plexus",
            SelectorKind::Exact,
            app,
            GrantOperation::PolicyToken,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let vocabulary: Value = serde_json::from_slice(include_bytes!(
        "../../../test-vectors/github-vocabulary-v1/github-vocabulary.json"
    ))
    .unwrap();
    let comment = vocabulary["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|action| action["id"] == "comment")
        .unwrap();
    let request: PolicyTokenRequest = serde_json::from_value(json!({
        "identity":app, "service":"github", "kind":"add_issue_comment", "resource":repo,
        "action":"comment", "action_digest":comment["definition_digest"],
    }))
    .unwrap();
    let plan = || {
        rig.store
            .prepare_policy_token("plexus", Some(&request), || NOW)
    };
    let (issued, mode) = plan().unwrap_or_else(|failure| panic!("{failure:?}"));
    assert_eq!(mode, AuthorizationMode::Grants);
    assert_eq!(issued.repositories, [repo.as_str()]);
    assert!(!issued.permissions.is_empty());

    let revoked = rig
        .store
        .secret_permissions_revoke_on_machine(&permission, "test", NOW, Some(GRANT_MACHINE))
        .unwrap();
    assert_eq!(revoked["outcome"], "revoked");
    assert!(plan().is_err());
    assert_eq!(policy_setup_rows(&rig), 0, "nothing was set up on the way");
}

#[tokio::test]
async fn manifest_propose_write_transaction_decides_after_the_mode_changes() {
    use crate::tests::federation_fixture_support::wait_for_signal;

    const NO_ONE_TAP: &str = "DELETE FROM settings WHERE name = 'manifest.one_tap';";
    const NO_ROOT: &str = "DELETE FROM settings WHERE name = 'policy_root_credential';
         DELETE FROM credentials WHERE credential_id = 'signing:gh-manifest-root:1';";
    let pending = json!("pending");
    for (from, to, removed, before_preparation, expected) in [
        (
            "policy",
            "grants",
            [NO_ONE_TAP, NO_ROOT].as_slice(),
            false,
            None,
        ),
        ("policy", "grants", &[NO_ONE_TAP, NO_ROOT], true, None),
        (
            "grants",
            "policy",
            &[NO_ONE_TAP, NO_ROOT],
            false,
            Some(("one_tap_disabled", "transient")),
        ),
        (
            "grants",
            "policy",
            &[NO_ROOT],
            false,
            Some(("manifest_setup_incomplete", "permanent")),
        ),
        (
            "grants",
            "policy",
            &[],
            false,
            Some(("store_error", "transient")),
        ),
    ] {
        let rig = rig("");
        seed_bot_holder(&rig);
        rig.store.set_authorization_mode_for_test(from).unwrap();
        let change_mode = || {
            rig.with_raw_conn(|conn| conn.execute_batch(&removed.concat()))
                .unwrap();
            rig.store.set_authorization_mode_for_test(to).unwrap();
        };
        let Ok(p) = preflight(&rig.store, Some(&plexus()), &params()) else {
            panic!("the early check must pass in {from} mode");
        };
        if before_preparation {
            change_mode();
        }
        let (started, writer_started) = tokio::sync::oneshot::channel();
        let (release_writer, release) = std::sync::mpsc::channel();
        let store = Arc::clone(&rig.store);
        let job = tokio::spawn(async move {
            checked_proposal(
                store,
                p,
                &IdentityStub::good(),
                Ok(&HttpStub::good()),
                grants_target(None),
                || NOW,
                Some(WriterGate { started, release }),
            )
            .await
        });
        wait_for_signal(writer_started).await.unwrap();
        if !before_preparation {
            change_mode();
        }
        let before = snapshot(&rig);
        release_writer.send(()).unwrap();
        let answer = reply(job.await.unwrap());
        let proposals: i64 = rig
            .with_raw_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM bot_grant_proposals", [], |row| {
                    row.get(0)
                })
            })
            .unwrap();
        match expected {
            None => {
                assert_eq!(answer["status"], pending, "{from} to {to}: {answer}");
                assert_eq!(proposals, 1);
            }
            Some((code, class)) => {
                assert_eq!(answer, json!({"error":{"code":code,"class":class}}));
                assert_eq!(proposals, 0);
            }
        }
        assert_eq!(snapshot(&rig), before);
    }
}

#[tokio::test]
async fn manifest_propose_grants_mode_refuses_an_unnamed_fleet_as_transient() {
    let rig = rig("all policy setup");
    seed_bot_holder(&rig);
    rig.with_raw_conn(|conn| conn.execute("DELETE FROM settings WHERE name = 'fleet.current'", []))
        .unwrap();
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    assert_refusal(
        propose(&rig, &IdentityStub::good(), &HttpStub::good()).await,
        "fleet_unnamed",
        "transient",
    );
}

/// No GitHub account has a dot in its name, so the grant library has no reason to accept
/// this one in a later version.
#[tokio::test]
async fn manifest_propose_grants_mode_refuses_a_repository_that_cards_cannot_name() {
    let repo = "octo.owner/new-repo";
    let rig = rig("all policy setup");
    seed_bot_holder(&rig);
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    let mut request = params();
    request["repo"] = json!(repo);
    let http = HttpStub::new(vec![
        (200, INSTALLATIONS.to_vec()),
        (201, TOKENS.to_vec()),
        (200, page(1, &[repo])),
    ]);
    let answer = checked_proposal(
        Arc::clone(&rig.store),
        preflight(&rig.store, Some(&plexus()), &request)
            .ok()
            .unwrap(),
        &IdentityStub::good(),
        Ok(&http),
        ProposalTarget {
            deadline: Instant::now() + PROPOSE_DEADLINE,
            machine: Some(GRANT_MACHINE),
            broker: None,
        },
        || NOW,
        None,
    )
    .await;
    assert_refusal(answer, "repository_unsupported", "permanent");
}

#[tokio::test]
async fn manifest_propose_grant_card_retries_only_on_resubmission_with_same_bytes() {
    use crate::tests::federation_fixture_support::{
        self as support, Ledger, Reply, SharedCallosumStandIn,
    };

    let rig = rig("");
    seed_bot_holder(&rig);
    rig.store.set_authorization_mode_for_test("grants").unwrap();
    let before = snapshot(&rig);
    let root = support::temp_root("manifest-grant-proposal");
    let stand = SharedCallosumStandIn::start(&root).await;
    let outbound =
        OutboundClient::for_daemon(stand.connection_file(), "claustrum", Some("access-nonce"));
    let (phone, _) = crate::recovery_passkey_phone::tests::fixture();
    let propose = || async {
        let p = preflight(&rig.store, Some(&plexus()), &params())
            .ok()
            .unwrap();
        reply(
            checked_proposal(
                Arc::clone(&rig.store),
                p,
                &IdentityStub::good(),
                Ok(&HttpStub::good()),
                ProposalTarget {
                    deadline: Instant::now() + PROPOSE_DEADLINE,
                    machine: Some(GRANT_MACHINE),
                    broker: Some((&outbound, &phone)),
                },
                || NOW,
                None,
            )
            .await,
        )
    };
    let requests = || {
        stand
            .ledger()
            .into_iter()
            .filter_map(|event| match event {
                Ledger::Request {
                    target,
                    method,
                    params,
                } if method == "consent.request" => {
                    assert_eq!(target, "cingulate");
                    Some(params)
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };

    let previous_clock = crate::secret_phone::APPROVAL_TEST_CLOCK_MS.replace(Some(NOW));
    let first = propose().await;
    let id = first["grant_id"].as_str().unwrap();
    let proposal_id = first["proposal_id"].as_str().unwrap();
    assert_eq!(
        first,
        json!({"status":"pending", "proposal_id":proposal_id, "grant_id":id, "card_id":null})
    );
    assert!(requests().is_empty());
    let pin_reply = |tag, mut response: Value| {
        response["proposal_id"] = json!("0".repeat(26));
        response["grant_id"] = json!("0".repeat(32));
        switch_samples::pin(tag, &crate::wrap_result(response));
    };
    pin_reply("proposal-pending", first.clone());
    stand.set_catalog_modules(vec![
        json!({"module_id":"cingulate", "capabilities":{"provides":["grant-payload-v2/v1"]}}),
    ]);
    stand.answer(
        support::TARGET_MODULE,
        "consent.request",
        Reply::Ok(json!({})),
    );
    assert_eq!(
        propose().await,
        first,
        "a lost filing result must stay retryable"
    );
    let filed = requests()
        .pop()
        .expect("advertised broker must receive the grant card");
    assert_eq!(
        filed,
        json!({"kind":"grant", "dedup_key":id, "grant":filed["grant"]})
    );
    let raw = URL_SAFE_NO_PAD
        .decode(filed["grant"]["record_b64url"].as_str().unwrap())
        .unwrap();
    let payload: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(filed["grant"]["payload_b64url"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        credentials_core::store::grant_card_record_id(&raw).as_deref(),
        Some(id)
    );
    assert_eq!(payload["rows"][0]["groups"].as_array().unwrap().len(), 3);

    stand.answer(
        support::TARGET_MODULE,
        "consent.answers",
        Reply::Ok(json!({"cursor":0, "records":[]})),
    );
    stand.answer(
        support::TARGET_MODULE,
        "consent.ack",
        Reply::Ok(json!({"ok":true})),
    );
    stand.answer(
        support::TARGET_MODULE,
        "consent.request",
        Reply::Ok(json!({"elicitation_id":"grant-card-1"})),
    );
    let expected = json!({"status":"pending", "proposal_id":proposal_id, "grant_id":id, "card_id":"grant-card-1"});
    let response = propose().await;
    assert_eq!(response, expected);
    pin_reply("proposal-filed", response);
    assert_eq!(propose().await, expected);
    assert_eq!(requests(), [filed.clone(), filed.clone()]);
    crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(previous_clock);
    assert_eq!(snapshot(&rig), before);

    // Replace the random grant id and recompute the digest that depends on it;
    // keep the producer's encoding and all other request members as served.
    let fixture_id = "0".repeat(32);
    let old_payload = URL_SAFE_NO_PAD
        .decode(filed["grant"]["payload_b64url"].as_str().unwrap())
        .unwrap();
    let scrubbed_payload = String::from_utf8(old_payload.clone())
        .unwrap()
        .replace(id, &fixture_id);
    let old_digest = credentials_core::agent_policy::policy_sha256(&old_payload);
    let new_digest = credentials_core::agent_policy::policy_sha256(scrubbed_payload.as_bytes());
    let scrubbed_record = String::from_utf8(raw)
        .unwrap()
        .replace(id, &fixture_id)
        .replace(&old_digest, &new_digest);
    let mut sample = filed;
    sample["dedup_key"] = json!(fixture_id);
    sample["grant"]["payload_b64url"] = json!(URL_SAFE_NO_PAD.encode(scrubbed_payload));
    sample["grant"]["record_b64url"] = json!(URL_SAFE_NO_PAD.encode(scrubbed_record));
    switch_samples::pin("proposal-consent-request", &sample);

    let record = URL_SAFE_NO_PAD
        .decode(requests()[0]["grant"]["record_b64url"].as_str().unwrap())
        .unwrap();
    deliver_approved(&rig.store, &record, &old_payload).await;
    let response = propose().await;
    assert_eq!(response, json!({"status":"already_bound"}));
    switch_samples::pin("proposal-already-bound", &crate::wrap_result(response));
}

#[test]
fn manifest_propose_grants_mode_pins_error_projection() {
    for (error, code) in [
        (GhManifestProposalError::HolderNotBound, "holder_not_bound"),
        (
            GhManifestProposalError::BoundToOtherAgent,
            "bound_to_other_agent",
        ),
        (
            GhManifestProposalError::RepositoryPendingOtherAgent,
            "repository_pending_other_agent",
        ),
    ] {
        let response = crate::wrap_result(reply(store_refusal(error)));
        assert_eq!(
            response,
            json!({"result":{"error":{"code":code,"class":"permanent"}}})
        );
        switch_samples::pin(&format!("proposal-refused-{code}"), &response);
    }
}

async fn wire(
    rig: &Rig,
    caller: crate::federation::RouteCaller,
    method: &str,
    p: Value,
) -> (subc_protocol::FrameType, Vec<u8>) {
    use credentials_core::{
        engine::RefreshEngine,
        key::{MasterKey, MASTER_KEY_LEN},
    };
    use subc_protocol::{Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};
    let key = MasterKey::from_bytes([201; MASTER_KEY_LEN]);
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(&rig.store),
        vec![],
        Arc::new(crate::test_support::NoHttp),
    ));
    let admin = Arc::new(crate::admin_surface::AdminSurface::new(
        engine,
        credentials_core::admin_auth::AdminMacKey::derive(&key),
        [0; 32],
        key.key_id(),
    ));
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        1,
        1,
        1,
        serde_json::to_vec(&json!({"method":method,"params":p})).unwrap(),
    )
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    crate::dispatch_route_request(frame, &tx, &rig.surface, &admin, caller, None)
        .await
        .unwrap();
    let frame = rx.recv().await.unwrap();
    (frame.header.ty, frame.body)
}

#[tokio::test]
async fn manifest_propose_dispatch_pins_uniform_principals_and_transport_shape_errors() {
    use crate::federation::RouteCaller;
    use subc_protocol::FrameType;
    let rig = rig("");
    let before = snapshot(&rig);
    let unknown = wire(
        &rig,
        RouteCaller::Principal(crate::federation::ingress::ScopedCaller::hand_only(None)),
        "credential.get",
        json!({"handle":"unknown"}),
    )
    .await;
    assert_eq!(unknown.0, FrameType::Response);
    for caller in [
        RouteCaller::Principal(crate::federation::ingress::ScopedCaller::hand_only(None)),
        RouteCaller::Principal(crate::federation::ingress::ScopedCaller::hand_only(Some(
            Principal::Reserved {
                module_id: "aft".into(),
            },
        ))),
        RouteCaller::Refused,
        RouteCaller::Phone("a".repeat(64).into()),
    ] {
        assert_eq!(
            wire(&rig, caller, OP_PROPOSE_BINDING, json!({"bad":"shape"})).await,
            unknown
        );
    }
    let (kind, body) = wire(
        &rig,
        RouteCaller::Principal(crate::federation::ingress::ScopedCaller::hand_only(Some(
            plexus(),
        ))),
        OP_PROPOSE_BINDING,
        json!({"agent_id":"bad/id"}),
    )
    .await;
    assert_eq!(kind, FrameType::Error);
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["code"], "invalid_params");
    assert!(body.get("class").is_none());
    let (kind, body) = wire(
        &rig,
        RouteCaller::Principal(crate::federation::ingress::ScopedCaller::hand_only(Some(
            plexus(),
        ))),
        OP_PROPOSE_BINDING,
        params(),
    )
    .await;
    assert_eq!(kind, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"result":{"error":{"code":"identity_unavailable","class":"transient"}}})
    );
    assert_eq!(snapshot(&rig), before);
}
