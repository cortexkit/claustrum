//! Engine conformance tests: single-flight, refresh-on-read, the reconciliation
//! decision table, ADD-1 (admin clears intent), and the lease-handover convergence
//! property (a fenced commit leaves the same durable state as a kill-9, and
//! reconciliation leaves both to the next read with the staged token never
//! visible). The REAL kill-9 SIGKILL harness lives in a separate, feature-gated
//! integration test; this file proves the logic deterministically in-process.

#[path = "engine_early_renewal_tests.rs"]
mod early_renewal_tests;
#[path = "refresh_adapters/meta/engine_tests.rs"]
mod meta_tests;
#[path = "engine_rate_limit_tests.rs"]
mod rate_limit_tests;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::audit::{AuditCtx, AuditOp};
use crate::engine::{
    EngineError, ReauthReason, Reconciliation, RefreshEngine, REPORT_REFRESH_COOLDOWN_MS,
};
use crate::key::{MasterKey, MASTER_KEY_LEN};
use crate::oauth::OAuthCredential;
use crate::record::VaultRecord;
use crate::refresh_adapters::{
    HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens, ValidityOutcome,
};
use crate::store::{AuthObservation, EncryptedStore, StoreOpError};
use crate::test_support::log_capture::{CapturedLogs, LogLine};
use crate::test_support::TestTempDir;
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};

/// A stub adapter that counts refresh calls and returns a fixed rotated token, with
/// a configurable non-mutating check outcome.
pub(super) struct StubAdapter {
    name: String,
    calls: Arc<AtomicUsize>,
    check: Option<Result<ValidityOutcome, ()>>,
    fail: Option<&'static str>,
    access_token: &'static str,
    /// When set, every refresh waits here until the barrier's full party has
    /// arrived. Turns "did these overlap?" from a timing question into a
    /// structural one: if the engine serialises refreshes across credentials, the
    /// first arrival waits for a second that cannot start, and the test hangs
    /// rather than passing slowly.
    rendezvous: Option<Arc<tokio::sync::Barrier>>,
    paused: Option<ProviderGate>,
}

#[derive(Clone, Default)]
struct ProviderGate {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl StubAdapter {
    pub(super) fn new(name: &str) -> Self {
        StubAdapter {
            name: name.to_string(),
            calls: Arc::new(AtomicUsize::new(0)),
            check: None,
            fail: None,
            access_token: "refreshed-access",
            rendezvous: None,
            paused: None,
        }
    }
}

#[async_trait]
impl RefreshAdapter for StubAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    async fn refresh(
        &self,
        _cred: &OAuthCredential,
        _http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        // A tiny await point so concurrent callers actually contend on the lock.
        tokio::task::yield_now().await;
        if let Some(barrier) = self.rendezvous.as_ref() {
            barrier.wait().await;
        }
        if let Some(gate) = self.paused.as_ref() {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        if let Some(reason) = self.fail {
            return match reason {
                "invalid_grant" => Err(RefreshError::InvalidGrant("dead".into())),
                "decode" => Err(RefreshError::Decode("bad reply".into())),
                _ => Err(RefreshError::Transport("boom".into())),
            };
        }
        Ok(RefreshedTokens {
            access_token: self.access_token.to_string().into(),
            refresh_token: "rotated-refresh".to_string().into(),
            expires_at_ms: Some(now_ms() + 3_600_000),
            github_app_permissions: None,
            scope: Default::default(),
        })
    }

    async fn non_mutating_check(
        &self,
        _cred: &OAuthCredential,
        _http: &dyn HttpTransport,
    ) -> Option<Result<ValidityOutcome, RefreshError>> {
        self.check
            .map(|r| r.map_err(|_| RefreshError::Transport("probe failed".into())))
    }
}

/// A no-op transport (the stub adapter ignores it).
struct NoHttp;
#[async_trait]
impl HttpTransport for NoHttp {
    async fn post(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _content_type: &str,
        _body: Vec<u8>,
    ) -> Result<crate::refresh_adapters::HttpResponse, RefreshError> {
        Err(RefreshError::Transport("no http in this test".into()))
    }

    async fn get(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
    ) -> Result<crate::refresh_adapters::HttpResponse, RefreshError> {
        Err(RefreshError::Transport("no http in this test".into()))
    }
}

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(super) fn tmp_descriptor() -> (TestTempDir, StorageDescriptor) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let root = TestTempDir::new(format!(
        "ck-cred-engine-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let db = root.join("store.db");
    let descriptor = StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db.to_string_lossy().into_owned(),
        },
    };
    (root, descriptor)
}

pub(super) fn open_store(descriptor: &StorageDescriptor, seed: u8) -> EncryptedStore {
    let store = crate::test_support::open_ready_sqlite(descriptor).expect("open");
    EncryptedStore::migrate(&store).expect("migrate");
    EncryptedStore::open(store, MasterKey::from_bytes([seed; MASTER_KEY_LEN])).expect("open vault")
}

fn stale_oauth_record() -> VaultRecord {
    VaultRecord::new_oauth(
        "opencode",
        "stub",
        OAuthCredential {
            access_token: "old-access".to_string().into(),
            refresh_token: "old-refresh".to_string().into(),
            // Already expired so a get() triggers a refresh.
            expires_at_ms: Some(0),
            token_url: "https://t.test/token".into(),
            client_id: Some("c".into()),
            client_secret: None,
            service_resource: None,
            scopes: vec![],
        },
        b"old-access".to_vec(),
    )
}

/// A refresh-only login artifact: an OAuth record imported with an EMPTY access
/// token and NO recorded expiry (the antigravity case — the account file stores only
/// the refresh token and lets the client mint the access token on first use).
fn refresh_only_oauth_record() -> VaultRecord {
    VaultRecord::new_oauth(
        "antigravity",
        "stub",
        OAuthCredential {
            access_token: String::new().into(),
            refresh_token: "live-refresh".to_string().into(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            service_resource: None,
            scopes: vec![],
        },
        Vec::new(),
    )
}

pub(super) fn engine(
    store: EncryptedStore,
    adapter: StubAdapter,
) -> (RefreshEngine, Arc<AtomicUsize>) {
    let calls = adapter.calls.clone();
    let eng = RefreshEngine::new(Arc::new(store), vec![Arc::new(adapter)], Arc::new(NoHttp));
    (eng, calls)
}

/// A cooldown clock that always stands a full report cooldown after real time, so
/// any record written before the read is already outside the window. For tests
/// about what a stale report does once the cooldown is no longer in the way.
fn clock_past_report_cooldown() -> Arc<dyn Fn() -> i64 + Send + Sync> {
    Arc::new(|| now_ms() + REPORT_REFRESH_COOLDOWN_MS)
}

/// A cooldown clock the test sets to exact instants.
pub(super) fn pinned_clock(at: &Arc<AtomicI64>) -> Arc<dyn Fn() -> i64 + Send + Sync> {
    let at = at.clone();
    Arc::new(move || at.load(Ordering::SeqCst))
}

/// The consumer report `credential.report_auth_failure` applies for `version`.
pub(super) fn report_stale(store: &EncryptedStore, id: &str, version: u64) {
    store
        .mark_stale_if_version_reported(
            id,
            version,
            AuditCtx::vault(AuditOp::ReportAuthFailure),
            AuthObservation {
                kind: "consumer_report_stale",
                provider_status: Some(401),
                detail: None,
                reporter_source: None,
                principal: None,
            },
        )
        .expect("report against the current version");
}

/// When the store wrote the credential's current version.
pub(super) fn written_at(store: &EncryptedStore, id: &str) -> i64 {
    store
        .get_with_stale_pending(id)
        .expect("read")
        .1
        .record_written_at_ms
}

fn deferral_rows(store: &EncryptedStore, id: &str) -> Vec<crate::store::AuthEvent> {
    store
        .recent_auth_events(1_000)
        .expect("events")
        .into_iter()
        .filter(|event| event.credential_id == id && event.kind == "stale_refresh_deferred")
        .collect()
}

/// An OAuth record whose token is good for another hour, so only a stale report can
/// make a read refresh it.
pub(super) fn unexpired_oauth_record() -> VaultRecord {
    let mut record = stale_oauth_record();
    record.oauth.as_mut().expect("oauth").expires_at_ms = Some(now_ms() + 3_600_000);
    record
}

/// A GitHub App fixture that returns queued grants so each forced read is one distinct
/// mint. It exercises the engine-to-store observation path rather than testing the
/// metadata helper in isolation.
struct GithubPermissionsAdapter {
    grants: Mutex<VecDeque<BTreeMap<String, String>>>,
}

impl GithubPermissionsAdapter {
    fn new(grants: Vec<BTreeMap<String, String>>) -> Self {
        Self {
            grants: Mutex::new(grants.into()),
        }
    }
}

#[async_trait]
impl RefreshAdapter for GithubPermissionsAdapter {
    fn name(&self) -> &str {
        crate::refresh_adapters::github_app::ADAPTER_NAME
    }

    async fn refresh(
        &self,
        cred: &OAuthCredential,
        _http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        let grant = self
            .grants
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
            .expect("test configured one GitHub grant for each expected mint");
        Ok(RefreshedTokens {
            access_token: "github-app-access".to_string().into(),
            refresh_token: cred.refresh_token.clone(),
            expires_at_ms: Some(now_ms() + 3_600_000),
            github_app_permissions: Some(grant),
            scope: Default::default(),
        })
    }
}

fn permission_map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(scope, level)| ((*scope).to_string(), (*level).to_string()))
        .collect()
}

fn github_app_record() -> VaultRecord {
    let mut record = stale_oauth_record();
    record.refresh_adapter = Some(crate::refresh_adapters::github_app::ADAPTER_NAME.into());
    record
}

#[tokio::test]
async fn imported_github_app_without_client_id_latches_needs_reauth() {
    use crate::refresh_adapters::fixture::FixtureTransport;
    use crate::refresh_adapters::github_app::{GithubAppAdapter, ADAPTER_NAME};

    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 97);
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "CREATE TEMP TABLE opened_refreshes (credential_id TEXT);
                 CREATE TEMP TRIGGER count_refreshes AFTER INSERT ON main.refresh_intent
                 BEGIN INSERT INTO opened_refreshes VALUES (NEW.credential_id); END;",
            )
        })
        .unwrap();
    let http = Arc::new(FixtureTransport::ok(200, Vec::new()));
    let engine = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(GithubAppAdapter::new())],
        http.clone(),
    );
    for (id, client_id) in [
        ("github_app:missing-app", None),
        ("github_app:empty-app", Some(String::new())),
    ] {
        let mut oauth = OAuthCredential::import(
            "pi",
            br#"{"access":"old-access","refresh":"imported-refresh","expires":0}"#,
        )
        .unwrap();
        assert_eq!(oauth.client_id, None);
        oauth.client_id = client_id;
        let record = VaultRecord::new_oauth("pi", ADAPTER_NAME, oauth, b"old-access".to_vec());
        engine.store().create(id, &record).unwrap();

        let error = engine.get(id, None, false).await.unwrap_err();
        assert!(
            matches!(
                error,
                EngineError::RefreshFailed(RefreshError::InvalidGrant(_))
            ),
            "a missing App client ID is not recoverable by retry: {error:?}"
        );
        assert!(matches!(
            engine.get(id, None, false).await,
            Err(EngineError::Store(StoreOpError::NeedsReauth))
        ));
        assert!(engine.store().read_intent(id).unwrap().is_none());
        let opened: i64 = engine
            .store()
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM opened_refreshes WHERE credential_id = ?1",
                    [id],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert_eq!(
            opened, 1,
            "only the first read should open a refresh intent"
        );
    }
    assert!(http.requests().is_empty());
}

#[tokio::test]
async fn github_app_engine_passes_record_id_and_latches_slug_mismatch() {
    use crate::refresh_adapters::fixture::FixtureTransport;
    use crate::refresh_adapters::github_app::GithubAppAdapter;

    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 97);
    let mut record = github_app_record();
    let oauth = record.oauth.as_mut().unwrap();
    oauth.refresh_token = include_str!("../tests/fixtures/github_app/test_private_key.pem")
        .to_owned()
        .into();
    oauth.client_id = Some("Iv23lilSfNz1vScb8un3".into());
    store.create("github_app:wrong", &record).unwrap();
    let http = Arc::new(FixtureTransport::ok(
        200,
        include_bytes!("../tests/fixtures/github_app/installations.json").to_vec(),
    ));
    let engine = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(GithubAppAdapter::new())],
        http.clone(),
    );
    let error = engine
        .get("github_app:wrong", None, false)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        crate::engine::EngineError::RefreshFailed(RefreshError::InvalidGrant(_))
    ));
    assert!(matches!(
        engine.store().get("github_app:wrong"),
        Err(StoreOpError::NeedsReauth)
    ));
    assert!(engine
        .store()
        .read_intent("github_app:wrong")
        .unwrap()
        .is_none());
    assert_eq!(http.requests().len(), 1);
}

fn github_permissions_engine(
    store: EncryptedStore,
    grants: Vec<BTreeMap<String, String>>,
) -> RefreshEngine {
    RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(GithubPermissionsAdapter::new(grants))],
        Arc::new(NoHttp),
    )
}

const GITHUB_APP_LISTING_ID: &str = "github_app:plex-alfonso";
const GITHUB_APP_INSTALLATIONS: &[u8] =
    include_bytes!("../tests/fixtures/github_app/installations.json");

fn github_app_listing_record() -> VaultRecord {
    let mut record = github_app_record();
    let oauth = record.oauth.as_mut().unwrap();
    oauth.refresh_token = include_str!("../tests/fixtures/github_app/test_private_key.pem")
        .to_owned()
        .into();
    oauth.client_id = Some("Iv23lilSfNz1vScb8un3".into());
    record
}

fn github_app_listing_pair(store: &EncryptedStore) -> (Option<String>, Option<String>) {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT github_app_id, github_app_slug FROM credentials WHERE credential_id = ?1",
                [GITHUB_APP_LISTING_ID],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
        .unwrap()
}

fn github_app_listing_token_response(token: &str) -> crate::refresh_adapters::HttpResponse {
    let mut body: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../tests/fixtures/github_app/access_tokens.json"
    ))
    .unwrap();
    body["token"] = serde_json::json!(token);
    crate::refresh_adapters::HttpResponse {
        status: 201,
        body: serde_json::to_vec(&body).unwrap(),
    }
}

#[tokio::test]
async fn github_app_refresh_keeps_the_pair_on_unusable_metadata_and_admin_writes_clear_it() {
    use crate::refresh_adapters::fixture::FixtureTransport;
    use crate::refresh_adapters::{github_app::GithubAppAdapter, HttpResponse};
    use serde_json::json;

    let (_root, descriptor) = tmp_descriptor();
    let store = Arc::new(open_store(&descriptor, 97));
    let id = GITHUB_APP_LISTING_ID;
    let record = github_app_listing_record();
    store.create(id, &record).unwrap();
    assert_eq!(github_app_listing_pair(&store), (None, None));

    let recorded: serde_json::Value = serde_json::from_slice(GITHUB_APP_INSTALLATIONS).unwrap();
    let expected = (Some("4617236".into()), Some("plex-alfonso".into()));
    let variants = [
        Some(json!(4617236)),
        None,
        Some(json!({"id": 1})),
        Some(json!("01")),
        Some(json!(0)),
        Some(json!(4617236)),
    ];
    let mut responses = Vec::new();
    for (index, app_id) in variants.into_iter().enumerate() {
        let mut installations = recorded.clone();
        if let Some(app_id) = app_id {
            installations[0]["app_id"] = app_id;
        } else {
            installations[0].as_object_mut().unwrap().remove("app_id");
        }
        responses.push(Ok(HttpResponse {
            status: 200,
            body: serde_json::to_vec(&installations).unwrap(),
        }));
        responses.push(Ok(github_app_listing_token_response(&format!(
            "test-refresh-{index}"
        ))));
    }
    let invalid = serde_json::to_string(&recorded)
        .unwrap()
        .replace("\"app_id\":4617236", "\"app_id\":04617236");
    responses.push(Ok(HttpResponse {
        status: 200,
        body: invalid.into_bytes(),
    }));
    let http = Arc::new(FixtureTransport::new(responses));
    let engine = RefreshEngine::new(
        store.clone(),
        vec![Arc::new(GithubAppAdapter::new())],
        http.clone(),
    );

    for index in 0..5 {
        let refreshed = engine.get(id, None, true).await.unwrap();
        assert_eq!(refreshed.record_version, index + 2);
        assert!(refreshed.payload.expose() == format!("test-refresh-{index}").as_bytes());
        assert_eq!(github_app_listing_pair(&store), expected);
    }

    store
        .overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite))
        .unwrap();
    assert_eq!(github_app_listing_pair(&store), (None, None));
    assert_eq!(engine.get(id, None, true).await.unwrap().record_version, 8);
    assert_eq!(github_app_listing_pair(&store), expected);
    assert!(matches!(
        engine.get(id, None, true).await,
        Err(EngineError::RefreshFailed(RefreshError::Decode(_)))
    ));
    assert_eq!(
        http.requests().len(),
        13,
        "invalid JSON must not reach token exchange"
    );
    assert_eq!(store.get(id).unwrap().record_version, 8);
    assert_eq!(github_app_listing_pair(&store), expected);

    let current = store.get(id).unwrap();
    let expected_payload_hash = crate::store::payload_hash(current.payload.expose());
    store
        .overwrite_cas(id, &record, &expected_payload_hash)
        .unwrap();
    assert_eq!(github_app_listing_pair(&store), (None, None));
}

#[tokio::test]
async fn github_app_refresh_commit_refuses_overwritten_and_recreated_rows() {
    use crate::refresh_adapters::fixture::FixtureTransport;
    use crate::refresh_adapters::{github_app::GithubAppAdapter, HttpResponse};
    use tokio::sync::Notify;

    struct HeldExchange {
        responses: FixtureTransport,
        requested: Notify,
        release: Notify,
    }

    #[async_trait]
    impl HttpTransport for HeldExchange {
        async fn get(
            &self,
            url: &str,
            headers: &[(&str, &str)],
        ) -> Result<HttpResponse, RefreshError> {
            self.responses.get(url, headers).await
        }

        async fn post(
            &self,
            url: &str,
            headers: &[(&str, &str)],
            content_type: &str,
            body: Vec<u8>,
        ) -> Result<HttpResponse, RefreshError> {
            self.requested.notify_one();
            self.release.notified().await;
            self.responses.post(url, headers, content_type, body).await
        }
    }

    for recreate in [false, true] {
        let (_root, descriptor) = tmp_descriptor();
        let store = Arc::new(open_store(&descriptor, 97));
        let id = GITHUB_APP_LISTING_ID;
        let mut record = github_app_listing_record();
        store.create(id, &record).unwrap();
        let incarnation = store.credential_incarnation(id).unwrap();
        let http = Arc::new(HeldExchange {
            responses: FixtureTransport::new(vec![
                Ok(HttpResponse {
                    status: 200,
                    body: GITHUB_APP_INSTALLATIONS.to_vec(),
                }),
                Ok(github_app_listing_token_response(
                    "staged-refresh-test-token",
                )),
            ]),
            requested: Notify::new(),
            release: Notify::new(),
        });
        let engine = RefreshEngine::new(
            store.clone(),
            vec![Arc::new(GithubAppAdapter::new())],
            http.clone(),
        );
        let refresh = engine.get(id, None, true);
        tokio::pin!(refresh);
        tokio::select! {
            _ = &mut refresh => panic!("refresh finished before the held exchange"),
            _ = http.requested.notified() => {}
        }
        assert!(store.read_intent(id).unwrap().is_some());
        record.payload = b"admin-replacement-test-token".to_vec().into();
        record.oauth.as_mut().unwrap().access_token =
            "admin-replacement-test-token".to_owned().into();
        let version = if recreate {
            store
                .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
                .unwrap();
            store.create(id, &record).unwrap();
            assert_ne!(store.credential_incarnation(id).unwrap(), incarnation);
            1
        } else {
            store
                .overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite))
                .unwrap();
            2
        };
        assert!(store.read_intent(id).unwrap().is_none());
        store.open_intent(id, version, &"a".repeat(64)).unwrap();
        let audit_len = store.read_audit(None).unwrap().len();
        http.release.notify_one();
        let result = refresh.await;
        assert!(
            matches!(result, Err(EngineError::Store(StoreOpError::CasMismatch))),
            "recreate={recreate}"
        );
        assert_eq!(store.read_audit(None).unwrap().len(), audit_len);
        let current = store.get(id).unwrap();
        assert_eq!(current.record_version, if recreate { 1 } else { 2 });
        assert!(current.payload.expose() == b"admin-replacement-test-token");
        assert_eq!(github_app_listing_pair(&store), (None, None));
        assert_eq!(
            store.read_intent(id).unwrap().unwrap().old_refresh_hash,
            "a".repeat(64)
        );
    }
}

fn stored_github_permissions(
    store: &EncryptedStore,
    credential_id: &str,
) -> Option<BTreeMap<String, String>> {
    let json: Option<String> = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT last_github_app_permissions FROM credentials WHERE credential_id = ?1",
                [credential_id],
                |row| row.get(0),
            )
        })
        .expect("read plaintext GitHub permission metadata");
    json.map(|json| serde_json::from_str(&json).expect("stored canonical permission map"))
}

/// The initial grant is a baseline, not evidence that authority moved. Emitting an
/// event here would create one false alarm for every existing GitHub App after deploy.
#[tokio::test]
async fn github_app_first_permission_observation_writes_metadata_without_an_event() {
    let (root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 91);
    let initial = permission_map(&[("contents", "read"), ("issues", "write")]);
    store
        .create("github-app", &github_app_record())
        .expect("create GitHub App record");
    let engine = github_permissions_engine(store, vec![initial.clone()]);

    engine
        .get("github-app", None, false)
        .await
        .expect("first GitHub App mint");

    assert_eq!(
        stored_github_permissions(engine.store(), "github-app"),
        Some(initial),
        "the first observation is retained in plaintext metadata"
    );
    assert!(
        engine
            .store()
            .recent_auth_events(10)
            .expect("read diagnostics")
            .is_empty(),
        "the first observation establishes a baseline and must not alarm"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The entries arrive in reverse order on the second mint. Raw JSON-string comparison
/// would make this an hourly event stream; canonical map equality must keep it quiet.
#[tokio::test]
async fn github_app_identical_permission_grants_ignore_response_key_order() {
    let (root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 92);
    let first = permission_map(&[("contents", "read"), ("issues", "write")]);
    let same_grant_shuffled = permission_map(&[("issues", "write"), ("contents", "read")]);
    store
        .create("github-app", &github_app_record())
        .expect("create GitHub App record");
    let engine = github_permissions_engine(store, vec![first, same_grant_shuffled]);

    engine
        .get("github-app", None, false)
        .await
        .expect("first GitHub App mint");
    engine
        .get("github-app", None, true)
        .await
        .expect("second GitHub App mint");

    assert!(
        engine
            .store()
            .recent_auth_events(10)
            .expect("read diagnostics")
            .is_empty(),
        "identical grants must not become a per-mint event log"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn github_app_narrowed_grant_records_the_removed_scope() {
    let (root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 93);
    store
        .create("github-app", &github_app_record())
        .expect("create GitHub App record");
    let engine = github_permissions_engine(
        store,
        vec![
            permission_map(&[("contents", "read"), ("issues", "write")]),
            permission_map(&[("contents", "read")]),
        ],
    );

    engine
        .get("github-app", None, false)
        .await
        .expect("baseline GitHub App mint");
    engine
        .get("github-app", None, true)
        .await
        .expect("narrowed GitHub App mint");

    let events = engine
        .store()
        .recent_auth_events(10)
        .expect("read diagnostics");
    assert_eq!(events.len(), 1, "one actual grant change records one event");
    assert_eq!(events[0].kind, "github_app_permissions_changed");
    assert_eq!(
        events[0].detail.as_deref(),
        Some("added=[]; removed=[issues:write]"),
        "the diagnostic names the scope that disappeared"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn github_app_widened_grant_records_the_added_scope() {
    let (root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 94);
    store
        .create("github-app", &github_app_record())
        .expect("create GitHub App record");
    let engine = github_permissions_engine(
        store,
        vec![
            permission_map(&[("contents", "read")]),
            permission_map(&[("contents", "read"), ("issues", "write")]),
        ],
    );

    engine
        .get("github-app", None, false)
        .await
        .expect("baseline GitHub App mint");
    engine
        .get("github-app", None, true)
        .await
        .expect("widened GitHub App mint");

    let events = engine
        .store()
        .recent_auth_events(10)
        .expect("read diagnostics");
    assert_eq!(events.len(), 1, "one actual grant change records one event");
    assert_eq!(events[0].kind, "github_app_permissions_changed");
    assert_eq!(
        events[0].detail.as_deref(),
        Some("added=[issues:write]; removed=[]"),
        "the diagnostic names the scope that appeared"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn refresh_on_stale_commits_new_tokens_and_bumps_version() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 1);
    store.create("id", &stale_oauth_record()).unwrap();
    let incarnation = store.credential_incarnation("id").unwrap();
    assert_eq!(incarnation.len(), 32);
    let (eng, calls) = engine(store, StubAdapter::new("stub"));

    let got = eng.get("id", None, false).await.expect("get");
    assert_eq!(
        got.payload.expose(),
        b"refreshed-access",
        "new access token served"
    );
    assert_eq!(got.record_version, 2, "version bumped by refresh");
    assert_eq!(got.oauth.unwrap().refresh_token.expose(), "rotated-refresh");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "exactly one upstream call");
    // The intent is cleared post-commit.
    assert!(eng.store().read_intent("id").unwrap().is_none());
    assert_eq!(
        eng.store().credential_incarnation("id").unwrap(),
        incarnation
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The read surface may refuse a TTL demand only when this status says its own demand
/// caused the exchange. A returned record version alone would also change after an admin
/// write or another reader's single-flight leader, neither of which proves this request.
#[tokio::test]
async fn refresh_status_marks_only_an_exchange_triggered_by_min_ttl() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 47);
    let mut record = stale_oauth_record();
    let initial_expiry = now_ms().saturating_add(10 * 60 * 1000);
    record.expires_at_ms = Some(initial_expiry);
    record.oauth.as_mut().expect("oauth record").expires_at_ms = Some(initial_expiry);
    store.create("id", &record).unwrap();
    let (eng, calls) = engine(store, StubAdapter::new("stub"));

    let demand_refresh = eng
        .get_with_refresh_status("id", Some(2 * 60 * 60 * 1000), false)
        .await
        .expect("refresh for demand");
    assert!(
        demand_refresh.refreshed_for_min_ttl,
        "the engine must report the actual exchange that a too-short minimum triggered"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the demand path must exchange exactly once"
    );

    let forced_without_demand = eng
        .get_with_refresh_status("id", None, true)
        .await
        .expect("forced refresh");
    assert!(
        !forced_without_demand.refreshed_for_min_ttl,
        "a refresh with no TTL demand cannot prove an absent request requirement"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the forced read is distinct from the one demand-triggered exchange"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn empty_refresh_success_clears_intent_without_committing() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 41);
    store.create("id", &stale_oauth_record()).unwrap();
    let before = store.get("id").expect("record before refresh");
    let adapter = StubAdapter {
        access_token: "",
        ..StubAdapter::new("stub")
    };
    let (eng, calls) = engine(store, adapter);

    let error = eng
        .get("id", None, false)
        .await
        .expect_err("empty provider token must fail closed");
    assert!(matches!(
        error,
        EngineError::RefreshFailed(RefreshError::Decode(ref message))
            if message == "provider returned an empty access token"
    ));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "provider path was exercised"
    );
    assert!(
        eng.store().read_intent("id").unwrap().is_none(),
        "txn1 must be cleared after the invalid provider success"
    );

    let after = eng.store().get("id").expect("record retained");
    assert_eq!(after.record_version, before.record_version);
    assert_eq!(after.payload, before.payload);
    assert_eq!(
        after.oauth.as_ref().map(|oauth| &oauth.refresh_token),
        before.oauth.as_ref().map(|oauth| &oauth.refresh_token)
    );
    assert!(
        eng.store()
            .read_audit(None)
            .expect("read audit")
            .iter()
            .all(|entry| entry.op != AuditOp::RefreshCommit.as_str()),
        "no refresh-commit audit may describe a rejected empty token"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn empty_access_token_refreshes_on_first_get_not_served_empty() {
    // A refresh-only record (empty access, no expiry) must REFRESH on the first
    // non-force get, not serve a zero-byte token. A zero-byte access token can never
    // be validly served.
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 9);
    store.create("id", &refresh_only_oauth_record()).unwrap();
    let (eng, calls) = engine(store, StubAdapter::new("stub"));

    // No force_refresh, and the min_ttl the consumer passes does not help (the record
    // has no expiry, so the ttl branch is never engaged).
    let got = eng.get("id", Some(600_000), false).await.expect("get");
    assert_eq!(
        got.payload.expose(),
        b"refreshed-access",
        "empty-access record refreshed on first get, not served empty"
    );
    assert!(
        !got.payload.expose().is_empty(),
        "never serve a zero-byte token"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "exactly one upstream refresh"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_refresh_reuses_the_open_record_and_returns_the_written_envelope_digest() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 14);
    let id = "oauth:stub";
    store.create(id, &stale_oauth_record()).unwrap();
    let (engine, _) = engine(store, StubAdapter::new("stub"));
    let served = engine
        .get_with_refresh_status(id, None, true)
        .await
        .unwrap();
    assert_eq!(
        engine.credential_opens_for_test(),
        2,
        "only the initial and locked reads open the record"
    );
    let stored = engine
        .store()
        .get_snapshot(id, &served.incarnation)
        .unwrap();
    assert_eq!(served.record.record_version, 2);
    assert_eq!(stored.stored_digest_hex, served.stored_digest_hex);
}

#[tokio::test]
async fn a_waiter_rechecks_a_short_admin_replacement_instead_of_treating_it_as_a_refresh() {
    use std::future::{poll_fn, Future};
    use std::task::Poll;

    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 14);
    let id = "oauth:stub";
    let record = stale_oauth_record();
    store.create(id, &record).unwrap();
    let (engine, calls) = engine(store, StubAdapter::new("stub"));
    let admin = engine.acquire_admin_lock(id).await;

    let waiter = engine.get_with_refresh_status(id, Some(600_000), false);
    tokio::pin!(waiter);
    poll_fn(|cx| {
        assert!(waiter.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut replacement = record;
    replacement.oauth.as_mut().unwrap().expires_at_ms = Some(now_ms() + 300_000);
    engine
        .store()
        .overwrite_unconditional_audited(id, &replacement, AuditCtx::admin(AuditOp::Put))
        .unwrap();
    drop(admin);

    let served = waiter.await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(served.record.record_version, 3);
    assert!(served.refreshed_for_min_ttl);
}

#[tokio::test]
async fn a_queued_ttl_read_shares_the_committed_version_without_a_second_exchange() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 155);
    let id = "oauth:stub";
    store.create(id, &stale_oauth_record()).unwrap();
    let gate = ProviderGate::default();
    let mut adapter = StubAdapter::new("stub");
    adapter.paused = Some(gate.clone());
    let (engine, calls) = engine(store, adapter);
    let flight = engine.clone();
    let leader = tokio::spawn(async move { flight.get(id, None, false).await });
    gate.entered.notified().await;
    let (queued, waiting) = tokio::sync::oneshot::channel();
    engine.set_before_flight_wait_hook_for_test(move || queued.send(()).unwrap());
    let waiter = tokio::spawn(async move {
        engine
            .get_with_refresh_status(id, Some(7_200_000), false)
            .await
    });
    waiting.await.unwrap();
    gate.release.notify_one();
    let leader = leader.await.unwrap().unwrap();
    gate.release.notify_one();
    let waiter = waiter.await.unwrap().unwrap();
    assert_eq!(leader.record_version, 2);
    assert_eq!(waiter.record.record_version, 2);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(waiter.refreshed_for_min_ttl);
}

#[tokio::test]
async fn concurrent_gets_single_flight_one_upstream_call() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 2);
    store.create("id", &stale_oauth_record()).unwrap();
    let (eng, calls) = engine(store, StubAdapter::new("stub"));
    let eng = Arc::new(eng);

    // 8 concurrent gets all see the stale token; single-flight must collapse them
    // to exactly ONE upstream refresh.
    let mut handles = Vec::new();
    for _ in 0..8 {
        let e = eng.clone();
        handles.push(tokio::spawn(async move { e.get("id", None, false).await }));
    }
    for h in handles {
        let r = h.await.unwrap().expect("get ok");
        assert_eq!(r.payload.expose(), b"refreshed-access");
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "N concurrent gets => exactly ONE upstream refresh"
    );
    let _ = std::fs::remove_dir_all(&root);
}

async fn queue_get_for_refresh(
    engine: &RefreshEngine,
    id: &'static str,
) -> tokio::task::JoinHandle<Result<VaultRecord, EngineError>> {
    let (queued, waiting) = tokio::sync::oneshot::channel();
    engine.set_before_flight_wait_hook_for_test(move || queued.send(()).unwrap());
    let engine = engine.clone();
    let mut read = tokio::spawn(async move { engine.get(id, None, false).await });
    reached(async { waiting.await.unwrap() }, &mut read).await;
    read
}

/// Wait until `ready` says that `task` got to where a test wants it. A task that ends
/// before that never will, so this fails at once. The time limit is for one that is stuck.
async fn reached<T>(
    ready: impl std::future::Future<Output = ()>,
    task: &mut tokio::task::JoinHandle<T>,
) {
    let got_there = async {
        tokio::select! {
            biased;
            () = ready => true,
            _ = &mut *task => false,
        }
    };
    let got_there = tokio::time::timeout(std::time::Duration::from_secs(60), got_there)
        .await
        .expect("the task is stuck");
    assert!(got_there, "the task ended before it got there");
}

fn assert_transport_failure(result: Result<VaultRecord, EngineError>) {
    let Err(EngineError::RefreshFailed(error)) = result else {
        panic!("expected a refresh failure");
    };
    assert_eq!(
        (error.variant_name(), error.provider_status()),
        ("transport", None)
    );
}

/// The lines about refreshes in a capture.
fn refresh_lines(logs: &CapturedLogs) -> Vec<LogLine> {
    logs.lines_where(|line| line.target == "claustrum.refresh")
}

fn hosted_mcp_engine(store: EncryptedStore, http: Arc<dyn HttpTransport>) -> RefreshEngine {
    let mut record = stale_oauth_record();
    record.refresh_adapter = Some("hosted-mcp".into());
    let oauth = record.oauth.as_mut().unwrap();
    oauth.token_url = "https://mcp.notion.com/token".into();
    oauth.client_id = Some("test-public-client".into());
    oauth.refresh_token = "mcp-test-refresh-initial".to_owned().into();
    store.create("oauth:notion:work", &record).unwrap();
    RefreshEngine::new(
        Arc::new(store),
        crate::refresh_adapters::registered_refresh_adapters(Default::default()),
        http,
    )
}

#[tokio::test]
async fn hosted_mcp_refresh_without_rotation_keeps_the_stored_grant_active() {
    use crate::refresh_adapters::fixture::FixtureTransport;
    use crate::refresh_adapters::HttpResponse;
    use crate::store::RecordState;

    let (_root, descriptor) = tmp_descriptor();
    let http = Arc::new(FixtureTransport::new(vec![
        Ok(HttpResponse {
            status: 200,
            body: br#"{"access_token":"mcp-access-omitted","expires_in":3600}"#.to_vec(),
        }),
        Ok(HttpResponse {
            status: 200,
            body: br#"{"access_token":"mcp-access-repeated","refresh_token":"mcp-test-refresh-initial","expires_in":3600}"#.to_vec(),
        }),
    ]));
    let engine = hosted_mcp_engine(open_store(&descriptor, 19), http.clone());
    let id = "oauth:notion:work";
    for (version, access) in [
        (2, b"mcp-access-omitted".as_slice()),
        (3, b"mcp-access-repeated"),
    ] {
        let served = engine
            .get_with_refresh_status(id, None, true)
            .await
            .unwrap();
        assert_eq!(served.record.record_version, version);
        assert_eq!(served.record.payload.expose(), access);
        assert_eq!(engine.store().meta(id).unwrap().state, RecordState::Active);
        let stored = engine.store().get(id).unwrap().oauth.unwrap();
        assert_eq!(stored.refresh_token.expose(), "mcp-test-refresh-initial");
    }
    let requests = http.requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert!(url::form_urlencoded::parse(&request.body)
            .any(|(key, value)| { key == "refresh_token" && value == "mcp-test-refresh-initial" }));
    }
}

#[tokio::test]
async fn hosted_mcp_refresh_with_an_empty_refresh_token_latches_needs_reauth() {
    use crate::refresh_adapters::fixture::FixtureTransport;
    use crate::store::RecordState;

    let (_root, descriptor) = tmp_descriptor();
    let http = Arc::new(FixtureTransport::ok(
        200,
        br#"{"access_token":"mcp-access-unused","refresh_token":"","expires_in":3600}"#.to_vec(),
    ));
    let engine = hosted_mcp_engine(open_store(&descriptor, 19), http.clone());
    let id = "oauth:notion:work";
    assert!(matches!(
        engine.get(id, None, false).await,
        Err(EngineError::RefreshFailed(RefreshError::InvalidGrant(_)))
    ));
    assert_eq!(
        engine.store().meta(id).unwrap().state,
        RecordState::NeedsReauth
    );
    assert!(matches!(
        engine.get(id, None, false).await,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
    assert_eq!(http.requests().len(), 1);
}

#[tokio::test]
async fn hosted_mcp_refresh_never_reuses_a_rotated_token() {
    use crate::refresh_adapters::{fixture::FixtureTransport, HttpResponse};

    let (_root, descriptor) = tmp_descriptor();
    let http = Arc::new(FixtureTransport::new(
        ["first", "second"].map(|generation| Ok(HttpResponse {
            status: 200,
            body: serde_json::json!({"access_token":format!("mcp-access-{generation}"), "refresh_token":format!("mcp-refresh-{generation}"), "expires_in":3600}).to_string().into_bytes(),
        })).into(),
    ));
    let engine = hosted_mcp_engine(open_store(&descriptor, 19), http.clone());
    let id = "oauth:notion:work";
    let first = engine
        .get_with_refresh_status(id, None, true)
        .await
        .unwrap();
    let second = engine
        .get_with_refresh_status(id, None, true)
        .await
        .unwrap();
    assert_eq!(
        (first.record.record_version, second.record.record_version),
        (2, 3)
    );
    let requests = http.requests();
    assert_eq!(requests.len(), 2);
    let refresh_token = |request: &crate::refresh_adapters::fixture::RecordedRequest| {
        url::form_urlencoded::parse(&request.body)
            .find(|(key, _)| key == "refresh_token")
            .unwrap()
            .1
            .into_owned()
    };
    assert_eq!(refresh_token(&requests[0]), "mcp-test-refresh-initial");
    assert!(
        refresh_token(&requests[1]) == "mcp-refresh-first",
        "the second exchange did not use the committed rotation"
    );
    let stored = engine.store().get(id).unwrap().oauth.unwrap();
    assert_eq!(stored.refresh_token.expose(), "mcp-refresh-second");
    assert!(engine.store().read_intent(id).unwrap().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn hosted_mcp_invalid_grant_latches_and_does_not_log_provider_token_text() {
    use crate::refresh_adapters::{fixture::FixtureTransport, HttpResponse};
    use crate::store::RecordState;

    let (_root, descriptor) = tmp_descriptor();
    let http = Arc::new(FixtureTransport::new(vec![
        Err(RefreshError::Transport("mcp-test-transport-echo".into())),
        Ok(HttpResponse { status: 400, body: br#"{"error":"invalid_grant","error_description":"mcp-test-refresh-initial mcp-test-access-echo"}"#.to_vec() }),
    ]));
    let engine = hosted_mcp_engine(open_store(&descriptor, 19), http.clone());
    let logs = CapturedLogs::new();
    let _capture = logs.on_this_thread();
    let id = "oauth:notion:work";
    let transient = engine.get(id, None, false).await.unwrap_err();
    assert!(matches!(
        transient,
        EngineError::RefreshFailed(RefreshError::Transport(_))
    ));
    assert_eq!(engine.store().meta(id).unwrap().state, RecordState::Active);
    let rejected = engine.get(id, None, false).await.unwrap_err();
    assert!(matches!(
        rejected,
        EngineError::RefreshFailed(RefreshError::InvalidGrant(_))
    ));
    assert_eq!(
        engine.store().meta(id).unwrap().state,
        RecordState::NeedsReauth
    );
    assert!(matches!(
        engine.get(id, None, false).await,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
    assert_eq!(
        http.requests().len(),
        2,
        "latched reauth must not retry the token"
    );
    let echoes = [
        "mcp-test-transport-echo",
        "mcp-test-refresh-initial",
        "mcp-test-access-echo",
    ];
    logs.assert_never_logged("claustrum.refresh", echoes);
    let errors = format!("{transient:?} {rejected:?}");
    for echo in echoes {
        assert!(
            !errors.contains(echo),
            "refresh errors included a provider echo"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn auth_events_refresh_outage_logs_onset_and_recovery_across_restarts() {
    let (_root, descriptor) = tmp_descriptor();
    let id = "oauth:stub";
    let logs = CapturedLogs::new();
    let _capture = logs.on_this_thread();

    // Let a thread without the capture hit the onset callsite first, as a
    // parallel test could. Use a separate runtime so the test's own spawned
    // refreshes still run on the thread that installed the capture.
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (_root, descriptor) = tmp_descriptor();
                let store = open_store(&descriptor, 2);
                store.create(id, &stale_oauth_record()).unwrap();
                let mut adapter = StubAdapter::new("stub");
                adapter.fail = Some("decode");
                let (unobserved, _) = engine(store, adapter);
                assert!(matches!(
                    unobserved.get(id, None, false).await,
                    Err(EngineError::RefreshFailed(RefreshError::Decode(_)))
                ));
            });
    })
    .join()
    .unwrap();

    let now = Arc::new(AtomicI64::new(10_000));

    let store = open_store(&descriptor, 2);
    store.create(id, &stale_oauth_record()).unwrap();
    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("transport");
    let (first, _) = engine(store, adapter);
    let first = first.with_clock(pinned_clock(&now));
    for _ in 0..100 {
        assert_transport_failure(first.get(id, None, false).await);
    }
    assert_eq!(refresh_lines(&logs).len(), 1);
    drop(first);

    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("decode");
    let (restarted, _) = engine(open_store(&descriptor, 2), adapter);
    let restarted = restarted.with_clock(pinned_clock(&now));
    now.store(30_000, Ordering::SeqCst);
    for _ in 0..100 {
        assert!(matches!(
            restarted.get(id, None, false).await,
            Err(EngineError::RefreshFailed(RefreshError::Decode(_)))
        ));
    }
    assert_eq!(refresh_lines(&logs).len(), 1);
    let recorded: (i64, i64, String) = restarted.store().with_raw_conn(|conn| conn.query_row(
        "SELECT started_at_ms, attempts, first_error_kind FROM refresh_outages WHERE credential_id = ?1", [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )).unwrap();
    assert_eq!(recorded, (10_000, 200, "transport".into()));
    // Evict the diagnostic history. The recovery must not depend on its retention.
    for n in 0..crate::store::AUTH_EVENTS_PER_CREDENTIAL {
        restarted
            .store()
            .record_auth_event(
                id,
                AuthObservation {
                    kind: "scoped_read_refusal",
                    provider_status: None,
                    detail: Some(if n % 2 == 0 { "no_grant" } else { "wrong_kind" }),
                    reporter_source: None,
                    principal: None,
                },
                None,
            )
            .unwrap();
    }
    assert!(restarted
        .store()
        .recent_auth_events(1_000)
        .unwrap()
        .iter()
        .all(|e| e.kind != "refresh_failed"));
    drop(restarted);

    now.store(85_000, Ordering::SeqCst);
    for _ in 0..2 {
        let (restarted, _) = engine(open_store(&descriptor, 2), StubAdapter::new("stub"));
        let restarted = restarted.with_clock(pinned_clock(&now));
        assert_eq!(
            restarted
                .get(id, None, true)
                .await
                .unwrap()
                .payload
                .expose(),
            b"refreshed-access"
        );
    }
    let lines = refresh_lines(&logs);
    assert_eq!(
        lines.len(),
        2,
        "expected one onset and one recovery: {lines:?}"
    );
    assert_eq!(lines[0].field("error_kind"), "transport");
    assert_eq!(lines[0].field("credential_id"), id);
    assert_eq!(lines[1].field("credential_id"), id);
    assert_eq!(lines[1].field("attempts"), "200");
    assert_eq!(lines[1].field("duration_ms"), "75000");
}

#[tokio::test]
async fn a_renewal_failing_for_more_than_a_day_is_shown_until_it_succeeds() {
    use crate::health::VaultHealthStatus;
    const DAY_MS: i64 = 24 * 60 * 60 * 1000;

    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 2);
    let id = "oauth:stub";
    store.create(id, &stale_oauth_record()).unwrap();
    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("transport");
    let (failing, _) = engine(store, adapter);
    assert_transport_failure(failing.get(id, None, false).await);
    let started: i64 = failing
        .store()
        .with_raw_conn(|conn| {
            conn.query_row("SELECT started_at_ms FROM refresh_outages", [], |row| {
                row.get(0)
            })
        })
        .unwrap();
    // The span ends at the newest failure, not now: nothing may have read the login since.
    let last_failure = |at: i64| {
        failing
            .store()
            .with_raw_conn(|conn| {
                conn.execute(
                    "UPDATE auth_events SET last_seen_ms = ?1 WHERE kind = 'refresh_failed'",
                    [at],
                )
            })
            .unwrap();
    };
    last_failure(started + DAY_MS);
    assert!(failing.store().failing_renewals().unwrap().is_empty());
    assert_eq!(
        failing.store().health_snapshot().status,
        VaultHealthStatus::Ok
    );

    last_failure(started + DAY_MS + 1);
    assert_eq!(
        failing.store().failing_renewals().unwrap(),
        [(id.to_owned(), started)]
    );
    let health = failing.store().health_snapshot();
    assert_eq!(health.status, VaultHealthStatus::Degraded);
    assert_eq!((health.active, health.needs_reauth), (1, 0));
    assert_eq!(health.failing_renewal_ids, [id]);
    assert_eq!(health.renewals_failing_since_ms, Some(started));
    let status = |store: &EncryptedStore| {
        let op = crate::admin_ops::AdminOpBody::Status {
            v: crate::admin_ops::ADMIN_OP_SCHEMA_V1,
        };
        let exempt = crate::admin_approval::ApprovalContext::Exempt;
        crate::admin_ops::apply(store, op, "test", exempt).unwrap()["status"].clone()
    };
    assert_eq!(status(failing.store()), "degraded");
    drop(failing);

    let (recovered, _) = engine(open_store(&descriptor, 2), StubAdapter::new("stub"));
    recovered.get(id, None, true).await.unwrap();
    assert!(recovered.store().failing_renewals().unwrap().is_empty());
    assert_eq!(
        recovered.store().health_snapshot().status,
        VaultHealthStatus::Ok
    );
    assert_eq!(status(recovered.store()), "ok");
}

#[tokio::test]
async fn queued_gets_share_one_failed_refresh_but_a_later_get_retries() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 2);
    let id = "oauth:stub";
    store.create(id, &stale_oauth_record()).unwrap();
    let gate = ProviderGate::default();
    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("transport");
    adapter.paused = Some(gate.clone());
    let (engine, calls) = engine(store, adapter);
    let leader_engine = engine.clone();
    let leader = tokio::spawn(async move { leader_engine.get(id, None, false).await });
    let mut reads = vec![leader];
    gate.entered.notified().await;
    for _ in 0..7 {
        reads.push(queue_get_for_refresh(&engine, id).await);
    }

    gate.release.notify_one();
    tokio::select! {
        () = async {
            for read in reads {
                assert_transport_failure(read.await.unwrap());
            }
        } => {}
        () = gate.entered.notified() => panic!("a queued read made a second provider call"),
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    gate.release.notify_one();
    assert_transport_failure(engine.get(id, None, false).await);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn queued_gets_behind_an_admin_lock_share_the_failed_refresh() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 2);
    let id = "oauth:stub";
    store.create(id, &stale_oauth_record()).unwrap();
    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("transport");
    let (engine, calls) = engine(store, adapter);
    let admin = engine.acquire_admin_lock(id).await;

    let leader = queue_get_for_refresh(&engine, id).await;
    let waiter = queue_get_for_refresh(&engine, id).await;
    drop(admin);

    assert_transport_failure(leader.await.unwrap());
    assert_transport_failure(waiter.await.unwrap());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn queued_refusals_belong_to_the_admitted_version_and_incarnation() {
    enum Change {
        BeforeExchange,
        DuringExchange,
        Recreate,
    }

    for change in [
        Change::BeforeExchange,
        Change::DuringExchange,
        Change::Recreate,
    ] {
        let (_root, descriptor) = tmp_descriptor();
        let store = open_store(&descriptor, 155);
        let id = "oauth:stub";
        let record = stale_oauth_record();
        store.create(id, &record).unwrap();
        let gate = ProviderGate::default();
        let mut adapter = StubAdapter::new("stub");
        adapter.fail = Some("transport");
        adapter.paused = Some(gate.clone());
        let (engine, calls) = engine(store, adapter);
        let replace = || {
            engine
                .store()
                .overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite))
                .unwrap();
        };
        let (leader, waiter, case) = match change {
            Change::BeforeExchange => {
                let admin = engine.acquire_admin_lock(id).await;
                let leader = queue_get_for_refresh(&engine, id).await;
                let waiter = queue_get_for_refresh(&engine, id).await;
                replace();
                drop(admin);
                gate.entered.notified().await;
                (leader, waiter, "waiter observed an earlier version")
            }
            Change::DuringExchange | Change::Recreate => {
                let flight = engine.clone();
                let leader = tokio::spawn(async move { flight.get(id, None, false).await });
                gate.entered.notified().await;
                if matches!(change, Change::Recreate) {
                    engine
                        .store()
                        .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
                        .unwrap();
                    engine.store().create(id, &record).unwrap();
                    let waiter = queue_get_for_refresh(&engine, id).await;
                    (leader, waiter, "waiter observed a different incarnation")
                } else {
                    let waiter = queue_get_for_refresh(&engine, id).await;
                    replace();
                    (leader, waiter, "locked version changed during the exchange")
                }
            }
        };
        gate.release.notify_one();
        assert_transport_failure(leader.await.unwrap());
        gate.release.notify_one();
        assert_transport_failure(waiter.await.unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 2, "{case}");
    }
}

#[tokio::test]
async fn queued_readers_receive_only_their_flights_exact_refusal() {
    use std::future::{poll_fn, Future};
    use std::task::Poll;

    struct Refusals(AtomicUsize);

    #[async_trait]
    impl RefreshAdapter for Refusals {
        fn name(&self) -> &str {
            "stub"
        }

        async fn refresh(
            &self,
            _: &OAuthCredential,
            _: &dyn HttpTransport,
        ) -> Result<RefreshedTokens, RefreshError> {
            Err(match self.0.fetch_add(1, Ordering::SeqCst) {
                0 => RefreshError::Transport("transport".into()),
                1 => RefreshError::Decode("decode".into()),
                _ => RefreshError::Status(429, "status".into()),
            })
        }
    }

    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 155);
    let id = "oauth:stub";
    store.create(id, &stale_oauth_record()).unwrap();
    let adapter = Arc::new(Refusals(AtomicUsize::new(0)));
    let engine = RefreshEngine::new(Arc::new(store), vec![adapter.clone()], Arc::new(NoHttp));
    let mut admin = engine.acquire_admin_lock(id).await;
    for (index, expected) in [("transport", None), ("decode", None), ("status", Some(429))]
        .into_iter()
        .enumerate()
    {
        let leader = queue_get_for_refresh(&engine, id).await;
        let waiter = queue_get_for_refresh(&engine, id).await;
        let next_admin = engine.acquire_admin_lock(id);
        tokio::pin!(next_admin);
        poll_fn(|cx| {
            assert!(next_admin.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(admin);
        for read in [leader, waiter] {
            let refusal = match read.await.unwrap() {
                Err(EngineError::RefreshFailed(err)) => {
                    Some((err.variant_name(), err.provider_status()))
                }
                _ => None,
            };
            assert_eq!(refusal, Some(expected));
        }
        assert_eq!(adapter.0.load(Ordering::SeqCst), index + 1);
        admin = next_admin.await;
    }
}

#[tokio::test]
async fn refreshes_on_different_credentials_overlap_rather_than_serialising() {
    // The OTHER half of the manifest's ModuleManaged declaration.
    //
    // `concurrent_gets_single_flight_one_upstream_call` proves the module schedules
    // internally. It says nothing about whether unrelated credentials can proceed at
    // the same time -- a global lock would make this surface secretly Serial and that
    // test would still pass, because it only ever touches one credential.
    //
    // PROOF BY CONSTRUCTION RATHER THAN BY TIMING: the adapter blocks inside refresh
    // until a two-party barrier is satisfied. Overlapping refreshes both arrive and
    // release each other. A serialising engine holds the first one at the barrier
    // waiting for a second that cannot start until the first returns, and the test
    // hangs instead of passing slowly -- so it cannot be green for the wrong reason.
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 2);
    store.create("cred-a", &stale_oauth_record()).unwrap();
    store.create("cred-b", &stale_oauth_record()).unwrap();

    let mut adapter = StubAdapter::new("stub");
    adapter.rendezvous = Some(Arc::new(tokio::sync::Barrier::new(2)));
    let (eng, calls) = engine(store, adapter);
    let eng = Arc::new(eng);

    let a = {
        let e = eng.clone();
        tokio::spawn(async move { e.get("cred-a", None, false).await })
    };
    let b = {
        let e = eng.clone();
        tokio::spawn(async move { e.get("cred-b", None, false).await })
    };

    // The bound only has to exclude "hung": both refreshes are already in flight
    // before either can return, so a passing run completes immediately.
    let both = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        (a.await.unwrap(), b.await.unwrap())
    })
    .await
    .expect(
        "two refreshes on DIFFERENT credentials did not overlap: each blocked waiting \
         for the other, which is what a global lock looks like. The manifest declares \
         ModuleManaged, whose second half is that calls may proceed concurrently \
         across channels -- a surface that serialises unrelated credentials is Serial \
         and the manifest would be asserting something false.",
    );

    both.0.expect("cred-a get ok");
    both.1.expect("cred-b get ok");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "two distinct credentials must each refresh once -- single-flight is keyed \
         per credential, not global"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_refresh_commit_preserves_the_client_id_the_next_refresh_needs() {
    // client_id is an INPUT to the refresh exchange for anthropic, openai, xai and
    // github_app -- for github_app it is the App JWT's issuer, without which nothing
    // can be minted at all. commit_refresh rebuilds OAuthCredential field by field, so
    // dropping one line there loses it.
    //
    // THE FAILURE IS DELAYED, WHICH IS WHY THIS IS WORTH PINNING: the refresh that
    // drops client_id SUCCEEDS, because the adapter already read it from the old record.
    // Only the NEXT refresh fails, hours later, on a credential that worked once. A test
    // asserting one successful refresh cannot see it -- this asserts the committed
    // record still carries what a second exchange would need.
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 2);
    store.create("id", &stale_oauth_record()).unwrap();
    let (eng, _calls) = engine(store, StubAdapter::new("stub"));

    let served = eng.get("id", None, false).await.expect("get ok");
    assert_eq!(served.payload.expose(), b"refreshed-access");

    let after = eng.store().get("id").expect("record still readable");
    let oauth = after.oauth.as_ref().expect("still an oauth record");
    assert_eq!(
        oauth.client_id.as_deref(),
        Some("c"),
        "the committed record lost client_id, so the NEXT refresh has no issuer"
    );

    // The payload must also be filled from the new access token. Left empty, the read
    // surface quarantines the record as corrupt on the very next get -- which does not
    // merely fail, it POISONS a healthy credential.
    assert!(
        !after.payload.expose().is_empty(),
        "a committed refresh left an empty payload, which the read surface quarantines"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A reported but locally unexpired token must reach the real refresh failure path.
///
/// This begins with `stale_pending`, not expiry, so an implementation that ignores the
/// report marker serves the old token and never reaches the InvalidGrant transition.
#[tokio::test]
async fn report_stale_then_invalid_grant_latches_needs_reauth() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 83);
    let mut record = stale_oauth_record();
    record.oauth.as_mut().expect("oauth").expires_at_ms = Some(now_ms() + 3_600_000);
    store.create("id", &record).expect("create");
    store
        .mark_stale_if_version_reported(
            "id",
            1,
            AuditCtx::vault(AuditOp::ReportAuthFailure),
            AuthObservation {
                kind: "consumer_report_stale",
                provider_status: Some(401),
                detail: None,
                reporter_source: None,
                principal: None,
            },
        )
        .expect("report marks the current token stale");
    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("invalid_grant");
    let (eng, calls) = engine(store, adapter);
    // The record was created a moment ago; read from past the report cooldown so the
    // stale mark is what decides, as it is for a credential not just written.
    let eng = eng.with_clock(clock_past_report_cooldown());

    let err = eng.get("id", None, false).await.expect_err("must fail");
    assert!(matches!(
        err,
        EngineError::RefreshFailed(RefreshError::InvalidGrant(_))
    ));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the stale marker must force one refresh"
    );
    match eng.store().get("id") {
        Err(StoreOpError::NeedsReauth) => {}
        other => panic!("invalid_grant after a stale report must latch NeedsReauth, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// A successful forced refresh consumes the marker, otherwise every later get would
/// exchange an already-fresh token again.
#[tokio::test]
async fn stale_pending_clears_in_the_refresh_commit() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 84);
    let mut record = stale_oauth_record();
    record.oauth.as_mut().expect("oauth").expires_at_ms = Some(now_ms() + 3_600_000);
    store.create("id", &record).expect("create");
    store
        .mark_stale_if_version_reported(
            "id",
            1,
            AuditCtx::vault(AuditOp::ReportAuthFailure),
            AuthObservation {
                kind: "consumer_report_stale",
                provider_status: Some(401),
                detail: None,
                reporter_source: None,
                principal: None,
            },
        )
        .expect("report marks the current token stale");
    let (eng, calls) = engine(store, StubAdapter::new("stub"));
    // Past the report cooldown, so the stale mark alone forces this refresh.
    let eng = eng.with_clock(clock_past_report_cooldown());

    let refreshed = eng.get("id", None, false).await.expect("refresh succeeds");
    assert_eq!(refreshed.record_version, 2);
    assert!(!eng.store().meta("id").expect("meta").stale_pending);
    let served_again = eng.get("id", None, false).await.expect("fresh get");
    assert_eq!(served_again.record_version, 2);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the cleared marker must not re-refresh"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A stale report on a credential written longer than the cooldown ago costs exactly
/// one upstream exchange: the next read refreshes once and the version moves by one.
#[tokio::test]
async fn report_then_read_refreshes_once() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 85);
    store
        .create("id", &unexpired_oauth_record())
        .expect("create");
    let clock = Arc::new(AtomicI64::new(
        written_at(&store, "id") + REPORT_REFRESH_COOLDOWN_MS,
    ));
    report_stale(&store, "id", 1);
    let (eng, calls) = engine(store, StubAdapter::new("stub"));
    let eng = eng.with_clock(pinned_clock(&clock));

    let served = eng.get("id", None, false).await.expect("refresh succeeds");
    assert_eq!(
        served.record_version, 2,
        "the report must force one refresh"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let again = eng.get("id", None, false).await.expect("plain read");
    assert_eq!(again.record_version, 2);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "one report must cost exactly one exchange"
    );
    assert!(deferral_rows(eng.store(), "id").is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

/// The burst this cooldown exists for: a consumer reports, gets a freshly refreshed
/// token, and immediately reports THAT one too. The second read must serve the token
/// just minted, make no upstream call, keep the mark for later, and say so once.
#[tokio::test]
async fn report_inside_the_cooldown_serves_the_current_version_without_an_upstream_call() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 86);
    store
        .create("id", &unexpired_oauth_record())
        .expect("create");
    let clock = Arc::new(AtomicI64::new(
        written_at(&store, "id") + REPORT_REFRESH_COOLDOWN_MS,
    ));
    report_stale(&store, "id", 1);
    let (eng, calls) = engine(store, StubAdapter::new("stub"));
    let eng = eng.with_clock(pinned_clock(&clock));
    let refreshed = eng.get("id", None, false).await.expect("first refresh");
    assert_eq!(refreshed.record_version, 2);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    report_stale(eng.store(), "id", 2);
    clock.store(written_at(eng.store(), "id") + 1, Ordering::SeqCst);
    let served = eng.get("id", None, false).await.expect("deferred read");

    assert_eq!(
        served.record_version, 2,
        "inside the window the current version is served"
    );
    assert_eq!(served.payload.expose(), b"refreshed-access");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "a report inside the cooldown must not reach the provider"
    );
    assert!(
        eng.store().meta("id").expect("meta").stale_pending,
        "the mark must survive the deferral so the read after the window refreshes"
    );
    // Only rows naming the version that kept serving. That a read which DID refresh
    // writes no deferral row is pinned by `report_then_read_refreshes_once`.
    let deferrals: Vec<_> = deferral_rows(eng.store(), "id")
        .into_iter()
        .filter(|event| event.record_version == Some(2))
        .collect();
    assert_eq!(
        deferrals.len(),
        1,
        "the deferral must be recorded against the held version"
    );
    assert!(!deferrals[0].applied, "a deferral changes nothing");
    let _ = std::fs::remove_dir_all(&root);
}

/// The window is half-open. One millisecond before the boundary the stale mark is
/// held back; exactly at the boundary, and past it, the read refreshes.
#[tokio::test]
async fn report_cooldown_holds_one_ms_before_the_boundary_and_refreshes_at_and_past_it() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 87);
    store
        .create("id", &unexpired_oauth_record())
        .expect("create");
    let written = written_at(&store, "id");
    report_stale(&store, "id", 1);
    let clock = Arc::new(AtomicI64::new(written + REPORT_REFRESH_COOLDOWN_MS - 1));
    let (eng, calls) = engine(store, StubAdapter::new("stub"));
    let eng = eng.with_clock(pinned_clock(&clock));

    let before = eng.get("id", None, false).await.expect("held read");
    assert_eq!(
        before.record_version, 1,
        "one ms before the boundary is held"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    clock.store(written + REPORT_REFRESH_COOLDOWN_MS, Ordering::SeqCst);
    let at = eng.get("id", None, false).await.expect("boundary read");
    assert_eq!(at.record_version, 2, "exactly at the boundary refreshes");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    report_stale(eng.store(), "id", 2);
    clock.store(
        written_at(eng.store(), "id") + REPORT_REFRESH_COOLDOWN_MS + 1,
        Ordering::SeqCst,
    );
    let past = eng.get("id", None, false).await.expect("past read");
    assert_eq!(past.record_version, 3, "one ms past the boundary refreshes");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let _ = std::fs::remove_dir_all(&root);
}

/// The cooldown holds back only what the stale mark asks for. A token that cannot
/// meet the caller's `min_ttl_ms`, or that has expired, refreshes inside the window.
#[tokio::test]
async fn a_min_ttl_the_token_cannot_meet_refreshes_inside_the_report_cooldown() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 88);
    store
        .create("short", &unexpired_oauth_record())
        .expect("create");
    store
        .create("expired", &stale_oauth_record())
        .expect("create");
    report_stale(&store, "short", 1);
    report_stale(&store, "expired", 1);
    let clock = Arc::new(AtomicI64::new(written_at(&store, "short") + 1));
    let (eng, calls) = engine(store, StubAdapter::new("stub"));
    let eng = eng.with_clock(pinned_clock(&clock));

    // The stored token has about an hour left; the caller asks for two.
    let served = eng
        .get_with_refresh_status("short", Some(7_200_000), false)
        .await
        .expect("min_ttl refresh");
    assert_eq!(served.record.record_version, 2);
    assert!(served.refreshed_for_min_ttl);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    clock.store(written_at(eng.store(), "expired") + 1, Ordering::SeqCst);
    let expired = eng
        .get("expired", None, false)
        .await
        .expect("expiry refresh");
    assert_eq!(
        expired.record_version, 2,
        "an expired token refreshes in the window"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(deferral_rows(eng.store(), "short").is_empty());
    assert!(deferral_rows(eng.store(), "expired").is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

/// A consumer in a report loop reads in a loop too. However many reports and reads
/// land inside one window, the deferral is recorded once: the `auth_events` ring is
/// per credential and bounded, and a row per read would evict the reports themselves.
#[tokio::test]
async fn repeated_reports_inside_the_cooldown_record_at_most_one_deferral() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 89);
    store
        .create("id", &unexpired_oauth_record())
        .expect("create");
    let clock = Arc::new(AtomicI64::new(written_at(&store, "id") + 1));
    let (eng, calls) = engine(store, StubAdapter::new("stub"));
    let eng = eng.with_clock(pinned_clock(&clock));

    for step in 0..6 {
        report_stale(eng.store(), "id", 1);
        let served = eng.get("id", None, false).await.expect("deferred read");
        assert_eq!(served.record_version, 1);
        clock.fetch_add(1_000 * step, Ordering::SeqCst);
    }

    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        deferral_rows(eng.store(), "id").len(),
        1,
        "six deferred reads in one window must leave one deferral row"
    );
    let reports = eng
        .store()
        .recent_auth_events(1_000)
        .expect("events")
        .into_iter()
        .filter(|event| event.kind == "consumer_report_stale")
        .map(|event| event.repeat_count)
        .sum::<u64>();
    assert_eq!(reports, 6, "every report is still recorded");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn invalid_grant_marks_needs_reauth() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 3);
    store.create("id", &stale_oauth_record()).unwrap();
    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("invalid_grant");
    let (eng, _calls) = engine(store, adapter);

    let err = eng.get("id", None, false).await.expect_err("must fail");
    assert!(matches!(err, crate::engine::EngineError::RefreshFailed(_)));
    // The credential is now needs_reauth and the intent cleared.
    match eng.store().get("id") {
        Err(StoreOpError::NeedsReauth) => {}
        other => panic!("expected NeedsReauth, got {other:?}"),
    }
    assert!(eng.store().read_intent("id").unwrap().is_none());
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_forced_read_ignores_the_report_cooldown() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 155);
    let id = "oauth:stub";
    store.create(id, &unexpired_oauth_record()).unwrap();
    report_stale(&store, id, 1);
    let clock = Arc::new(AtomicI64::new(written_at(&store, id)));
    let (engine, calls) = engine(store, StubAdapter::new("stub"));
    let engine = engine.with_clock(pinned_clock(&clock));
    let result = engine
        .get_with_refresh_status(id, None, true)
        .await
        .unwrap();
    assert_eq!(result.record.record_version, 2);
    assert_eq!(result.refresh_deferred_until_ms, None);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(deferral_rows(engine.store(), id).len(), 0);
}

#[tokio::test]
async fn a_fresh_read_refuses_an_unresolved_refresh_intent() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 155);
    let id = "oauth:stub";
    store.create(id, &unexpired_oauth_record()).unwrap();
    store.open_intent(id, 1, "old-hash").unwrap();
    let (engine, calls) = engine(store, StubAdapter::new("stub"));
    let result = engine.get(id, None, false).await;
    assert!(matches!(
        result,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_read_observing_an_intent_rechecks_after_definitive_refusal() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 3);
    let id = "oauth:stub";
    let mut record = stale_oauth_record();
    record.oauth.as_mut().unwrap().expires_at_ms = Some(i64::MAX);
    store.create(id, &record).unwrap();
    let incarnation = store.credential_incarnation(id).unwrap();
    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("invalid_grant");
    let gate = ProviderGate::default();
    adapter.paused = Some(gate.clone());
    let (engine, calls) = engine(store, adapter);
    let engine = Arc::new(engine);
    assert_eq!(
        engine.get(id, None, false).await.unwrap().payload.expose(),
        b"old-access"
    );

    // The provider is entered only after its intent is durable.
    let writer = Arc::clone(&engine);
    let forced = tokio::spawn(async move { writer.get(id, None, true).await });
    gate.entered.notified().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(engine.store().read_intent(id).unwrap().is_some());

    let (snapshot_tx, snapshot_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    engine.set_after_snapshot_hook(move || {
        snapshot_tx.send(()).unwrap();
        resume_rx.recv().unwrap();
    });
    let reader = Arc::clone(&engine);
    let ordinary = tokio::spawn(async move {
        reader
            .get_in_incarnation(id, &incarnation, None, false)
            .await
    });
    snapshot_rx.await.unwrap();
    gate.release.notify_one();
    let refusal = forced.await.unwrap();
    resume_tx.send(()).unwrap();
    assert!(matches!(
        refusal,
        Err(EngineError::RefreshFailed(RefreshError::InvalidGrant(_)))
    ));
    assert!(engine.store().read_intent(id).unwrap().is_none());
    assert!(
        matches!(
            ordinary.await.unwrap(),
            Err(EngineError::Store(StoreOpError::NeedsReauth))
        ),
        "a read that saw the intent must not return the old token after refusal"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn invalid_grant_cannot_invalidate_a_recreated_credential_at_the_same_version() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 3);
    let id = "oauth:stub";
    let record = stale_oauth_record();
    store.create(id, &record).unwrap();
    let incarnation = store.credential_incarnation(id).unwrap();
    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("invalid_grant");
    let gate = ProviderGate::default();
    adapter.paused = Some(gate.clone());
    let (engine, calls) = engine(store, adapter);
    let engine = Arc::new(engine);

    let writer = Arc::clone(&engine);
    let refresh = tokio::spawn(async move { writer.get(id, None, true).await });
    gate.entered.notified().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Route admin operations hold the engine lock; this direct store caller does not.
    let store = engine.store();
    store
        .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    store.create(id, &record).unwrap();
    assert_ne!(store.credential_incarnation(id).unwrap(), incarnation);
    assert_eq!(store.meta(id).unwrap().record_version, 1);
    gate.release.notify_one();
    assert!(refresh.await.unwrap().is_err());
    assert_eq!(
        store.meta(id).unwrap().state,
        crate::record::RecordState::Active
    );
}

#[tokio::test]
async fn reactivating_a_genuinely_dead_credential_returns_it_to_needs_reauth() {
    // THE SAFETY ARGUMENT FOR EXPOSING `reactivate` AT ALL, and until now it was prose.
    //
    // The verb lets an operator contradict a needs_reauth verdict without touching the
    // material, which is only defensible because a WRONG assertion is cheap: the vault
    // re-verifies on next use, so a credential that really is dead comes straight back
    // to needs_reauth and costs one failed request rather than serving a bad token.
    //
    // Nothing tested that. The store-level test covers the transition and the corrupt
    // refusal; the self-correction spans store AND engine, so it lives here. Without it,
    // an engine change that stopped marking on InvalidGrant would leave `reactivate` as
    // a way to keep a dead credential permanently "active" -- exactly the failure the
    // doc comment promises cannot happen.
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 9);
    store.create("id", &stale_oauth_record()).unwrap();
    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("invalid_grant");
    let (eng, _calls) = engine(store, adapter);

    // First death: the provider says the grant is gone.
    let _ = eng.get("id", None, false).await.expect_err("must fail");
    match eng.store().get("id") {
        Err(StoreOpError::NeedsReauth) => {}
        other => panic!("expected NeedsReauth after invalid_grant, got {other:?}"),
    }

    // An operator asserts it was marked in error. The vault takes the assertion.
    let changed = eng
        .store()
        .reactivate_audited("id", AuditCtx::admin(AuditOp::Reactivate))
        .expect("reactivate");
    assert!(
        changed,
        "the reactivate must land, or the rest proves nothing"
    );

    // AND THE ASSERTION IS RE-TESTED AGAINST THE PROVIDER, not trusted. This is the
    // arm that makes a wrong assertion cheap instead of permanent.
    let err = eng
        .get("id", None, false)
        .await
        .expect_err("a dead credential must fail again");
    assert!(matches!(err, crate::engine::EngineError::RefreshFailed(_)));
    match eng.store().get("id") {
        Err(StoreOpError::NeedsReauth) => {}
        other => panic!(
            "a reactivated-but-dead credential must return to NeedsReauth on next use; \
             got {other:?} -- reactivate would otherwise pin a dead credential active"
        ),
    }
    assert!(eng.store().read_intent("id").unwrap().is_none());
    let _ = std::fs::remove_dir_all(&root);
}

/// A store whose vault died in the middle of a renewal, and when that renewal began.
fn store_with_an_interrupted_renewal(
    descriptor: &StorageDescriptor,
    record: &VaultRecord,
) -> (EncryptedStore, i64) {
    let store = open_store(descriptor, 4);
    store.create("id", record).unwrap();
    let oauth = record.oauth.as_ref().unwrap();
    let old_hash = crate::store::refresh_token_hash(oauth.refresh_token.expose());
    // Open an intent and DON'T commit (simulates a crash before txn2).
    store.open_intent("id", 1, &old_hash).unwrap();
    let began_ms = store.read_intent("id").unwrap().unwrap().started_at_ms;
    (store, began_ms)
}

#[tokio::test]
async fn an_interrupted_renewal_is_tried_once_more_and_only_the_provider_ends_the_login() {
    for refused in [false, true] {
        let (_root, d) = tmp_descriptor();
        let (store, began_ms) = store_with_an_interrupted_renewal(&d, &stale_oauth_record());
        let mut adapter = StubAdapter::new("stub");
        adapter.fail = refused.then_some("invalid_grant");
        let (eng, calls) = engine(store, adapter);
        let eng = eng.with_clock(Arc::new(move || began_ms + 30_000));

        let outcomes = eng.reconcile().await.expect("reconcile");
        assert!(
            matches!(&outcomes[..], [Reconciliation::LeftToNextRead { credential_id }] if credential_id == "id"),
            "{outcomes:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "the start asks nobody");
        assert_eq!(eng.store().read_intent("id").unwrap(), None);
        assert_eq!(
            eng.store().meta("id").unwrap().state,
            crate::store::RecordState::Active
        );
        let events = eng.store().recent_auth_events(10).unwrap();
        let details: Vec<_> = events
            .iter()
            .map(|event| (event.kind.as_str(), event.detail.as_deref()))
            .collect();
        assert_eq!(details, [("refresh_failed", Some("interrupted"))]);

        let read = eng.get("id", None, false).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        if refused {
            assert!(matches!(
                read,
                Err(EngineError::RefreshFailed(RefreshError::InvalidGrant(_)))
            ));
            assert!(matches!(
                eng.get("id", None, false).await,
                Err(EngineError::Store(StoreOpError::NeedsReauth))
            ));
            assert_eq!(calls.load(Ordering::SeqCst), 1, "a refusal is final");
        } else {
            assert_eq!(read.unwrap().record_version, 2);
        }
    }
}

/// A vault that is started again and again and dies in every renewal must not flood the
/// provider.
#[tokio::test]
async fn starts_that_each_die_in_the_renewal_ask_the_provider_every_30_seconds_at_most() {
    let (_root, d) = tmp_descriptor();
    let record = stale_oauth_record();
    let (store, _) = store_with_an_interrupted_renewal(&d, &record);
    let store = Arc::new(store);
    let hash =
        crate::store::refresh_token_hash(record.oauth.as_ref().unwrap().refresh_token.expose());
    for start in 0..3 {
        store.open_intent("id", 1, &hash).unwrap();
        let began_ms = store.read_intent("id").unwrap().unwrap().started_at_ms;
        let mut adapter = StubAdapter::new("stub");
        adapter.fail = Some("transport");
        let calls = adapter.calls.clone();
        let now = Arc::new(AtomicI64::new(began_ms));
        let clock = Arc::clone(&now);
        let eng = RefreshEngine::new(store.clone(), vec![Arc::new(adapter)], Arc::new(NoHttp))
            .with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        eng.reconcile().await.unwrap();
        for after_ms in [0, 29_999] {
            now.store(began_ms + after_ms, Ordering::SeqCst);
            let read = eng.get("id", None, false).await;
            assert!(
                matches!(
                    read,
                    Err(EngineError::RefreshFailed(RefreshError::Transport(_)))
                ),
                "start {start}: {read:?}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0, "start {start}");
        }
        now.store(began_ms + 30_000, Ordering::SeqCst);
        eng.get("id", None, false).await.unwrap_err();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "start {start}");
    }
}

#[tokio::test]
async fn a_token_that_is_still_good_is_served_at_once_after_an_interrupted_renewal() {
    let (_root, d) = tmp_descriptor();
    let (store, began_ms) = store_with_an_interrupted_renewal(&d, &unexpired_oauth_record());
    let (eng, calls) = engine(store, StubAdapter::new("stub"));
    let eng = eng.with_clock(Arc::new(move || began_ms));
    eng.reconcile().await.unwrap();
    assert_eq!(eng.get("id", None, false).await.unwrap().record_version, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn reconcile_with_valid_check_clears_intent_and_keeps_active() {
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 5);
    let rec = stale_oauth_record();
    store.create("id", &rec).unwrap();
    let old_hash = crate::store::refresh_token_hash(rec.oauth.unwrap().refresh_token.expose());
    store.open_intent("id", 1, &old_hash).unwrap();
    let mut adapter = StubAdapter::new("stub");
    adapter.check = Some(Ok(ValidityOutcome::Valid));
    let (eng, _calls) = engine(store, adapter);

    let outcomes = eng.reconcile().await.expect("reconcile");
    assert!(matches!(&outcomes[0], Reconciliation::ClearedValid { .. }));
    // Record stays active (servable) since validity was proven; intent cleared.
    // (Token is expired so a get would refresh, but the STATE is active, not
    // needs_reauth — assert via meta.)
    assert_eq!(
        eng.store().meta("id").unwrap().state,
        crate::store::RecordState::Active
    );
    assert!(eng.store().read_intent("id").unwrap().is_none());
    let _ = std::fs::remove_dir_all(&root);
}

/// Vaults up to v0.6.0 parked a login as `needs_reauth` when they couldn't check it at the
/// start, and kept the intent.
#[tokio::test]
async fn reconcile_restores_a_parked_login_also_when_it_still_can_not_be_checked() {
    for (check, checked) in [(Ok(ValidityOutcome::Valid), true), (Err(()), false)] {
        let (_root, descriptor) = tmp_descriptor();
        let (store, _) = store_with_an_interrupted_renewal(&descriptor, &stale_oauth_record());
        store.mark_needs_reauth_retaining_intent("id").unwrap();
        assert!(matches!(store.get("id"), Err(StoreOpError::NeedsReauth)));

        let mut adapter = StubAdapter::new("stub");
        adapter.check = Some(check);
        let (eng, calls) = engine(store, adapter);
        let outcomes = eng.reconcile().await.unwrap();
        assert!(
            match outcomes.as_slice() {
                [Reconciliation::ClearedValid { .. }] => checked,
                [Reconciliation::LeftToNextRead { .. }] => !checked,
                _ => false,
            },
            "{outcomes:?}"
        );
        assert_eq!(eng.store().read_intent("id").unwrap(), None);
        assert_eq!(eng.store().get("id").unwrap().record_version, 1);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "reconciliation never exchanges tokens"
        );
    }
}

#[tokio::test]
async fn reconcile_keeps_an_interrupted_github_app_refresh_active_without_a_network_call() {
    // A restart in the middle of an App refresh must not force a re-login: the App's
    // private key is the refresh state and no refresh ever changes it. The transport
    // refuses every request, so this also proves recovery makes no GitHub call.
    use crate::refresh_adapters::github_app::GithubAppAdapter;

    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 98);
    let record = github_app_record();
    store.create("github_app:interrupted", &record).unwrap();
    let old_hash = crate::store::refresh_token_hash(record.oauth.unwrap().refresh_token.expose());
    store
        .open_intent("github_app:interrupted", 1, &old_hash)
        .unwrap();
    let eng = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(GithubAppAdapter::new())],
        Arc::new(NoHttp),
    );

    let outcomes = eng.reconcile().await.expect("reconcile");
    assert!(
        matches!(&outcomes[..], [Reconciliation::ClearedValid { credential_id }] if credential_id == "github_app:interrupted"),
        "an interrupted App refresh must clear, not latch"
    );
    assert_eq!(
        eng.store().meta("github_app:interrupted").unwrap().state,
        crate::store::RecordState::Active
    );
    assert!(eng
        .store()
        .read_intent("github_app:interrupted")
        .unwrap()
        .is_none());
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn reconcile_hash_mismatch_is_needs_reauth() {
    // A stored refresh token whose hash != the intent's old_refresh_hash means a
    // write landed without clearing the intent: fail closed.
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 6);
    store.create("id", &stale_oauth_record()).unwrap();
    store
        .open_intent("id", 1, "a-hash-that-does-not-match")
        .unwrap();
    let (eng, _calls) = engine(store, StubAdapter::new("stub"));

    let outcomes = eng.reconcile().await.expect("reconcile");
    assert!(matches!(
        &outcomes[0],
        Reconciliation::NeedsReauth {
            reason: ReauthReason::HashMismatch,
            ..
        }
    ));
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn an_invalid_recovery_probe_clears_the_intent_and_latches_needs_reauth() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 155);
    let id = "oauth:stub";
    let record = stale_oauth_record();
    store.create(id, &record).unwrap();
    let hash =
        crate::store::refresh_token_hash(record.oauth.as_ref().unwrap().refresh_token.expose());
    store.open_intent(id, 1, &hash).unwrap();
    let mut adapter = StubAdapter::new("stub");
    adapter.check = Some(Ok(ValidityOutcome::Invalid));
    let (engine, calls) = engine(store, adapter);
    assert!(matches!(
        engine.reconcile().await.unwrap().as_slice(),
        [Reconciliation::NeedsReauth {
            reason: ReauthReason::CheckInvalid,
            ..
        }]
    ));
    assert!(matches!(
        engine.store().get(id),
        Err(StoreOpError::NeedsReauth)
    ));
    assert_eq!(engine.store().read_intent(id).unwrap(), None);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn admin_overwrite_clears_dangling_intent() {
    // ADD-1: a re-login (admin overwrite with fresh tokens) must clear the dangling
    // intent, so a later reconcile does NOT undo it.
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 7);
    let rec = stale_oauth_record();
    store.create("id", &rec).unwrap();
    let old_hash =
        crate::store::refresh_token_hash(rec.oauth.as_ref().unwrap().refresh_token.expose());
    store.open_intent("id", 1, &old_hash).unwrap();
    // Admin overwrite with fresh tokens (CAS on current payload).
    let cur = store.get("id").unwrap();
    let expect = crate::store::payload_hash(cur.payload.expose());
    let mut fresh = stale_oauth_record();
    fresh.oauth.as_mut().unwrap().refresh_token = "freshly-relogged-in".to_string().into();
    fresh.payload = b"fresh-access".to_vec().into();
    store.overwrite_cas("id", &fresh, &expect).unwrap();
    // The intent must be gone.
    assert!(
        store.read_intent("id").unwrap().is_none(),
        "admin write cleared intent"
    );

    let (eng, _calls) = engine(store, StubAdapter::new("stub"));
    let outcomes = eng.reconcile().await.expect("reconcile");
    assert!(
        outcomes.is_empty(),
        "no dangling intent to reconcile after re-login"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn lease_handover_fences_commit_and_converges_with_a_crash() {
    // The convergence property, in-process: a refresh whose commit is fenced by a
    // newer lease holder leaves EXACTLY the same durable state as a kill-9 before
    // txn2 — a dangling intent + the OLD tokens — and reconciliation leaves it to the next
    // read, with the staged (refreshed) token NEVER visible.
    let (root, d) = tmp_descriptor();
    let store = open_store(&d, 8); // store holds epoch 1
    let rec = stale_oauth_record();
    store.create("id", &rec).unwrap();
    let old_hash =
        crate::store::refresh_token_hash(rec.oauth.as_ref().unwrap().refresh_token.expose());

    // Simulate a newer writer having claimed the database at a higher epoch: bump
    // the persisted fence epoch ABOVE this store's epoch. The next fenced write
    // (the refresh commit, txn2) will be rejected with Fenced — exactly the
    // lease-handover race, set up through the public connection.
    // Open the real intent (txn1) at epoch 1, BEFORE simulating the handover.
    store.open_intent("id", 1, &old_hash).expect("txn1 intent");

    // Simulate a newer writer having claimed the database at a higher epoch: bump
    // the persisted fence epoch ABOVE this store's epoch. The next fenced write
    // (the refresh commit, txn2) will be rejected with Fenced — exactly the
    // lease-handover race.
    store
        .with_raw_conn(|c| c.execute("UPDATE cortexkit_fence SET epoch = 999 WHERE id = 0", []))
        .expect("bump fence epoch above the holder");

    // Now attempt the refresh commit (txn2): it must be Fenced, NOT applied.
    let mut refreshed = stale_oauth_record();
    refreshed.oauth.as_mut().unwrap().access_token =
        "STAGED-must-never-be-served".to_string().into();
    refreshed.payload = b"STAGED-must-never-be-served".to_vec().into();
    match store.commit_refresh(
        "id",
        1,
        &store.credential_incarnation("id").unwrap(),
        &refreshed,
        None,
    ) {
        Err(StoreOpError::Fenced {
            holder_epoch,
            db_epoch,
        }) => {
            assert_eq!(holder_epoch, 1);
            assert_eq!(db_epoch, 999);
        }
        other => panic!("expected Fenced commit, got {other:?}"),
    }

    // Durable state now == kill-9-before-txn2: dangling intent + old tokens at V=1.
    assert!(
        store.read_intent("id").unwrap().is_some(),
        "intent still dangling"
    );
    let still = store.get("id").unwrap();
    assert_eq!(still.record_version, 1, "old version retained");
    assert_eq!(
        still.payload.expose(),
        b"old-access",
        "staged token NOT visible"
    );

    // Reconciliation resolves it identically to the crash case, with the staged token
    // provably never served. (Reconcile writes go through the fence too, which is at epoch
    // 999 here; model the NEW owner by re-opening at the real next epoch.)
    drop(store);
    // Reset the fence to a sane value the reopened store's epoch will exceed: the
    // real lease bump gives epoch 2, but we left 999. Reopen and reconcile under a
    // store whose epoch we make current by clearing the synthetic fence.
    let reopened = open_sqlite(&d).expect("reopen");
    reopened
        .with_conn(|c| c.execute("UPDATE cortexkit_fence SET epoch = 0 WHERE id = 0", []))
        .expect("reset synthetic fence to let the new owner write");
    let new_store =
        EncryptedStore::open(reopened, MasterKey::from_bytes([8u8; MASTER_KEY_LEN])).expect("open");
    let (eng, _calls) = engine(new_store, StubAdapter::new("stub"));
    let outcomes = eng.reconcile().await.expect("reconcile");
    assert!(matches!(
        &outcomes[0],
        Reconciliation::LeftToNextRead { .. }
    ));
    // The staged token was never, at any point, visible.
    assert_eq!(
        eng.store().get("id").unwrap().payload.expose(),
        b"old-access"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A cookie may look stale to a caller that requests a forced refresh, but its only
/// repair path is replacement after the consumer reports authentication failure. The
/// adapter counter proves this branch does not merely return a record after an exchange.
#[tokio::test]
async fn cookie_record_is_never_selected_for_refresh() {
    let (root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 73);
    let payload = b" session=abc=123; preference=space value; ending=%".to_vec();
    store
        .create(
            "cookie:cursor.com",
            &VaultRecord::new_cookie("operator", payload.clone()),
        )
        .expect("create cookie record");
    let (engine, calls) = engine(store, StubAdapter::new("stub"));

    let served = engine
        .get("cookie:cursor.com", None, true)
        .await
        .expect("serve cookie without refresh");
    assert_eq!(
        served.payload.expose(),
        &payload,
        "the cookie is served verbatim"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no adapter call for a cookie"
    );

    let _ = std::fs::remove_dir_all(&root);
}

struct NoAnthropicRefresh;

#[async_trait]
impl RefreshAdapter for NoAnthropicRefresh {
    fn name(&self) -> &str {
        "anthropic"
    }

    fn renewal(&self, credential: &OAuthCredential) -> crate::refresh_adapters::Renewal {
        crate::refresh_adapters::anthropic::AnthropicAdapter::new().renewal(credential)
    }

    async fn refresh(
        &self,
        _credential: &OAuthCredential,
        _http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        panic!("a long-lived record must not call the Anthropic refresh adapter");
    }

    async fn non_mutating_check(
        &self,
        _credential: &OAuthCredential,
        _http: &dyn HttpTransport,
    ) -> Option<Result<ValidityOutcome, RefreshError>> {
        panic!("a long-lived record has no refresh grant to check");
    }
}

fn long_lived_anthropic_record(expires_at_ms: i64) -> VaultRecord {
    let mut record = stale_oauth_record();
    record.refresh_adapter = Some("anthropic".into());
    record.expires_at_ms = Some(expires_at_ms);
    let oauth = record.oauth.as_mut().unwrap();
    oauth.expires_at_ms = Some(expires_at_ms);
    oauth.refresh_token = String::new().into();
    record
}

#[tokio::test]
async fn long_lived_anthropic_reads_serve_stored_record_without_refresh() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 73);
    let fresh = long_lived_anthropic_record(now_ms() + 3_600_000);
    let expired = long_lived_anthropic_record(0);
    store.create("fresh", &fresh).unwrap();
    store.create("expired", &expired).unwrap();
    let eng = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(NoAnthropicRefresh)],
        Arc::new(NoHttp),
    );

    for (id, min_ttl_ms, force_refresh, expected) in [
        ("fresh", None, true, &fresh),
        ("fresh", Some(7_200_000), false, &fresh),
        ("expired", None, false, &expired),
    ] {
        let served = eng
            .get_with_refresh_status(id, min_ttl_ms, force_refresh)
            .await
            .expect("serve the stored token without an exchange");
        assert_eq!(&served.record, expected);
        assert!(!served.refreshed_for_min_ttl);
        assert!(served.refresh_deferred_until_ms.is_none());
    }
}

/// Earlier versions stored an end date for a login also under the id of another provider, and
/// didn't note whose login a record is. After the upgrade a read, `ck auth usable`, health
/// and the lists must agree on such a store.
#[tokio::test]
async fn a_store_from_before_the_vault_noted_the_provider_is_right_for_every_reader() {
    use crate::store::{list_meta_read_only, RecordState};
    use crate::usable::{open_store_read_only, scan, Usability};

    const END: i64 = 1_924_992_000_000;
    // The id, the login under it, and whether its date may stay.
    let logins = [
        ("oauth:anthropic:work", "devin", false),
        ("oauth:digitalocean:work", "anthropic", false),
        ("oauth:devin", "devin", true),
        ("a name of my own", "devin", true),
        ("my claude", "anthropic", true),
    ];
    let (root, descriptor) = tmp_descriptor();
    let key = || MasterKey::from_bytes([75; MASTER_KEY_LEN]);
    {
        // Not the ready-made store: that one already has every schema step.
        let sqlite = open_sqlite(&descriptor).unwrap();
        crate::store::migrate_through_for_test(&sqlite, 90).unwrap();
        let store = EncryptedStore::open(sqlite, key()).unwrap();
        for (id, adapter, _) in logins {
            let mut record = stale_oauth_record();
            record.refresh_adapter = Some(adapter.into());
            record.expires_at_ms = Some(END);
            let oauth = record.oauth.as_mut().unwrap();
            oauth.expires_at_ms = Some(END);
            oauth.refresh_token = String::new().into();
            store.create(id, &record).unwrap();
        }
        store
            .with_raw_conn(|conn| {
                conn.execute_batch(&format!(
                    "INSERT OR REPLACE INTO credential_token_ends
                       (credential_id, incarnation, record_version, ends_at_ms)
                     SELECT credential_id, incarnation, record_version, {END} FROM credentials;
                     INSERT OR REPLACE INTO settings (name, value, updated_at_ms)
                     VALUES ('token_ends.filled', '1', 0);"
                ))
            })
            .unwrap();
    }

    let store = open_store(&descriptor, 75);
    // Nothing is known yet, so nothing is claimed.
    let unknown = store.health_snapshot_at(END);
    assert_eq!((unknown.active, unknown.token_ends_soon), (5, 0));
    assert_eq!(store.fill_in_token_ends().unwrap(), 3);
    assert_eq!(store.fill_in_token_ends().unwrap(), 0);

    let list = list_meta_read_only(&root.join("store.db")).unwrap();
    for (id, adapter, keeps_date) in logins {
        let row = &list.iter().find(|(listed, _)| listed == id).unwrap().1;
        assert_eq!(row.refresh_adapter.as_deref(), Some(adapter), "{id}");
        assert_eq!(row.token_ends_at_ms, keeps_date.then_some(END), "{id}");
    }
    let rows = scan(
        &open_store_read_only(&root.join("store.db")).unwrap(),
        &key(),
    )
    .unwrap();
    for (id, adapter, _) in logins {
        let row = rows.iter().find(|row| row.credential_id == id).unwrap();
        assert_eq!(row.refresh_adapter.as_deref(), Some(adapter), "{id}");
        let expected = if adapter == "anthropic" {
            Usability::ServedUntilRefused { ends_at_ms: END }
        } else {
            Usability::SignInEnds { ends_at_ms: END }
        };
        assert_eq!(row.usability, expected, "{id}");
    }

    let before = store.health_snapshot_at(END - 1);
    assert_eq!((before.active, before.needs_reauth), (5, 0));
    assert_eq!(before.token_ends_soon_ids, ["my claude"]);
    let ended = store.health_snapshot_at(END);
    assert_eq!(ended.active, 3);
    assert_eq!(ended.needs_reauth_ids, ["a name of my own", "oauth:devin"]);
    assert_eq!(
        ended.ids_without_provider,
        ["a name of my own".to_owned()].into()
    );

    let eng = RefreshEngine::new(
        Arc::new(store),
        crate::refresh_adapters::registered_refresh_adapters(Default::default()),
        Arc::new(NoHttp),
    )
    .with_expiry_clock(Arc::new(|| END));
    for (id, adapter, _) in logins {
        let read = eng.get(id, None, false).await;
        if adapter == "anthropic" {
            assert!(read.is_ok(), "{id}");
        } else {
            assert!(
                matches!(read, Err(EngineError::Store(StoreOpError::NeedsReauth))),
                "{id}"
            );
        }
    }
    // The refused reads wrote nothing: the clock may be wrong.
    let read = eng.store().health_snapshot_at(END);
    assert_eq!(read.needs_reauth_ids, ended.needs_reauth_ids);
    // Once a provider has refused the login whose id is wrong, health names it as well. Its
    // advice still names no provider.
    eng.store().invalidate("oauth:anthropic:work").unwrap();
    let read = eng.store().health_snapshot_at(END);
    assert_eq!(
        read.needs_reauth_ids,
        ["a name of my own", "oauth:anthropic:work", "oauth:devin"]
    );
    assert_eq!(
        read.ids_without_provider,
        ["a name of my own", "oauth:anthropic:work"]
            .map(str::to_owned)
            .into()
    );
    assert_eq!(
        eng.store().meta("my claude").unwrap().state,
        RecordState::Active
    );
}

#[tokio::test]
async fn an_mcp_login_without_a_refresh_token_ends_with_its_token_or_at_a_401() {
    use crate::store::RecordState;

    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 75);
    let record = |expires_at_ms: Option<i64>| {
        let mut record = stale_oauth_record();
        record.refresh_adapter = Some("mcp".into());
        record.resource = Some("https://mcp.example.test/mcp".into());
        record.expires_at_ms = expires_at_ms;
        let oauth = record.oauth.as_mut().unwrap();
        oauth.expires_at_ms = expires_at_ms;
        oauth.refresh_token = String::new().into();
        record
    };
    let (fresh, ended, open) = ("oauth:mcp:fresh", "oauth:mcp:ended", "oauth:mcp:open");
    store
        .create(fresh, &record(Some(now_ms() + 3_600_000)))
        .unwrap();
    store.create(ended, &record(Some(now_ms()))).unwrap();
    store.create(open, &record(None)).unwrap();
    // The login that has ended needs a new sign-in before anything has read it.
    let health = store.health_snapshot();
    assert_eq!((health.active, health.needs_reauth), (2, 1));
    assert_eq!(health.needs_reauth_ids, [ended]);
    assert_eq!(health.token_ends_soon, 0);

    let eng = RefreshEngine::new(
        Arc::new(store),
        crate::refresh_adapters::registered_refresh_adapters(Default::default()),
        Arc::new(NoHttp),
    )
    .with_clock(clock_past_report_cooldown());
    let needs_reauth = |result: Result<VaultRecord, EngineError>| {
        matches!(result, Err(EngineError::Store(StoreOpError::NeedsReauth)))
    };
    assert!(eng.get(fresh, None, true).await.is_ok());
    assert!(needs_reauth(eng.get(ended, None, false).await));
    assert_eq!(eng.store().meta(ended).unwrap().state, RecordState::Active);
    // Without a known end, only the server's refusal ends it.
    assert!(eng.get(open, Some(i64::MAX), true).await.is_ok());
    report_stale(eng.store(), open, 1);
    assert!(needs_reauth(eng.get(open, None, false).await));
    for (id, state) in [
        (fresh, RecordState::Active),
        (ended, RecordState::Active),
        (open, RecordState::NeedsReauth),
    ] {
        assert_eq!(eng.store().meta(id).unwrap().state, state, "{id}");
    }
}

/// A program may ask for a fresh token at any time. That must not end a login which the
/// provider still accepts, only because the vault can't renew it.
#[tokio::test]
async fn a_forced_read_never_ends_a_valid_login_that_cannot_be_renewed() {
    use crate::store::RecordState;

    let adapters = crate::refresh_adapters::registered_refresh_adapters(Default::default());
    let names: Vec<_> = adapters
        .iter()
        .filter(|adapter| !adapter.can_refresh())
        .map(|adapter| adapter.name().to_owned())
        .collect();
    assert_eq!(names, ["devin", "digitalocean"]);
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 74);
    let record = |adapter: &str, expires_at_ms: i64| {
        let mut record = stale_oauth_record();
        record.refresh_adapter = Some(adapter.into());
        record.expires_at_ms = Some(expires_at_ms);
        record.oauth.as_mut().unwrap().expires_at_ms = Some(expires_at_ms);
        record
    };
    let in_300_days = now_ms() + 300 * 24 * 3_600_000;
    for name in &names {
        store.create(name, &record(name, in_300_days)).unwrap();
        store
            .create(&format!("{name}:ended"), &record(name, now_ms()))
            .unwrap();
    }
    let ahead = Arc::new(AtomicBool::new(false));
    let clock = Arc::clone(&ahead);
    let eng = RefreshEngine::new(Arc::new(store), adapters, Arc::new(NoHttp)).with_expiry_clock(
        Arc::new(move || {
            let year_ms = 365 * 24 * 3_600_000;
            now_ms() + i64::from(clock.load(Ordering::SeqCst)) * year_ms
        }),
    );
    for name in &names {
        for (min_ttl_ms, force_refresh) in [(None, true), (Some(i64::MAX), false)] {
            let served = eng.get(name, min_ttl_ms, force_refresh).await.unwrap();
            assert_eq!(served, record(name, in_300_days), "{name}");
        }
        let state = |id: &str| eng.store().meta(id).unwrap().state;
        assert_eq!(state(name), RecordState::Active, "{name}");

        // Once the token has ended, every program is told to sign in again. The clock can be
        // wrong, so nothing is written.
        let ended = format!("{name}:ended");
        ahead.store(true, Ordering::SeqCst);
        for id in [name, &ended] {
            assert!(matches!(
                eng.get(id, None, false).await,
                Err(EngineError::Store(StoreOpError::NeedsReauth))
            ));
            assert_eq!(state(id), RecordState::Active, "{id}");
        }
        ahead.store(false, Ordering::SeqCst);
        assert!(eng.get(name, None, false).await.is_ok(), "{name}");
        assert!(eng.get(&ended, None, false).await.is_err(), "{name}");
    }
    assert!(eng.store().recent_auth_events(10).unwrap().is_empty());
}

#[tokio::test]
async fn long_lived_anthropic_latches_needs_reauth_after_a_401_report() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 73);
    let record = long_lived_anthropic_record(now_ms() + 3_600_000);
    store.create("id", &record).unwrap();
    report_stale(&store, "id", record.record_version);
    let eng = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(NoAnthropicRefresh)],
        Arc::new(NoHttp),
    )
    .with_clock(clock_past_report_cooldown());

    assert!(matches!(
        eng.get("id", None, false).await,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
    assert_eq!(
        eng.store().meta("id").unwrap().state,
        crate::store::RecordState::NeedsReauth
    );
}

#[tokio::test]
async fn long_lived_anthropic_reconciles_old_intent_without_adapter_check() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 73);
    let record = long_lived_anthropic_record(now_ms() + 3_600_000);
    store.create("id", &record).unwrap();
    let old_hash = crate::store::refresh_token_hash("");
    store
        .open_intent("id", record.record_version, &old_hash)
        .unwrap();
    let eng = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(NoAnthropicRefresh)],
        Arc::new(NoHttp),
    );

    let outcomes = eng.reconcile().await.unwrap();
    assert!(matches!(
        outcomes.as_slice(),
        [Reconciliation::LeftToNextRead { .. }]
    ));
    assert!(eng.store().read_intent("id").unwrap().is_none());
    // Nothing renews such a login, so there is no failed renewal to record.
    assert!(eng.store().recent_auth_events(10).unwrap().is_empty());
    assert_eq!(eng.get("id", None, false).await.unwrap(), record);
}

#[tokio::test]
async fn long_lived_exclusion_does_not_change_other_oauth_refreshes() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 73);
    let mut other_without_refresh_token = long_lived_anthropic_record(0);
    other_without_refresh_token.refresh_adapter = Some("stub".into());
    store.create("other", &other_without_refresh_token).unwrap();
    let mut anthropic_with_refresh_token = stale_oauth_record();
    anthropic_with_refresh_token.refresh_adapter = Some("anthropic".into());
    store
        .create("anthropic", &anthropic_with_refresh_token)
        .unwrap();
    let other_adapter = StubAdapter::new("stub");
    let anthropic_adapter = StubAdapter::new("anthropic");
    let other_calls = other_adapter.calls.clone();
    let anthropic_calls = anthropic_adapter.calls.clone();
    let eng = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(other_adapter), Arc::new(anthropic_adapter)],
        Arc::new(NoHttp),
    );

    for id in ["other", "anthropic"] {
        let served = eng.get(id, None, false).await.unwrap();
        assert_eq!(served.record_version, 2);
        assert_eq!(
            served.oauth.unwrap().access_token.expose(),
            "refreshed-access"
        );
    }
    assert_eq!(other_calls.load(Ordering::SeqCst), 1);
    assert_eq!(anthropic_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reconciliation_isolates_decrypt_and_decode_failures_and_continues() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 161);
    let record = stale_oauth_record();
    let hash =
        crate::store::refresh_token_hash(record.oauth.as_ref().unwrap().refresh_token.expose());
    for id in ["a-decrypt", "b-decode", "c-good"] {
        store.create(id, &record).unwrap();
        store.open_intent(id, 1, &hash).unwrap();
    }
    let malformed = crate::envelope::seal(
        &MasterKey::from_bytes([161; MASTER_KEY_LEN]),
        b"not a record",
        &crate::envelope::RecordBinding {
            credential_id: "b-decode",
            record_version: 1,
        },
    )
    .unwrap();
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET envelope = X'00' WHERE credential_id = 'a-decrypt'",
                [],
            )?;
            conn.execute(
                "UPDATE credentials SET envelope = ?1 WHERE credential_id = 'b-decode'",
                [malformed],
            )?;
            Ok(())
        })
        .unwrap();
    let mut adapter = StubAdapter::new("stub");
    adapter.check = Some(Ok(ValidityOutcome::Valid));
    let (engine, calls) = engine(store, adapter);
    let outcomes = engine
        .reconcile()
        .await
        .expect("damaged records must not abort boot");
    assert_eq!(outcomes.len(), 3);
    for id in ["a-decrypt", "b-decode"] {
        assert!(outcomes.iter().any(|outcome| matches!(outcome, Reconciliation::OrphanCleared { credential_id } if credential_id == id)));
        assert_eq!(
            engine.store().meta(id).unwrap().state,
            crate::record::RecordState::Corrupt
        );
        assert!(engine.store().read_intent(id).unwrap().is_none());
    }
    assert!(outcomes.iter().any(|outcome| matches!(outcome, Reconciliation::ClearedValid { credential_id } if credential_id == "c-good")));
    assert!(engine.store().read_intent("c-good").unwrap().is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

struct PlanHttp {
    posts: crate::refresh_adapters::fixture::FixtureTransport,
    profiles: Mutex<VecDeque<Result<crate::refresh_adapters::HttpResponse, RefreshError>>>,
    observed: tokio::sync::Notify,
    hung: bool,
}

#[async_trait]
impl HttpTransport for PlanHttp {
    async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<crate::refresh_adapters::HttpResponse, RefreshError> {
        self.posts.post(url, headers, content_type, body).await
    }
    async fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<crate::refresh_adapters::HttpResponse, RefreshError> {
        assert_eq!(url, crate::plan_detection::PROFILE_URL);
        assert_eq!(
            headers,
            &[("Authorization", "Bearer sk-ant-oat01-new-access")]
        );
        self.observed.notify_one();
        if self.hung {
            std::future::pending().await
        } else {
            self.profiles
                .lock()
                .unwrap()
                .pop_front()
                .expect("configured profile response")
        }
    }
}

fn plan_http(
    profiles: Vec<Result<crate::refresh_adapters::HttpResponse, RefreshError>>,
    count: usize,
    hung: bool,
) -> Arc<PlanHttp> {
    Arc::new(PlanHttp {
        posts: crate::refresh_adapters::fixture::FixtureTransport::new(
            (0..count)
                .map(|_| {
                    Ok(crate::refresh_adapters::HttpResponse {
                        status: 200,
                        body: crate::plan_detection::tests::ANTHROPIC_TOKENS.to_vec(),
                    })
                })
                .collect(),
        ),
        profiles: Mutex::new(profiles.into()),
        observed: tokio::sync::Notify::new(),
        hung,
    })
}

fn anthropic_plan_record() -> VaultRecord {
    let mut record = stale_oauth_record();
    record.refresh_adapter = Some("anthropic".into());
    record.identity.account_id = Some("account".into());
    record.detected_plan = Some(crate::plan_detection::DetectedPlan {
        tier: Some("max_5x".into()),
        raw: Some("default_claude_max_5x".into()),
        observed_at_ms: 1,
    });
    record
}

#[tokio::test]
async fn anthropic_profile_failure_keeps_refresh_green_and_old_detected_value() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 191);
    let before = anthropic_plan_record();
    store.create("oauth:anthropic", &before).unwrap();
    let http = plan_http(
        vec![
            Err(RefreshError::Transport("offline".into())),
            Ok(crate::refresh_adapters::HttpResponse {
                status: 503,
                body: vec![],
            }),
            Ok(crate::refresh_adapters::HttpResponse {
                status: 200,
                body: b"invalid".to_vec(),
            }),
        ],
        3,
        false,
    );
    let engine = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(
            crate::refresh_adapters::anthropic::AnthropicAdapter::new(),
        )],
        http.clone(),
    );
    for version in 2..=4 {
        let record = engine.get("oauth:anthropic", None, true).await.unwrap();
        engine.wait_for_plan_observation_for_test().await;
        assert_eq!(record.record_version, version);
        assert_eq!(record.detected_plan, before.detected_plan);
        assert_eq!(
            engine
                .store()
                .get("oauth:anthropic")
                .unwrap()
                .record_version,
            version
        );
        assert!(engine.store().list_intents().unwrap().is_empty());
    }
}

#[tokio::test]
async fn hung_anthropic_profile_does_not_delay_refresh_or_bump_version() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 192);
    store
        .create("oauth:anthropic", &anthropic_plan_record())
        .unwrap();
    let http = plan_http(vec![], 1, true);
    let engine = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(
            crate::refresh_adapters::anthropic::AnthropicAdapter::new(),
        )],
        http.clone(),
    );
    let record = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        engine.get("oauth:anthropic", None, true),
    )
    .await
    .expect("profile must not hold token availability")
    .unwrap();
    http.observed.notified().await;
    assert_eq!(record.record_version, 2);
    assert_eq!(engine.store().get("oauth:anthropic").unwrap(), record);
}

#[tokio::test]
async fn anthropic_refresh_returns_only_committed_unmapped_plan_observations() {
    for (raw, organization_type, unknown) in [
        (
            Some("default_claude_ultra"),
            None,
            Some("default_claude_ultra"),
        ),
        (Some("default_claude_max_20x"), None, None),
        (
            Some("default_claude_max_5x"),
            Some("claude_team"),
            Some("claude_team"),
        ),
        (
            Some("default_claude_max_5x"),
            Some("claude_enterprise"),
            None,
        ),
        (None, None, None),
    ] {
        let (_root, descriptor) = tmp_descriptor();
        let store = open_store(&descriptor, 197);
        let id = "oauth:anthropic:x";
        store.create(id, &anthropic_plan_record()).unwrap();
        let http = plan_http(
            vec![
                Ok(crate::refresh_adapters::HttpResponse {
                    status: 200,
                    body: serde_json::to_vec(&serde_json::json!({
                        "organization": {
                            "rate_limit_tier": raw,
                            "organization_type": organization_type,
                        }
                    }))
                    .unwrap(),
                }),
                Err(RefreshError::Transport("offline".into())),
            ],
            2,
            false,
        );
        let engine = RefreshEngine::new(
            Arc::new(store),
            vec![Arc::new(
                crate::refresh_adapters::anthropic::AnthropicAdapter::new(),
            )],
            http.clone(),
        );
        let first = engine
            .get_with_refresh_status(id, None, true)
            .await
            .unwrap();
        assert_eq!(first.unmapped_plan, None, "profile has not committed yet");
        engine.wait_for_plan_observation_for_test().await;
        let second = engine
            .get_with_refresh_status(id, None, true)
            .await
            .unwrap();
        engine.wait_for_plan_observation_for_test().await;
        assert_eq!(second.record.record_version, 3);
        assert_eq!(
            second.unmapped_plan,
            unknown.map(|raw| crate::engine::UnmappedPlanObservation {
                credential_id: id.into(),
                provider: "anthropic",
                raw: raw.into(),
            })
        );
        assert_eq!(engine.store().get(id).unwrap(), second.record);
        let fresh = engine
            .get_with_refresh_status(id, None, false)
            .await
            .unwrap();
        assert_eq!(
            fresh.unmapped_plan, None,
            "a fresh read is not a refresh observation"
        );
    }
}

#[tokio::test]
async fn anthropic_profile_lands_on_next_refresh_without_extra_version_bump() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 193);
    store
        .create("oauth:anthropic", &anthropic_plan_record())
        .unwrap();
    let http = plan_http(
        vec![
            Ok(crate::refresh_adapters::HttpResponse {
                status: 200,
                body: crate::plan_detection::tests::PROFILE.to_vec(),
            }),
            Err(RefreshError::Transport("offline".into())),
        ],
        2,
        false,
    );
    let engine = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(
            crate::refresh_adapters::anthropic::AnthropicAdapter::new(),
        )],
        http.clone(),
    );
    let first = engine.get("oauth:anthropic", None, true).await.unwrap();
    engine.wait_for_plan_observation_for_test().await;
    assert_eq!(first.record_version, 2);
    assert_eq!(
        first.detected_plan.as_ref().unwrap().tier.as_deref(),
        Some("max_5x")
    );
    assert_eq!(
        engine.store().get("oauth:anthropic").unwrap(),
        first,
        "observation must not write"
    );
    let second = engine.get("oauth:anthropic", None, true).await.unwrap();
    engine.wait_for_plan_observation_for_test().await;
    assert_eq!(second.record_version, 3);
    assert_eq!(
        second.detected_plan.as_ref().unwrap().tier.as_deref(),
        Some("max_20x")
    );
    assert_eq!(engine.store().get("oauth:anthropic").unwrap(), second);
}

#[tokio::test]
async fn anthropic_profile_survives_restart_until_next_refresh_without_extra_version_bump() {
    const PERSON: &str = "aaaaaaaa-2222-4333-8444-555555555555";
    const ORGANIZATION: &str = "bbbbbbbb-7777-4888-9999-000000000000";
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 196);
    let mut before = anthropic_plan_record();
    before.identity.account_id = Some(PERSON.into());
    store.create("oauth:anthropic", &before).unwrap();
    let mut profile: serde_json::Value =
        serde_json::from_slice(crate::plan_detection::tests::PROFILE).unwrap();
    profile["account"] = serde_json::json!({"uuid": PERSON});
    profile["organization"]["uuid"] = serde_json::json!(ORGANIZATION);
    let http = plan_http(
        vec![
            Ok(crate::refresh_adapters::HttpResponse {
                status: 200,
                body: serde_json::to_vec(&profile).unwrap(),
            }),
            Err(RefreshError::Transport("offline".into())),
        ],
        2,
        false,
    );
    let engine = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(
            crate::refresh_adapters::anthropic::AnthropicAdapter::new(),
        )],
        http.clone(),
    );
    let first = engine.get("oauth:anthropic", None, true).await.unwrap();
    engine.wait_for_plan_observation_for_test().await;
    assert_eq!(first.record_version, 2);
    assert_eq!(first.detected_plan, before.detected_plan);
    assert_eq!(first.identity, before.identity);
    assert_eq!(engine.store().get("oauth:anthropic").unwrap(), first);
    assert_eq!(
        engine
            .store()
            .with_raw_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM held_detected_plans", [], |row| {
                    crate::store::get_sql_uint::<usize>(row, 0)
                })
            })
            .unwrap(),
        1,
        "the profile must be durable before simulating a restart"
    );
    drop(engine);

    let engine = RefreshEngine::new(
        Arc::new(open_store(&descriptor, 196)),
        vec![Arc::new(
            crate::refresh_adapters::anthropic::AnthropicAdapter::new(),
        )],
        http.clone(),
    );
    assert_eq!(engine.store().get("oauth:anthropic").unwrap(), first);
    let second = engine.get("oauth:anthropic", None, true).await.unwrap();
    engine.wait_for_plan_observation_for_test().await;
    assert_eq!(second.record_version, 3);
    assert_eq!(
        second.identity.account_id,
        Some(format!("{PERSON}:{ORGANIZATION}"))
    );
    assert_eq!(second.identity.person_id.as_deref(), Some(PERSON));
    assert_eq!(second.identity.org_id.as_deref(), Some(ORGANIZATION));
    assert!(engine
        .store()
        .read_audit(None)
        .unwrap()
        .iter()
        .any(|entry| entry.op == "set_identity" && entry.actor == "vault"));
    assert_eq!(
        second.detected_plan.as_ref().unwrap().tier.as_deref(),
        Some("max_20x")
    );
    assert_eq!(engine.store().get("oauth:anthropic").unwrap(), second);
}

#[tokio::test]
async fn anthropic_held_plan_write_failure_does_not_fail_or_add_a_refresh_commit() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 197);
    store
        .create("oauth:anthropic", &anthropic_plan_record())
        .unwrap();
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER fail_held_plan BEFORE INSERT ON held_detected_plans BEGIN \
         SELECT RAISE(FAIL, 'held plan unavailable'); END;",
            )
        })
        .unwrap();
    let http = plan_http(
        vec![
            Ok(crate::refresh_adapters::HttpResponse {
                status: 200,
                body: crate::plan_detection::tests::PROFILE.to_vec(),
            }),
            Err(RefreshError::Transport("offline".into())),
        ],
        2,
        false,
    );
    let engine = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(
            crate::refresh_adapters::anthropic::AnthropicAdapter::new(),
        )],
        http.clone(),
    );
    for version in 2..=3 {
        let record = engine.get("oauth:anthropic", None, true).await.unwrap();
        engine.wait_for_plan_observation_for_test().await;
        assert_eq!(record.record_version, version);
        assert_eq!(record.detected_plan, anthropic_plan_record().detected_plan);
        assert_eq!(engine.store().get("oauth:anthropic").unwrap(), record);
        assert!(engine.store().list_intents().unwrap().is_empty());
    }
    assert_eq!(
        engine.store().read_audit(None).unwrap().len(),
        3,
        "create and two refreshes only"
    );
}

#[tokio::test]
async fn held_anthropic_profile_cannot_follow_an_account_replacement() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 194);
    store
        .create("oauth:anthropic", &anthropic_plan_record())
        .unwrap();
    let http = plan_http(
        vec![
            Ok(crate::refresh_adapters::HttpResponse {
                status: 200,
                body: crate::plan_detection::tests::PROFILE.to_vec(),
            }),
            Err(RefreshError::Transport("offline".into())),
        ],
        2,
        false,
    );
    let engine = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(
            crate::refresh_adapters::anthropic::AnthropicAdapter::new(),
        )],
        http.clone(),
    );
    let mut first = engine.get("oauth:anthropic", None, true).await.unwrap();
    engine.wait_for_plan_observation_for_test().await;
    first.identity.account_id = Some("other".into());
    engine
        .store()
        .overwrite_unconditional_audited(
            "oauth:anthropic",
            &first,
            AuditCtx::admin(AuditOp::Import),
        )
        .unwrap();
    let next = engine.get("oauth:anthropic", None, true).await.unwrap();
    engine.wait_for_plan_observation_for_test().await;
    assert_eq!(next.record_version, 4);
    assert_eq!(next.detected_plan, None);
}

#[tokio::test]
async fn chatgpt_refresh_detects_each_new_token_in_the_token_commit() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 195);
    let mut old = stale_oauth_record();
    old.refresh_adapter = Some("openai".into());
    store.create("chatgpt:openai", &old).unwrap();
    let http = Arc::new(crate::refresh_adapters::fixture::FixtureTransport::new([Some("pro"), Some("prolite"), Some("future"), None].into_iter().map(|tier| Ok(crate::refresh_adapters::HttpResponse { status: 200, body: serde_json::to_vec(&serde_json::json!({"access_token":crate::plan_detection::tests::jwt(tier), "refresh_token":"refresh", "expires_in":864000})).unwrap() })).collect()));
    let engine = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(
            crate::refresh_adapters::openai::OpenAiAdapter::new(),
        )],
        http.clone(),
    );
    for (index, tier) in [Some("pro_200"), Some("pro_100"), None, None]
        .into_iter()
        .enumerate()
    {
        let served = engine
            .get_with_refresh_status("chatgpt:openai", None, true)
            .await
            .unwrap();
        assert_eq!(
            served.unmapped_plan,
            if index == 2 {
                Some(crate::engine::UnmappedPlanObservation {
                    credential_id: "chatgpt:openai".into(),
                    provider: "chatgpt",
                    raw: "future".into(),
                })
            } else {
                None
            }
        );
        let record = served.record;
        assert_eq!(record.record_version, index as u64 + 2);
        assert_eq!(record.detected_plan.as_ref().unwrap().tier.as_deref(), tier);
    }
    assert_eq!(http.requests().len(), 4, "no profile calls for ChatGPT");
}

#[tokio::test]
async fn xai_refresh_follows_the_new_token_and_a_hand_set_plan_wins() {
    use crate::plan_detection::{effective_plan, tests::xai_jwt};
    use serde_json::json;

    const ID: &str = "oauth:xai";
    let steps = [
        (Some(json!(1)), Some("supergrok"), None),
        (Some(json!(5)), Some("supergrok_heavy"), None),
        (Some(json!(2)), None, Some("2")),
        (Some(json!(6)), Some("supergrok_lite"), None),
        (None, None, None),
    ];
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 198);
    let mut old = stale_oauth_record();
    old.refresh_adapter = Some("xai".into());
    store.create(ID, &old).unwrap();
    let http = Arc::new(crate::refresh_adapters::fixture::FixtureTransport::new(
        steps
            .iter()
            .map(|(claim, _, _)| {
                Ok(crate::refresh_adapters::HttpResponse {
                    status: 200,
                    body: serde_json::to_vec(&json!({
                        "access_token": xai_jwt(claim.clone()),
                        "expires_in": 21600,
                    }))
                    .unwrap(),
                })
            })
            .collect(),
    ));
    let engine = RefreshEngine::new(
        Arc::new(store),
        vec![Arc::new(crate::refresh_adapters::xai::XaiAdapter::new())],
        http.clone(),
    );
    let effective = |record: &VaultRecord| {
        effective_plan(
            engine.store().meta(ID).unwrap().plan_tier,
            record.detected_plan.as_ref(),
        )
    };
    for (claim, tier, unmapped) in steps {
        let served = engine
            .get_with_refresh_status(ID, None, true)
            .await
            .unwrap();
        let plan = served.record.detected_plan.as_ref().unwrap();
        assert_eq!(plan.tier.as_deref(), tier, "{claim:?}");
        assert_eq!(
            served.unmapped_plan,
            unmapped.map(|raw| crate::engine::UnmappedPlanObservation {
                credential_id: ID.into(),
                provider: "xai",
                raw: raw.into(),
            }),
            "{claim:?}"
        );
        assert_eq!(engine.store().get(ID).unwrap(), served.record);
        engine
            .store()
            .set_plan_audited(ID, Some("x_premium"), AuditCtx::admin(AuditOp::SetPlan))
            .unwrap();
        assert_eq!(
            effective(&served.record),
            (Some("x_premium".into()), Some("operator".into())),
            "{claim:?}"
        );
        engine
            .store()
            .set_plan_audited(ID, None, AuditCtx::admin(AuditOp::SetPlan))
            .unwrap();
        assert_eq!(effective(&served.record).0.as_deref(), tier, "{claim:?}");
    }
    assert_eq!(http.requests().len(), 5, "the plan needs no extra request");
}

#[tokio::test]
async fn incarnation_refresh_reread_refuses_a_recreated_id() {
    let (_root, descriptor) = tmp_descriptor();
    let store = Arc::new(open_store(&descriptor, 42));
    let record = stale_oauth_record();
    store.create("oauth:stub", &record).unwrap();
    // A version change alone must not make this read accept a recreated row as
    // another refresh's successful result.
    store
        .overwrite_unconditional_audited("oauth:stub", &record, AuditCtx::admin(AuditOp::Overwrite))
        .unwrap();
    let adapter = Arc::new(StubAdapter::new("stub"));
    let engine = RefreshEngine::new(Arc::clone(&store), vec![adapter.clone()], Arc::new(NoHttp));
    let writer = Arc::clone(&store);
    engine.set_after_snapshot_hook(move || {
        writer
            .remove_audited("oauth:stub", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        writer.create("oauth:stub", &record).unwrap();
    });
    assert!(matches!(
        engine.get("oauth:stub", None, false).await,
        Err(EngineError::Store(StoreOpError::NotFound))
    ));
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.get("oauth:stub").unwrap().record_version, 1);
}

#[tokio::test]
async fn incarnation_stale_static_read_does_not_latch_a_recreated_id() {
    let (_root, descriptor) = tmp_descriptor();
    let store = Arc::new(open_store(&descriptor, 42));
    let record = VaultRecord::new_static(
        crate::record::CredentialKind::ApiKey,
        "operator",
        b"dummy".to_vec(),
        None,
    );
    store.create("apikey:stub", &record).unwrap();
    report_stale(&store, "apikey:stub", 1);
    let engine = RefreshEngine::new(Arc::clone(&store), Vec::new(), Arc::new(NoHttp));
    let writer = Arc::clone(&store);
    engine.set_after_snapshot_hook(move || {
        writer
            .remove_audited("apikey:stub", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        writer.create("apikey:stub", &record).unwrap();
    });
    assert!(matches!(
        engine.get("apikey:stub", None, false).await,
        Err(EngineError::Store(StoreOpError::NotFound))
    ));
    assert_eq!(
        store.meta("apikey:stub").unwrap().state,
        crate::store::RecordState::Active
    );
}

/// Refuse to save new tokens until [`allow_saves`], as a store fault would.
fn refuse_saves(store: &EncryptedStore) {
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER refuse_saves BEFORE UPDATE OF envelope ON credentials \
                 BEGIN SELECT RAISE(ABORT, 'fixture store fault'); END;",
            )
        })
        .unwrap();
}

fn allow_saves(store: &EncryptedStore) {
    store
        .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER refuse_saves"))
        .unwrap();
}

/// The provider has already replaced the token, so dropping the new one after one
/// failed save would end the login. The tries stop short of ten seconds.
#[tokio::test(start_paused = true)]
async fn new_tokens_refused_by_the_store_are_saved_again_for_up_to_ten_seconds() {
    // Tries start every 250 ms, so the last one starts after 9,750 ms.
    for (fault_ms, saved) in [(100, true), (9_700, true), (9_800, false)] {
        let (_root, descriptor) = tmp_descriptor();
        let (engine, calls) = engine(open_store(&descriptor, 60), StubAdapter::new("stub"));
        let store = engine.store().clone();
        store.create("oauth:x", &stale_oauth_record()).unwrap();
        refuse_saves(&store);
        let repair = tokio::spawn({
            let store = store.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_millis(fault_ms)).await;
                allow_saves(&store);
            }
        });
        let started = tokio::time::Instant::now();
        let read = engine.get("oauth:x", None, false).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "{fault_ms}");
        if saved {
            assert!(read.unwrap().oauth.unwrap().refresh_token.expose() == "rotated-refresh");
            assert!(!engine.renewal_lost("oauth:x").unwrap(), "{fault_ms}");
        } else {
            assert!(
                matches!(read, Err(EngineError::Store(StoreOpError::Store(_)))),
                "{fault_ms}"
            );
            assert!(started.elapsed() <= crate::engine::SAVE_RETRY_LIMIT);
            repair.await.unwrap();
            assert!(engine.renewal_lost("oauth:x").unwrap());
            assert!(matches!(
                engine.get("oauth:x", None, false).await,
                Err(EngineError::Store(StoreOpError::NeedsReauth))
            ));
            continue;
        }
        repair.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn finishing_renewals_waits_for_the_limit_and_refuses_new_ones() {
    for (answer_ms, left) in [(999, 0), (1_001, 1)] {
        let (_root, descriptor) = tmp_descriptor();
        let gate = ProviderGate::default();
        let mut adapter = StubAdapter::new("stub");
        adapter.paused = Some(gate.clone());
        let (engine, calls) = engine(open_store(&descriptor, 61), adapter);
        engine
            .store()
            .create("oauth:x", &stale_oauth_record())
            .unwrap();
        engine
            .store()
            .create("oauth:y", &stale_oauth_record())
            .unwrap();
        let reader = tokio::spawn({
            let engine = engine.clone();
            async move { engine.get("oauth:x", None, false).await }
        });
        gate.entered.notified().await;
        assert!(
            !engine.renewal_lost("oauth:x").unwrap(),
            "a running renewal owns its intent"
        );
        let service = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(answer_ms)).await;
            gate.release.notify_one();
        });
        assert_eq!(
            engine
                .finish_renewals(std::time::Duration::from_secs(1))
                .await,
            left,
            "{answer_ms}"
        );
        assert!(matches!(
            engine.get("oauth:y", None, false).await,
            Err(EngineError::RefreshFailed(RefreshError::Transport(_)))
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!engine.renewal_lost("oauth:y").unwrap());
        service.await.unwrap();
        reader.await.unwrap().unwrap();
    }
}
