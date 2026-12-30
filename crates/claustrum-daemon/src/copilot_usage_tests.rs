use super::*;
use credentials_core::refresh_adapters::{HttpResponse, HttpTransport, RefreshError};
use credentials_core::OAuthCredential;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use tokio::sync::Notify;

const ID: &str = "copilot:github";
const START: i64 = 1_782_864_000_000;
const DURABLE: &str = "fixture-github-sign-in";
const BEARER: &str = "fixture-copilot-bearer";
const PREMIUM: &str = r#"{"login":"fixture-user","copilot_plan":"individual","quota_reset_date":"2026-07-01","quota_snapshots":{"premium_interactions":{"entitlement":300,"remaining":240,"percent_remaining":80.0,"quota_id":"premium_interactions"},"chat":{"entitlement":1000,"remaining":500,"percent_remaining":50.0,"quota_id":"chat"}}}"#;
const FREE: &str = r#"{"quota_reset_date":"2026-07-01T00:00:00Z","monthly_quotas":{"completions":300,"chat":1000},"limited_user_quotas":{"completions":150,"chat":1000}}"#;
const TOKEN_BASED: &str = r#"{"token_based_billing":true,"quota_reset_date":"2026-12-01","quota_snapshots":{"premium_interactions":{"entitlement":1500,"remaining":1500,"percent_remaining":100,"credits_used":0,"overage_count":100,"quota_id":"premium_interactions","unlimited":false},"chat":{"unlimited":true,"credits_used":0}}}"#;
const ENDED: &str =
    r#"{"login":"fixture-user","access_type_sku":"subscription_ended","chat_enabled":false}"#;

macro_rules! example {
    ($name:literal) => {
        serde_json::from_str::<serde_json::Value>(include_str!(concat!(
            "../../credentials-module/tests/fixtures/copilot-usage-v1/",
            $name,
            ".json"
        )))
        .unwrap()
    };
}

type Reply = Result<HttpResponse, RefreshError>;

fn http(status: u16, body: impl Into<Vec<u8>>) -> Reply {
    Ok(HttpResponse {
        status,
        body: body.into(),
    })
}

#[derive(Default)]
struct Gate {
    entered: Notify,
    release: Notify,
}

struct Provider {
    replies: std::sync::Mutex<VecDeque<Reply>>,
    calls: AtomicUsize,
    gate: Option<Arc<Gate>>,
}

#[async_trait::async_trait]
impl HttpTransport for Provider {
    async fn post(&self, _: &str, _: &[(&str, &str)], _: &str, _: Vec<u8>) -> Reply {
        panic!("a quota read must not POST");
    }

    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Reply {
        assert_eq!(url, "https://api.github.com/copilot_internal/user");
        assert!(
            headers
                == [
                    ("Authorization", "token fixture-github-sign-in"),
                    ("User-Agent", "cortexkit-credentials"),
                    ("Accept", "application/json"),
                    ("X-GitHub-Api-Version", "2025-04-01"),
                ],
            "only the fixed quota headers and the synthetic GitHub sign-in are sent"
        );
        self.calls.fetch_add(1, Ordering::SeqCst);
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected GET");
        if let Some(gate) = &self.gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        reply
    }
}

fn login(adapter: &str, durable: &str) -> VaultRecord {
    VaultRecord::new_oauth(
        "test",
        adapter,
        OAuthCredential {
            access_token: BEARER.to_string().into(),
            refresh_token: durable.to_string().into(),
            expires_at_ms: Some(START - 1),
            // A quota read must not use a URL from a stored record.
            token_url: "not-the-quota-url".into(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        BEARER.as_bytes().to_vec(),
    )
}

struct Rig {
    surface: Arc<ReadSurface>,
    admin: Arc<admin_surface::AdminSurface>,
    store: Arc<EncryptedStore>,
    provider: Arc<Provider>,
    clock: Arc<AtomicI64>,
    descriptor: StorageDescriptor,
    _root: TestTempDir,
}

impl Rig {
    fn new(replies: impl IntoIterator<Item = Reply>, gate: Option<Arc<Gate>>) -> Self {
        let root = TestTempDir::new("copilot-usage");
        let descriptor = StorageDescriptor {
            module_id: credentials_core::MODULE_ID.into(),
            storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let provider = Arc::new(Provider {
            replies: std::sync::Mutex::new(replies.into_iter().collect()),
            calls: AtomicUsize::new(0),
            gate,
        });
        Self::open(descriptor, root, provider, Arc::new(AtomicI64::new(START)))
    }

    fn open(
        descriptor: StorageDescriptor,
        root: TestTempDir,
        provider: Arc<Provider>,
        clock: Arc<AtomicI64>,
    ) -> Self {
        let key = MasterKey::from_bytes([31; MASTER_KEY_LEN]);
        let admin_mac = credentials_core::admin_auth::AdminMacKey::derive(&key);
        let key_id = key.key_id();
        let store = Arc::new(
            EncryptedStore::open(
                credentials_core::test_support::open_ready_sqlite(&descriptor).unwrap(),
                key,
            )
            .unwrap(),
        );
        let engine_clock = Arc::clone(&clock);
        let engine = Arc::new(
            RefreshEngine::new(Arc::clone(&store), vec![], provider.clone())
                .with_clock(Arc::new(move || engine_clock.load(Ordering::SeqCst))),
        );
        let surface = Arc::new(ReadSurface::new(
            Arc::clone(&engine),
            FetchLimiter::new(Caps::default()),
        ));
        let admin = Arc::new(admin_surface::AdminSurface::new(
            engine,
            admin_mac,
            credentials_core::vault_id_for(&root).unwrap(),
            key_id,
        ));
        Self {
            surface,
            admin,
            store,
            provider,
            clock,
            descriptor,
            _root: root,
        }
    }

    fn restart(self) -> Self {
        let Self {
            surface,
            admin,
            store,
            provider,
            clock,
            descriptor,
            _root,
        } = self;
        drop((surface, admin, store));
        Self::open(descriptor, _root, provider, clock)
    }

    fn seed(&self, id: &str) {
        self.store
            .create(id, &login("github-copilot", DURABLE))
            .unwrap();
        self.grant("insula", SelectorKind::Exact, id, GrantOperation::Read);
    }

    fn grant(&self, who: &str, kind: SelectorKind, selector: &str, operation: GrantOperation) {
        self.store
            .create_read_grant_audited(
                "reserved",
                who,
                kind,
                selector,
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    fn calls(&self) -> usize {
        self.provider.calls.load(Ordering::SeqCst)
    }

    fn at(&self, offset: i64) {
        self.clock.store(START + offset, Ordering::SeqCst);
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self._root.join("store.db")).unwrap()
    }

    async fn call(&self, id: &str) -> serde_json::Value {
        answer(
            &route(
                &self.surface,
                &self.admin,
                caller("insula"),
                json!({"credential_id":id}),
            )
            .await,
        )
    }

    async fn hold_read(&self) -> tokio::task::JoinHandle<serde_json::Value> {
        let gate = self.provider.gate.as_ref().unwrap();
        let surface = Arc::clone(&self.surface);
        let admin = Arc::clone(&self.admin);
        let mut read = tokio::spawn(async move {
            answer(
                &route(
                    &surface,
                    &admin,
                    caller("insula"),
                    json!({"credential_id":ID}),
                )
                .await,
            )
        });
        tokio::select! {
            () = gate.entered.notified() => read,
            _ = &mut read => panic!("the quota request finished before the expected GET"),
        }
    }

    fn mark_leaving(&self, id: &str) {
        self.db().execute(
            "INSERT INTO login_moves (move_id, direction, credential_id, incarnation, peer_member,
              version, state, created_at_ms)
             SELECT ?2, 'out', credential_id, incarnation, 'fixture-member', record_version, 'leaving', 0
             FROM credentials WHERE credential_id=?1",
            rusqlite::params![id, "a".repeat(32)],
        ).unwrap();
    }
}

fn caller(module: &str) -> federation::RouteCaller {
    federation::RouteCaller::Principal(federation::ingress::ScopedCaller::hand_only(Some(
        reserved(module),
    )))
}

async fn route(
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    caller: federation::RouteCaller,
    params: serde_json::Value,
) -> Frame {
    let (writer, mut replies) = mpsc::channel(1);
    let request = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        51,
        1,
        1,
        serde_json::to_vec(&json!({"method": "credential.copilot_usage", "params":params}))
            .unwrap(),
    )
    .unwrap();
    dispatch_route_request(request, &writer, surface, admin, caller)
        .await
        .unwrap();
    replies.recv().await.unwrap()
}

fn answer(frame: &Frame) -> serde_json::Value {
    assert_eq!(frame.header.ty, FrameType::Response);
    serde_json::from_slice(&frame.body).unwrap()
}

fn failed() -> serde_json::Value {
    json!({"result":{"error":{"code":"refresh_failed","class":"transient"}}})
}

fn throttle(ms: u64) -> serde_json::Value {
    json!({"result":{"error":{"code":"rate_limited","class":"transient","retry_after_ms":ms}}})
}

#[tokio::test]
async fn copilot_usage_projects_the_producer_examples_without_mutating_the_login() {
    let rig = Rig::new(
        [
            http(200, PREMIUM),
            http(200, FREE),
            http(200, TOKEN_BASED),
            http(200, ENDED),
            http(
                403,
                format!(r#"{{"login":"fixture-user","token":"{DURABLE}"}}"#),
            ),
        ],
        None,
    );
    for (id, expected) in [
        (ID, example!("premium")),
        ("copilot:github:free", example!("free")),
        ("copilot:github:metered", example!("token-based")),
        ("copilot:github:ended", example!("subscription-ended")),
        ("copilot:github:refused", example!("refusal")),
    ] {
        rig.seed(id);
        let audit = rig.store.audit_tip().unwrap();
        let before = rig.store.meta(id).unwrap();
        let row: (Vec<u8>, i64) = rig
            .db()
            .query_row(
                "SELECT envelope, updated_at_ms FROM credentials WHERE credential_id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(rig.call(id).await, expected);
        let after = rig.store.meta(id).unwrap();
        assert_eq!(after.record_version, before.record_version);
        assert_eq!(after.incarnation, before.incarnation);
        assert_eq!(after.state, before.state);
        assert_eq!(after.stale_pending, before.stale_pending);
        assert_eq!(rig.store.audit_tip().unwrap(), audit);
        let actual: (Vec<u8>, i64, i64) = rig.db().query_row(
            "SELECT envelope, updated_at_ms, copilot_usage_attempt_ms FROM credentials WHERE credential_id=?1", [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert!(row.0 == actual.0);
        assert_eq!((actual.1, actual.2), (row.1, START));
        assert_eq!(rig.call(id).await, example!("throttled"));
    }
    assert_eq!(rig.calls(), 5);
    assert_eq!(
        rig.call("copilot:github:absent").await,
        example!("not-found")
    );
}

#[tokio::test]
async fn copilot_usage_returns_only_http_status_on_refusal_and_sanitizes_failures() {
    let mut at_cap = FREE.as_bytes().to_vec();
    at_cap.resize(credentials_core::http::MAX_RESPONSE_BODY_BYTES, b' ');
    let mut over_cap = at_cap.clone();
    over_cap.push(b' ');
    let cases = [
        (
            http(302, "provider redirect and secret body"),
            json!({"result":{"status":302,"observed_at_ms":START}}),
        ),
        (
            http(401, DURABLE),
            json!({"result":{"status":401,"observed_at_ms":START}}),
        ),
        (
            http(429, "fixture-user waited"),
            json!({"result":{"status":429,"observed_at_ms":START}}),
        ),
        (http(200, over_cap), failed()),
        (http(200, at_cap), example!("free")),
        (
            http(200, format!("{DURABLE}: invalid provider body")),
            failed(),
        ),
        (
            http(200, r#"{"login":"fixture-user","quota_snapshots":{}}"#),
            failed(),
        ),
        (
            http(
                200,
                format!(r#"{{"access_type_sku":"{DURABLE}","monthly_quotas":{{"chat":1}}}}"#),
            ),
            failed(),
        ),
    ];
    let (replies, expected): (Vec<_>, Vec<_>) = cases.into_iter().unzip();
    let rig = Rig::new(replies, None);
    for (index, expected) in expected.into_iter().enumerate() {
        let id = format!("{ID}:{index}");
        rig.seed(&id);
        assert_eq!(rig.call(&id).await, expected);
        assert_eq!(rig.store.meta(&id).unwrap().record_version, 1);
        assert_eq!(rig.store.meta(&id).unwrap().state.as_str(), "active");
    }
    assert_eq!(rig.calls(), 8);
}

#[tokio::test]
async fn copilot_usage_attempt_survives_failure_restart_and_reopens_at_900000_ms() {
    let rig = Rig::new(
        [
            Err(RefreshError::Transport(DURABLE.into())),
            http(200, FREE),
        ],
        None,
    );
    rig.seed(ID);
    assert_eq!(rig.call(ID).await, failed());
    let rig = rig.restart();
    rig.at(-1);
    assert_eq!(rig.call(ID).await, throttle(900_001));
    rig.at(899_999);
    assert_eq!(rig.call(ID).await, throttle(1));
    assert_eq!(rig.calls(), 1);
    rig.at(900_000);
    let reply = rig.call(ID).await;
    assert_eq!(reply["result"]["observed_at_ms"], START + 900_000);
    assert_eq!(reply["result"]["status"], 200);
    assert_eq!(rig.calls(), 2);
}

#[tokio::test]
async fn copilot_usage_checks_principal_grant_route_and_github_login_before_http() {
    let rig = Rig::new([], None);
    let not_found = example!("not-found");
    rig.store
        .create(ID, &login("github-copilot", DURABLE))
        .unwrap();
    rig.grant("insula", SelectorKind::Exact, ID, GrantOperation::Open);
    assert_eq!(rig.call(ID).await, not_found);
    rig.grant("insula", SelectorKind::Exact, ID, GrantOperation::Read);
    rig.grant("other", SelectorKind::Exact, ID, GrantOperation::Read);
    for who in [
        caller("other"),
        federation::RouteCaller::Refused,
        federation::RouteCaller::Member("fixture-member".into()),
        federation::RouteCaller::Phone("fixture-phone".into()),
        federation::RouteCaller::Principal(federation::ingress::ScopedCaller::hand_only(None)),
    ] {
        let frame = route(&rig.surface, &rig.admin, who, json!({"credential_id":ID})).await;
        assert_eq!(answer(&frame), not_found);
    }
    for (id, record) in [
        (
            "copilot:github:wrong-kind",
            VaultRecord::new_static(CredentialKind::ApiKey, "test", vec![5], None),
        ),
        ("copilot:github:wrong-adapter", login("openai", DURABLE)),
        ("copilot:github:no-sign-in", login("github-copilot", "")),
        ("oauth:github", login("github-copilot", DURABLE)),
        (
            "copilot:github:two:labels",
            login("github-copilot", DURABLE),
        ),
    ] {
        rig.store.create(id, &record).unwrap();
        rig.grant("insula", SelectorKind::Exact, id, GrantOperation::Read);
        assert_eq!(rig.call(id).await, not_found, "{id}");
    }
    rig.store.invalidate(ID).unwrap();
    assert_eq!(rig.call(ID).await, not_found);

    let remote_id = "copilot:github:remote";
    rig.db().execute(
        "INSERT INTO remote_records (credential_id, home_member, incarnation, kind, refresh_adapter,
          last_home_version, last_home_state, created_at_ms, updated_at_ms)
         VALUES (?1, 'fixture-member', ?2, 'oauth', 'github-copilot', 1, 'active', 0, 0)",
        rusqlite::params![remote_id, "a".repeat(32)],
    ).unwrap();
    rig.grant(
        "insula",
        SelectorKind::Exact,
        remote_id,
        GrantOperation::Read,
    );
    assert_eq!(rig.call(remote_id).await, not_found);

    for params in [
        json!({}),
        json!([ID]),
        json!({"credential_id":3}),
        json!(null),
        json!({"credential_id":ID,"handle":DURABLE}),
        json!({"credential_id":ID,"enrollment_token":DURABLE}),
        json!({"credential_id":ID,"fixture-secret-key":DURABLE}),
    ] {
        let frame = route(&rig.surface, &rig.admin, caller("insula"), params).await;
        assert_eq!(frame.header.ty, FrameType::Error);
        let body = std::str::from_utf8(&frame.body).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body).unwrap()["code"],
            "invalid_params"
        );
        assert!(!body.contains(DURABLE) && !body.contains("fixture-secret-key"));
    }
    assert_eq!(rig.calls(), 0);
    let attempts: i64 = rig
        .db()
        .query_row(
            "SELECT COUNT(*) FROM credentials WHERE copilot_usage_attempt_ms IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(attempts, 0);
}

#[tokio::test]
async fn copilot_usage_accepts_a_declared_category_read_but_not_settings_refs() {
    use credentials_core::store::{DeclaredGrantSet, SettingsRefSet};
    let rig = Rig::new([http(200, FREE)], None);
    rig.store
        .create(ID, &login("github-copilot", DURABLE))
        .unwrap();
    let category = rig.store.categories(ID).unwrap().remove(0);
    let mut context = federation::ingress::ScopedCaller::hand_only(Some(reserved("insula")));
    let settings_only = DeclaredGrantSet::empty().with_settings_refs(SettingsRefSet::new(
        "insula",
        1,
        &[ID.into()],
    ));
    context.declared = Arc::new(settings_only);
    let request = json!({"credential_id":ID});
    let frame = route(
        &rig.surface,
        &rig.admin,
        federation::RouteCaller::Principal(context.clone()),
        request.clone(),
    )
    .await;
    assert_eq!(answer(&frame), example!("not-found"));
    assert_eq!(rig.calls(), 0);
    let declared = DeclaredGrantSet::from_grants_json(
        "insula",
        &json!([
            {"selector_kind":"category","selector":category,"operation":"read"},
        ])
        .to_string(),
    )
    .unwrap();
    context.declared = Arc::new(declared);
    let frame = route(
        &rig.surface,
        &rig.admin,
        federation::RouteCaller::Principal(context),
        request,
    )
    .await;
    assert_eq!(answer(&frame), example!("free"));
    assert_eq!(rig.calls(), 1);
}

#[tokio::test]
async fn copilot_usage_concurrent_reader_and_in_place_replacement_keep_the_attempt() {
    let gate = Arc::new(Gate::default());
    let rig = Rig::new([http(200, FREE)], Some(Arc::clone(&gate)));
    rig.seed(ID);
    let first = rig.hold_read().await;
    assert_eq!(rig.call(ID).await, example!("throttled"));
    let mut replacement = login("github-copilot", DURABLE);
    replacement.oauth.as_mut().unwrap().access_token = "new-fixture-bearer".to_string().into();
    replacement.payload = b"new-fixture-bearer".to_vec().into();
    rig.store
        .overwrite_unconditional_audited(ID, &replacement, AuditCtx::admin(AuditOp::Login))
        .unwrap();
    gate.release.notify_one();
    assert_eq!(first.await.unwrap(), example!("not-found"));
    assert_eq!(rig.call(ID).await, example!("throttled"));
    assert_eq!(rig.calls(), 1);
}

#[tokio::test]
async fn copilot_usage_discards_an_in_flight_result_after_removal_and_recreation() {
    let gate = Arc::new(Gate::default());
    let rig = Rig::new(
        [http(200, FREE), http(200, PREMIUM)],
        Some(Arc::clone(&gate)),
    );
    rig.seed(ID);
    let original = rig.store.meta(ID).unwrap();
    let first = rig.hold_read().await;
    rig.store
        .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    assert_eq!(rig.call(ID).await, example!("not-found"));
    // Keep the grant so the handoff rejects the stale reading because the row changed.
    rig.store
        .create(ID, &login("github-copilot", DURABLE))
        .unwrap();
    let replacement = rig.store.meta(ID).unwrap();
    assert_eq!(replacement.record_version, original.record_version);
    assert_ne!(replacement.incarnation, original.incarnation);
    gate.release.notify_one();
    assert_eq!(first.await.unwrap(), example!("not-found"));
    let second = rig.hold_read().await;
    gate.release.notify_one();
    assert_eq!(second.await.unwrap(), example!("premium"));
    assert_eq!(rig.calls(), 2);
}

#[tokio::test]
async fn copilot_usage_discards_a_reading_when_its_category_grant_is_revoked() {
    let gate = Arc::new(Gate::default());
    let rig = Rig::new([http(200, FREE)], Some(Arc::clone(&gate)));
    rig.store
        .create(ID, &login("github-copilot", DURABLE))
        .unwrap();
    let category = rig.store.categories(ID).unwrap().remove(0);
    rig.grant(
        "insula",
        SelectorKind::Category,
        &category,
        GrantOperation::Read,
    );
    let first = rig.hold_read().await;
    rig.store
        .revoke_read_grant_audited(
            "reserved",
            "insula",
            SelectorKind::Category,
            &category,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantRevoke),
        )
        .unwrap();
    gate.release.notify_one();
    assert_eq!(first.await.unwrap(), example!("not-found"));
    assert_eq!(rig.call(ID).await, example!("not-found"));
    assert_eq!(rig.calls(), 1);
}

#[tokio::test]
async fn copilot_usage_refuses_moving_logins_at_admission_and_at_handoff() {
    let gate = Arc::new(Gate::default());
    let rig = Rig::new([http(200, FREE)], Some(Arc::clone(&gate)));
    rig.seed(ID);
    let first = rig.hold_read().await;
    rig.mark_leaving(ID);
    gate.release.notify_one();
    assert_eq!(first.await.unwrap(), example!("not-found"));
    rig.at(900_000);
    assert_eq!(rig.call(ID).await, example!("not-found"));
    assert_eq!(rig.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn copilot_usage_preserves_grant_revocations_pending_and_store_errors() {
    let rig = Rig::new([], None);
    rig.seed(ID);
    rig.surface.force_scoped_grant_lookup_error_for_test();
    assert_eq!(rig.call(ID).await["result"]["error"]["code"], "store_error");
    rig.db()
        .execute(
            "UPDATE read_grants SET provenance='card' WHERE principal_id='insula'",
            [],
        )
        .unwrap();
    let barrier = rig.store.grant_revoke_barrier();
    barrier.arm();
    let _binding = barrier.bind("fixture-box").unwrap();
    assert_eq!(
        rig.call(ID).await,
        json!({
            "result":{"error":{"code":"grant_revocations_pending","class":"transient"}}
        })
    );
    assert_eq!(rig.calls(), 0);
}

#[test]
fn copilot_usage_manifest_declares_one_management_query() {
    let manifest = manifest("claustrum", None);
    let ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0] else {
        panic!("expected a management surface");
    };
    let kinds: Vec<_> = operations
        .iter()
        .filter(|op| op.name == "credential.copilot_usage")
        .map(|op| &op.kind)
        .collect();
    assert_eq!(kinds, [&ManagementOperationKind::Query]);
}
