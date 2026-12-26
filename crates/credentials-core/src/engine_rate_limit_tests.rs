//! A provider that answers a renewal with 429 isn't asked again for that login until the
//! time it named. These tests hold which answers start such a pause, what reads get
//! meanwhile, and what ends it.

use super::*;
use crate::refresh_adapters::{
    mcp, registered_refresh_adapters, xai::XaiAdapter, BoundedHttpResponse, HttpResponse,
};

const ID: &str = "oauth:xai";
const START_MS: i64 = 1_000_000;
const RENEWED: &str =
    r#"{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}"#;

/// One reply: status, `Retry-After` in milliseconds, body.
type Reply = (u16, Option<u64>, &'static str);

/// A provider that gives the queued replies in order and counts the requests.
struct Provider {
    replies: Mutex<VecDeque<Reply>>,
    requests: AtomicUsize,
}

impl Provider {
    fn new(replies: impl IntoIterator<Item = Reply>) -> Arc<Self> {
        Arc::new(Self {
            replies: Mutex::new(replies.into_iter().collect()),
            requests: AtomicUsize::new(0),
        })
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn reply(&self) -> BoundedHttpResponse {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let (status, retry_after_ms, body) = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("the provider got more requests than expected");
        BoundedHttpResponse {
            status,
            body: Some(body.as_bytes().to_vec()),
            forbidden_rate_limited: false,
            retry_after_ms,
        }
    }
}

#[async_trait]
impl HttpTransport for Provider {
    async fn post(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _content_type: &str,
        _body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        panic!("a renewal must keep the wait that the provider names")
    }

    async fn post_bounded(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _content_type: &str,
        _body: Vec<u8>,
        _max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        Ok(self.reply())
    }

    async fn get_bounded(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        Ok(self.reply())
    }
}

fn xai_login() -> VaultRecord {
    let mut record = stale_oauth_record();
    record.refresh_adapter = Some("xai".into());
    record
}

struct Rig {
    _root: TestTempDir,
    engine: RefreshEngine,
    provider: Arc<Provider>,
    clock: Arc<AtomicI64>,
}

impl Rig {
    fn new(record: &VaultRecord, replies: impl IntoIterator<Item = Reply>) -> Self {
        let (root, descriptor) = tmp_descriptor();
        let store = open_store(&descriptor, 155);
        store.create(ID, record).unwrap();
        let provider = Provider::new(replies);
        let clock = Arc::new(AtomicI64::new(START_MS));
        let engine = RefreshEngine::new(
            Arc::new(store),
            vec![Arc::new(XaiAdapter::new())],
            provider.clone(),
        )
        .with_clock(pinned_clock(&clock));
        Self {
            _root: root,
            engine,
            provider,
            clock,
        }
    }

    fn at(&self, after_start_ms: i64) {
        self.clock
            .store(START_MS + after_start_ms, Ordering::SeqCst);
    }

    async fn read(&self) -> Result<VaultRecord, EngineError> {
        self.engine.get(ID, None, false).await
    }
}

fn assert_rate_limited(result: Result<VaultRecord, EngineError>, case: &str) {
    let Err(EngineError::RefreshFailed(error)) = result else {
        panic!("{case}: expected a failed renewal");
    };
    assert_eq!(
        (error.variant_name(), error.provider_status()),
        ("status", Some(429)),
        "{case}"
    );
}

#[tokio::test]
async fn a_rate_limited_login_is_renewed_again_only_at_the_time_the_provider_named() {
    let rig = Rig::new(
        &xai_login(),
        [(429, Some(37_000), "slow down"), (200, None, RENEWED)],
    );
    let engine = &rig.engine;
    // Counts every renewal that is started, whether or not it reaches the provider.
    engine
        .store()
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "CREATE TEMP TABLE started_renewals (credential_id TEXT);
                 CREATE TEMP TRIGGER count_renewals AFTER INSERT ON main.refresh_intent
                 BEGIN INSERT INTO started_renewals VALUES (NEW.credential_id); END;",
            )
        })
        .unwrap();
    let started_and_failed = || {
        engine
            .store()
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT (SELECT count(*) FROM started_renewals),
                            (SELECT attempts FROM refresh_outages WHERE credential_id = ?1)",
                    [ID],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
                )
            })
            .unwrap()
    };

    let (first, second, third) = tokio::join!(rig.read(), rig.read(), rig.read());
    for read in [first, second, third] {
        assert_rate_limited(read, "reads at the same time");
    }
    for after_ms in [0, 1_000, 36_999] {
        rig.at(after_ms);
        assert_rate_limited(rig.read().await, "a read during the pause");
        assert_rate_limited(
            engine.get(ID, None, true).await,
            "a forced read during the pause",
        );
    }
    assert_eq!(rig.provider.requests(), 1);
    assert_eq!(started_and_failed(), (1, Some(1)));
    assert!(engine.store().list_intents().unwrap().is_empty());

    rig.at(37_000);
    assert_eq!(rig.read().await.unwrap().payload.expose(), b"new-access");
    assert_eq!(rig.provider.requests(), 2);
    assert_eq!(started_and_failed(), (2, None));
}

#[tokio::test]
async fn a_rate_limit_without_a_named_time_pauses_the_renewal_for_thirty_seconds() {
    let rig = Rig::new(
        &xai_login(),
        [(429, None, "slow down"), (200, None, RENEWED)],
    );
    assert_rate_limited(rig.read().await, "the refused renewal");
    rig.at(29_999);
    assert_rate_limited(rig.read().await, "a read during the pause");
    assert_eq!(rig.provider.requests(), 1);
    rig.at(30_000);
    rig.read().await.unwrap();
    assert_eq!(rig.provider.requests(), 2);
}

#[tokio::test]
async fn a_token_that_is_still_valid_is_served_during_the_pause() {
    let mut login = xai_login();
    login.oauth.as_mut().unwrap().expires_at_ms = Some(now_ms() + 300_000);
    let rig = Rig::new(&login, [(429, Some(37_000), "slow down")]);
    // The token has five minutes left, and this read asks for ten.
    let long = || rig.engine.get(ID, Some(600_000), false);
    assert_rate_limited(long().await, "the refused renewal");
    assert_rate_limited(long().await, "a read that needs a longer token");
    assert_eq!(rig.read().await.unwrap().payload.expose(), b"old-access");
    assert_eq!(rig.provider.requests(), 1);
}

#[tokio::test]
async fn a_replaced_or_recreated_login_is_renewed_without_the_old_pause() {
    for recreate in [false, true] {
        let login = xai_login();
        let rig = Rig::new(
            &login,
            [(429, Some(37_000), "slow down"), (200, None, RENEWED)],
        );
        assert_rate_limited(rig.read().await, "the refused renewal");
        let store = rig.engine.store();
        if recreate {
            store
                .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
                .unwrap();
            store.create(ID, &login).unwrap();
        } else {
            store
                .overwrite_unconditional_audited(ID, &login, AuditCtx::admin(AuditOp::Overwrite))
                .unwrap();
        }
        let renewed = rig.read().await.unwrap();
        assert_eq!(
            renewed.payload.expose(),
            b"new-access",
            "recreate={recreate}"
        );
        assert_eq!(rig.provider.requests(), 2, "recreate={recreate}");
    }
}

/// After these answers nobody knows whether the provider used up the refresh token, or they
/// say nothing about a rate. The next read tries again at once, as it always did.
#[tokio::test]
async fn no_other_failed_renewal_starts_a_pause() {
    for refused in [
        (403, Some(37_000), "denied"),
        (408, Some(37_000), "timeout"),
        (500, None, "broken"),
        (503, Some(37_000), "unavailable"),
        (200, Some(37_000), "not JSON"),
    ] {
        let rig = Rig::new(&xai_login(), [refused, (200, None, RENEWED)]);
        assert!(
            matches!(rig.read().await, Err(EngineError::RefreshFailed(_))),
            "{refused:?}"
        );
        assert!(rig.read().await.is_ok(), "{refused:?}");
        assert_eq!(rig.provider.requests(), 2, "{refused:?}");
    }
}

#[tokio::test]
async fn a_429_that_ends_the_login_still_ends_it() {
    let (_root, descriptor) = tmp_descriptor();
    let provider = Provider::new([(429, Some(37_000), r#"{"error":"invalid_grant"}"#)]);
    let engine = hosted_mcp_engine(open_store(&descriptor, 155), provider.clone());
    assert!(matches!(
        engine.get("oauth:notion:work", None, false).await,
        Err(EngineError::RefreshFailed(RefreshError::InvalidGrant(_)))
    ));
    assert!(matches!(
        engine.get("oauth:notion:work", None, false).await,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
    assert_eq!(provider.requests(), 1);
}

#[tokio::test]
async fn every_adapter_that_renews_passes_the_rate_limit_on() {
    let mut paused = Vec::new();
    for adapter in registered_refresh_adapters(Default::default()) {
        if !adapter.can_refresh() {
            continue;
        }
        let name = adapter.name().to_owned();
        let mut id = format!("oauth:{name}");
        let mut record = stale_oauth_record();
        record.refresh_adapter = Some(name.clone());
        let oauth = record.oauth.as_mut().unwrap();
        oauth.client_secret = Some("test-client-secret".to_owned().into());
        // The two MCP adapters check the address; every other one takes any.
        oauth.token_url = format!("{}/token", mcp::NOTION.issuer);
        match name.as_str() {
            "hosted-mcp" => id = mcp::NOTION.default_id.into(),
            "mcp" => record.resource = Some(mcp::NOTION.resource.into()),
            "meta" => {
                oauth.refresh_token = r#"{"identity_token":"test-identity"}"#.to_owned().into();
            }
            "github_app" => {
                id = GITHUB_APP_LISTING_ID.into();
                record = github_app_listing_record();
            }
            _ => {}
        }
        // The store takes a login with the person's own client only for a known account, and
        // only if that account granted the provider's identity scopes.
        if let Some(provider) = crate::own_client::Provider::for_record(&record) {
            record.identity.account_id = Some("test-account".into());
            record.oauth.as_mut().unwrap().scopes = provider
                .identity_scopes()
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect();
        }

        let (_root, descriptor) = tmp_descriptor();
        let store = open_store(&descriptor, 155);
        store.create(&id, &record).unwrap();
        let provider = Provider::new([(429, Some(37_000), "{}"); 2]);
        let clock = Arc::new(AtomicI64::new(START_MS));
        let engine = RefreshEngine::new(Arc::new(store), vec![adapter], provider.clone())
            .with_clock(pinned_clock(&clock));
        assert_rate_limited(engine.get(&id, None, false).await, &name);
        clock.store(START_MS + 36_999, Ordering::SeqCst);
        assert_rate_limited(engine.get(&id, None, false).await, &name);
        assert_eq!(provider.requests(), 1, "{name}");
        clock.store(START_MS + 37_000, Ordering::SeqCst);
        assert_rate_limited(engine.get(&id, None, false).await, &name);
        assert_eq!(provider.requests(), 2, "{name}");
        paused.push(name);
    }
    paused.sort();
    assert_eq!(
        paused,
        [
            "anthropic",
            "antigravity",
            "cursor",
            "github-copilot",
            "github_app",
            "google",
            "google-workspace",
            "hosted-mcp",
            "kimi",
            "mcp",
            "meta",
            "openai",
            "slack",
            "snowflake",
            "xai",
        ]
    );
}
