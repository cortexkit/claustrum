use std::future::Future;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use credentials_core::audit::{AuditCtx, AuditOp};
use credentials_core::record::{CredentialKind, VaultRecord};
use credentials_core::refresh_adapters::{HttpResponse, RefreshError};
use subc_protocol::scope::{ScopeKind, ScopeStamp};
use subc_protocol::Principal;
use tokio::io::AsyncReadExt;
use tokio::sync::Notify;

use super::*;
use crate::operator_op_tests::{reserved, Rig};
use crate::{
    assert_operator_carrier_required, handle_frame, Egress, ReadRequest, PROTOCOL_VERSION,
};

#[path = "login_daemon_commit.rs"]
mod commit_tests;

#[path = "desktop_login_samples.rs"]
mod desktop_samples;

#[path = "desktop_key_samples.rs"]
mod key_samples;

#[path = "desktop_token_key.rs"]
mod token_key_tests;

#[path = "login_daemon_mcp.rs"]
mod mcp_tests;

#[path = "mcp_more_access.rs"]
mod mcp_more_access;

#[path = "google_workspace_samples.rs"]
mod workspace_samples;

#[path = "slack_signin_samples.rs"]
mod slack_signin_samples;

#[path = "account_change_samples.rs"]
mod account_change_samples;
#[path = "google_login_samples.rs"]
mod google_login_samples;

#[path = "own_client_start_samples.rs"]
mod own_client_start_samples;

#[path = "own_client_rescope_samples.rs"]
mod own_client_rescope_samples;

#[path = "shared_login_start.rs"]
mod shared_login_start;

const CHANNEL: u16 = 7;
const EPOCH: u32 = 1;

// Test progress guard only: assertions about session time use the injected clock.
async fn wait_for_event<T>(event: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {event}"))
}

/// The line that [`log_from_the_commit`] logs.
const COMMITTED: &str = "the sign-in was saved";

/// Logs a line on the thread that saves a sign-in. Saving logs nothing by itself, so a test
/// that looks for a secret in the log requires this line: without it the capture doesn't have
/// what that thread logs.
/// How a sign-in to another account ends. `accounts` is the text for the person.
fn account_changed_end(accounts: &str, detail: Value) -> Value {
    let cause = if detail["difference"] == "saved_unknown" {
        "saved_account_unknown"
    } else {
        "account_changed"
    };
    json!({
        "event": "failed",
        "reason": "account_changed",
        "message": accounts,
        "detail": detail,
        "causes": [{"code": cause, "group": "sign_in", "started": "yes"}],
    })
}

/// The same for two accounts that a person can't tell apart by their names.
fn account_changed_under_one_name(id: &str, name: &str) -> Value {
    account_changed_end(
        &format!(
            "'{id}' belongs to another account than the one you signed in with. Both have the \
             name {name}."
        ),
        json!({"difference": "account", "saved_name": name, "new_name": name}),
    )
}

fn log_from_the_commit() -> Arc<DepositHook> {
    let test = std::thread::current().id();
    Arc::new(move |_: &EncryptedStore| {
        assert_ne!(std::thread::current().id(), test);
        tracing::info!(target: "test.capture", "{COMMITTED}");
    })
}

async fn bind_desktop(rig: &Rig) {
    wait_for_event("desktop route bind", rig.bind_desktop()).await;
}

async fn next_reply(receiver: &mut mpsc::Receiver<Frame>, event: &str) -> Frame {
    wait_for_event(event, receiver.recv())
        .await
        .unwrap_or_else(|| panic!("route sender closed without {event}"))
}

async fn expect_closed(receiver: &mut mpsc::Receiver<Frame>, event: &str) {
    assert!(
        wait_for_event(event, receiver.recv()).await.is_none(),
        "received a frame instead of {event}"
    );
}

struct Clock {
    origin: Instant,
    wall_ms: AtomicI64,
    elapsed: watch::Sender<Duration>,
    delays: mpsc::UnboundedSender<Duration>,
}

impl Clock {
    fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<Duration>) {
        Self::at(1_755_000_000_000)
    }

    fn at(wall_ms: i64) -> (Arc<Self>, mpsc::UnboundedReceiver<Duration>) {
        let (delays, receiver) = mpsc::unbounded_channel();
        (
            Arc::new(Self {
                origin: Instant::now(),
                wall_ms: AtomicI64::new(wall_ms),
                elapsed: watch::channel(Duration::ZERO).0,
                delays,
            }),
            receiver,
        )
    }

    fn step(&self, duration: Duration) {
        self.elapsed.send_modify(|elapsed| *elapsed += duration);
    }
}

#[async_trait::async_trait]
impl DeviceClock for Clock {
    fn now(&self) -> Instant {
        self.origin + *self.elapsed.borrow()
    }

    fn now_ms(&self) -> i64 {
        self.wall_ms.load(Ordering::SeqCst)
    }

    async fn sleep(&self, duration: Duration) {
        let deadline = self.now() + duration;
        let _ = self.delays.send(duration);
        self.sleep_until(deadline).await;
    }

    async fn sleep_until(&self, deadline: Instant) {
        let mut elapsed = self.elapsed.subscribe();
        let _ = elapsed
            .wait_for(|elapsed| self.origin + *elapsed >= deadline)
            .await;
    }
}

struct Provider {
    count: Arc<AtomicUsize>,
    requests: mpsc::UnboundedSender<oneshot::Sender<HttpResponse>>,
}

#[async_trait::async_trait]
impl HttpTransport for Provider {
    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        self.post(url, headers, "", Vec::new()).await
    }

    async fn post(
        &self,
        _: &str,
        _: &[(&str, &str)],
        _: &str,
        _: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        self.count.fetch_add(1, Ordering::SeqCst);
        let (reply, result) = oneshot::channel();
        self.requests.send(reply).unwrap();
        Ok(result
            .await
            .expect("test supplies every uncancelled request"))
    }
}

fn rig(hooks: TestHooks) -> Rig {
    with_hooks(Rig::new(vec![]), hooks)
}

fn with_hooks(mut rig: Rig, mut hooks: TestHooks) -> Rig {
    hooks.listener_port = hooks.listener_port.or(Some(0));
    rig.routes = Arc::new(RouteEpochs {
        3: LoginSessions {
            hooks,
            ..LoginSessions::default()
        },
        ..RouteEpochs::default()
    });
    rig
}

struct NoOutbound;

struct BrowserReply;

#[async_trait::async_trait]
impl HttpTransport for BrowserReply {
    async fn post(
        &self,
        _: &str,
        _: &[(&str, &str)],
        _: &str,
        _: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        Ok(HttpResponse {
            status: 200,
            body: serde_json::to_vec(
                &json!({"access_token":"inert-access","refresh_token":"inert-refresh"}),
            )
            .unwrap(),
        })
    }
}

#[async_trait::async_trait]
impl HttpTransport for NoOutbound {
    async fn post(
        &self,
        _: &str,
        _: &[(&str, &str)],
        _: &str,
        _: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        panic!("this test must not reach provider I/O")
    }
}

struct DeviceRig {
    rig: Rig,
    clock: Arc<Clock>,
    sleeps: mpsc::UnboundedReceiver<Duration>,
    requests: mpsc::UnboundedReceiver<oneshot::Sender<HttpResponse>>,
    count: Arc<AtomicUsize>,
}

impl DeviceRig {
    async fn new() -> Self {
        Self::with_hooks(TestHooks::default()).await
    }

    async fn with_hooks(hooks: TestHooks) -> Self {
        let (clock, sleeps) = Clock::new();
        let (send, requests) = mpsc::unbounded_channel();
        let count = Arc::new(AtomicUsize::new(0));
        let rig = rig(TestHooks {
            clock: Some(clock.clone()),
            transport: Some(Arc::new(Provider {
                count: count.clone(),
                requests: send,
            })),
            ..hooks
        });
        bind_desktop(&rig).await;
        Self {
            rig,
            clock,
            sleeps,
            requests,
            count,
        }
    }

    async fn start(&mut self, provider: &str, authorization: Value) -> Value {
        let mut reply = request(
            &self.rig,
            1,
            "login.start",
            json!({"provider": provider, "replace": false, "device": true}),
        )
        .await;
        respond(
            self.next_outbound("device authorization request").await,
            200,
            authorization,
        );
        frame_result(next_reply(&mut reply, "device start reply").await)
    }

    async fn next_outbound(&mut self, event: &str) -> oneshot::Sender<HttpResponse> {
        wait_for_event(event, self.requests.recv())
            .await
            .unwrap_or_else(|| panic!("provider request channel closed without {event}"))
    }

    async fn poll(&mut self, delay: Duration) -> oneshot::Sender<HttpResponse> {
        assert_eq!(
            wait_for_event("device poll sleep", self.sleeps.recv()).await,
            Some(delay)
        );
        self.clock.step(delay);
        self.next_outbound("device token poll").await
    }
}

fn respond(sender: oneshot::Sender<HttpResponse>, status: u16, body: Value) {
    sender
        .send(HttpResponse {
            status,
            body: serde_json::to_vec(&body).unwrap(),
        })
        .unwrap();
}

fn auth(expires_in: u64) -> Value {
    json!({"device_code": "inert-private", "user_code": "TEST-LOGIN", "verification_uri": "urn:fixture:verification", "expires_in": expires_in, "interval": 5})
}

fn request_frame((channel, epoch): Route, corr: u64, method: &str, params: Value) -> Frame {
    Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        crate::control_flags(),
        channel,
        epoch,
        corr,
        serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
    )
    .unwrap()
}

async fn request(rig: &Rig, corr: u64, method: &str, params: Value) -> mpsc::Receiver<Frame> {
    request_on(rig, (CHANNEL, EPOCH), corr, method, params).await
}

async fn request_on(
    rig: &Rig,
    binding: Route,
    corr: u64,
    method: &str,
    params: Value,
) -> mpsc::Receiver<Frame> {
    let (control, _) = mpsc::channel(1);
    let (route, receiver) = mpsc::channel(4);
    wait_for_event(
        method,
        handle_frame(
            request_frame(binding, corr, method, params),
            &Egress { control, route },
            &rig.surface,
            &rig.admin,
            &rig.routes,
        ),
    )
    .await
    .unwrap();
    receiver
}

async fn goodbye(rig: &Rig) {
    let (control, _) = mpsc::channel(1);
    let (route, _) = mpsc::channel(1);
    let goodbye = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Goodbye,
        crate::control_flags(),
        CHANNEL,
        EPOCH,
        0,
        vec![],
    )
    .unwrap();
    wait_for_event(
        "route Goodbye",
        handle_frame(
            goodbye,
            &Egress { control, route },
            &rig.surface,
            &rig.admin,
            &rig.routes,
        ),
    )
    .await
    .unwrap();
}

fn frame_result(frame: Frame) -> Value {
    assert_eq!(frame.header.ty, FrameType::Response);
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
}

async fn call(rig: &Rig, method: &str, params: Value) -> Value {
    frame_result(raw_reply(rig, method, params).await)
}

async fn raw_reply(rig: &Rig, method: &str, params: Value) -> Frame {
    wait_for_event(method, rig.request(method, params)).await
}

async fn start_key(rig: &Rig) -> Value {
    call(
        rig,
        "login.start",
        json!({"provider": "google", "id": "apikey:google", "replace": false}),
    )
    .await
}

async fn start_browser(rig: &Rig) -> Value {
    call(
        rig,
        "login.start",
        json!({"provider": "openai", "replace": false}),
    )
    .await
}

fn id(start: &Value) -> &str {
    start["session"]
        .as_str()
        .expect("start returns a session id")
}

fn error(result: &Value, code: &str, class: &str) {
    assert_eq!(result["error"]["code"], code);
    assert_eq!(result["error"]["class"], class);
    assert!(result["error"]["message"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
}

async fn watch_event(receiver: &mut mpsc::Receiver<Frame>, corr: u64, event: Value) {
    let frame = next_reply(receiver, &format!("watch {corr} event {event}")).await;
    assert_eq!(
        (frame.header.ty, frame.header.corr, frame.header.epoch),
        (FrameType::StreamData, corr, EPOCH)
    );
    assert_eq!(serde_json::from_slice::<Value>(&frame.body).unwrap(), event);
}

async fn watch_end(receiver: &mut mpsc::Receiver<Frame>, corr: u64) {
    let frame = next_reply(receiver, &format!("watch {corr} StreamEnd")).await;
    assert_eq!(
        (frame.header.ty, frame.header.corr, frame.header.epoch),
        (FrameType::StreamEnd, corr, EPOCH)
    );
    assert!(frame.body.is_empty());
    expect_closed(receiver, "watch sender to close after StreamEnd").await;
}

async fn watch_waiting(rig: &Rig, session: &str, corr: u64) -> mpsc::Receiver<Frame> {
    let mut rx = request(rig, corr, "login.watch", json!({"session": session})).await;
    watch_event(&mut rx, corr, json!({"event": "waiting"})).await;
    rx
}

fn assert_no_session(rig: &Rig) {
    let registry = rig.routes.3.registry();
    assert_eq!(registry.active, 0);
    assert!(registry.entries.is_empty());
}

fn approve_connect(rig: &Rig, provider: &str, reference: &str) {
    approve_named_connect(rig, provider, "review-key", reference);
}

fn approve_named_connect(
    rig: &Rig,
    provider: &str,
    name: &str,
    reference: &str,
) -> credentials_core::agent_secret::FlowIdentity {
    use credentials_core::agent_secret::{FlowIdentity, SecretFlowApproval, UseTarget};
    use credentials_core::store::EntryApprovalSelector;

    let fingerprint = "00000000000000000000000000000011";
    let now = 1_700_000_000_000;
    let hosts = match PROVIDER_CATALOG.token_key_provider(provider) {
        Some(row) => row.hosts,
        None => PROVIDER_CATALOG.api_key_provider(provider).unwrap().hosts,
    };
    let store = &rig.store;
    store
        .set_federation_self_member_audited(
            &format!("fed-computer:{fingerprint}"),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let flow = FlowIdentity {
        flow_id: "release watcher".into(),
        version: 3,
        code_hash: "0a".repeat(32),
        install_id: "install-one".into(),
    };
    let requested = store
        .request_entry_flow_approval(
            &SecretFlowApproval {
                name: name.into(),
                flow: flow.clone(),
                target: UseTarget::ApiKey {
                    scheme: "https".into(),
                    query: None,
                    port: 443,
                    host: hosts[0].into(),
                    path: "/apps".into(),
                },
                methods: Some(vec!["GET".into()]),
            },
            &EntryApprovalSelector::Provider {
                provider: provider.into(),
                connect_ref: Some(reference.into()),
            },
            PROVIDER_CATALOG,
            || now,
        )
        .unwrap();
    approve_connection_request(rig, &requested, now);
    flow
}

fn approve_connection_request(rig: &Rig, requested: &Value, now: i64) {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::agent_secret::{ApprovalEnvelope, ApprovalItem, USE_ENVELOPE_TAG};
    use credentials_core::store::{DesktopApprovalCheck, DesktopApprovalOp};
    use sha2::{Digest, Sha256};

    let fingerprint = "00000000000000000000000000000011";
    let store = &rig.store;
    let statement = URL_SAFE_NO_PAD
        .decode(requested["statement_b64url"].as_str().unwrap())
        .unwrap();
    let envelope = ApprovalEnvelope {
        v: std::str::from_utf8(USE_ENVELOPE_TAG).unwrap().into(),
        items: vec![ApprovalItem {
            request_id: requested["request_id"].as_str().unwrap().into(),
            statement_sha256: format!("{:x}", Sha256::digest(statement)),
        }],
        decision: "allow".into(),
        duration: "version".into(),
        grant_expires_at_ms: 0,
        device_fingerprint: fingerprint.into(),
        issued_at_ms: now as u64,
    };
    let DesktopApprovalCheck::Confirm(plan) = store
        .check_desktop_approval(
            DesktopApprovalOp::Secret,
            envelope.canonical_bytes().unwrap(),
            None,
            now,
        )
        .unwrap()
    else {
        panic!("the connect approval should be confirmable")
    };
    let approved = store.commit_desktop_approval(plan, || now).unwrap();
    assert_eq!(approved["results"][0]["outcome"], "granted");
}

#[tokio::test]
async fn login_start_rejects_connect_ref_outside_create_only_key_sessions() {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(NoOutbound)),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let audit = rig.store.audit_tip().unwrap();
    for params in [
        json!({"provider":"openai", "replace":false, "connect_ref":"card"}),
        json!({"provider":"xai", "device":true, "replace":false, "connect_ref":"card"}),
        json!({"provider":"cline-pass", "replace":true, "connect_ref":"card"}),
        json!({"provider":"cline-pass", "replace":false, "connect_ref":"bad ref"}),
        json!({"provider":"cline-pass", "replace":false, "connect_ref":null}),
    ] {
        error(
            &call(&rig, "login.start", params).await,
            "invalid_params",
            "permanent",
        );
        assert_no_session(&rig);
    }
    assert_eq!(rig.store.audit_tip().unwrap(), audit);
}

#[tokio::test]
async fn refuses_every_unadmitted_login_before_decoding_or_reserving() {
    let rig = rig(TestHooks {
        entropy: Some(Arc::new(|| panic!("a refused request must not draw an id"))),
        ..TestHooks::default()
    });
    let token = rig.enroll("login-consumer");
    let refusal = serde_json::to_vec(&uniform_not_found()).unwrap();
    let scope = || ScopeStamp::new(reserved("prefrontal-core"), "agent", 1, ScopeKind::Head);
    let federated = || ScopeStamp::new(reserved("callosum"), "fed", 1, ScopeKind::Federated);
    let cases = [
        (
            "login.start",
            json!({"provider":"openai", "replace":false}),
            json!({"provider":"cursor", "replace":false}),
        ),
        (
            "login.complete",
            json!({"session":"inert", "key":"inert"}),
            json!({"session":"inert", "key":"inert", "callback":"inert"}),
        ),
        (
            "login.cancel",
            json!({"session":"inert"}),
            json!({"session":"inert", "extra":true}),
        ),
        (
            "login.watch",
            json!({"session":"inert"}),
            json!({"session":"inert", "extra":true}),
        ),
    ];
    for enabled in [false, true] {
        rig.store
            .set_secret_desktop_confirm_audited(
                enabled,
                AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
            )
            .unwrap();
        let audit = rig.store.read_audit(None).unwrap();
        let rows = rig.store.list_meta().unwrap().len();
        for (principal, app, scope) in [
            (Principal::Unverified, None, None),
            (Principal::Direct, None, None),
            (Principal::Direct, None, Some(scope())),
            (reserved("cingulate"), None, None),
            (reserved("callosum"), None, None),
            (Principal::Direct, Some("alfonso-desktop"), Some(scope())),
            (
                Principal::Direct,
                Some("alfonso-desktop"),
                Some(federated()),
            ),
            (Principal::Unverified, Some("alfonso-desktop"), None),
            (reserved("callosum"), Some("alfonso-desktop"), None),
        ] {
            wait_for_event(
                "unadmitted route bind",
                rig.bind(EPOCH, principal, app, scope),
            )
            .await;
            for (method, valid, refused) in &cases {
                for params in [valid.clone(), refused.clone(), json!(false)] {
                    let reply = raw_reply(&rig, method, params).await;
                    assert_operator_carrier_required(reply.header.ty, &reply.body, method);
                }
            }
        }
        bind_desktop(&rig).await;
        for (method, valid, refused) in &cases {
            for mut params in [valid.clone(), refused.clone()] {
                params["enrollment_token"] = json!(token);
                let reply = raw_reply(&rig, method, params).await;
                assert_eq!(
                    (reply.header.ty, reply.body.as_slice()),
                    (FrameType::Response, refusal.as_slice())
                );
            }
        }
        assert_eq!(rig.store.read_audit(None).unwrap(), audit);
        assert_eq!(rig.store.list_meta().unwrap().len(), rows);
        assert_no_session(&rig);
    }
    let unknown = raw_reply(&rig, "login.not_a_method", json!({})).await;
    assert_eq!(unknown.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&unknown.body).unwrap()["code"],
        "unknown_method"
    );
}

#[tokio::test]
async fn modes_and_start_validation_match_the_catalog_without_provider_io() {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(NoOutbound)),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let good = start_browser(&rig).await;
    assert_eq!(good["mode"], "loopback");
    assert!(good["url"].is_string());
    assert_eq!(
        call(&rig, "login.cancel", json!({"session": id(&good)})).await,
        json!({})
    );
    for (provider, id, account) in [
        ("openai", "apikey:openai", None),
        ("google", "apikey:google", None),
        (
            "cloudflare-workers-ai",
            "apikey:cloudflare-workers-ai",
            Some("0123456789abcdef0123456789abcdef"),
        ),
    ] {
        let started = call(
            &rig,
            "login.start",
            json!({"provider": provider, "id": id, "replace":false, "account_id": account}),
        )
        .await;
        assert_eq!(started["mode"], "key");
        assert!(started.get("url").is_none());
        assert_eq!(started["session"].as_str().unwrap().len(), 32);
        assert!(started["session"]
            .as_str()
            .unwrap()
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        call(&rig, "login.cancel", json!({"session": started["session"]})).await;
    }
    let audit = rig.store.read_audit(None).unwrap();
    for (params, code) in [
        (
            json!({"provider":"cursor", "replace":false}),
            "login_provider_unsupported",
        ),
        (
            json!({"provider":"devin", "replace":false}),
            "login_provider_unsupported",
        ),
        (
            json!({"provider":"snowflake", "replace":false}),
            "login_provider_unsupported",
        ),
        (
            json!({"provider":"digitalocean", "replace":false}),
            "login_provider_unsupported",
        ),
        (
            json!({"provider":"not-a-provider", "replace":false}),
            "login_provider_unknown",
        ),
        (
            json!({"provider":"openai", "id":"oauth:xai", "replace":false, "device":true}),
            "invalid_params",
        ),
        (
            json!({"provider":"openai", "id":"apikey:google", "replace":false}),
            "invalid_params",
        ),
        (
            json!({"provider":"openai", "id":"apikey:openai", "replace":false, "device":true}),
            "invalid_params",
        ),
        (
            json!({"provider":"anthropic", "replace":false, "device":true}),
            "invalid_params",
        ),
        (
            json!({"provider":"google", "id":"apikey:google", "replace":false, "account_id":"not-an-account"}),
            "invalid_params",
        ),
        (
            json!({"provider":"cloudflare-workers-ai", "replace":false, "account_id":"not-an-account"}),
            "invalid_params",
        ),
        (
            json!({"provider":"cloudflare-workers-ai", "replace":false}),
            "invalid_params",
        ),
        (json!({"provider":"openai"}), "invalid_params"),
    ] {
        let result = call(&rig, "login.start", params).await;
        error(&result, code, "permanent");
        assert!(!result.to_string().contains("not-an-account"));
    }
    assert_eq!(rig.routes.3.registry().active, 0);
    assert_eq!(rig.routes.3.registry().entries.len(), 4);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
}

#[tokio::test]
async fn preflight_reads_the_resolved_id_and_releases_a_failed_reservation() {
    let ok = rig(TestHooks::default());
    bind_desktop(&ok).await;
    ok.store
        .create(
            "chatgpt:openai",
            &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"inert".to_vec(), None),
        )
        .unwrap();
    for id in [Value::Null, json!("chatgpt:openai")] {
        let result = call(
            &ok,
            "login.start",
            json!({"provider":"openai", "id":id, "replace":false, "device":true}),
        )
        .await;
        error(&result, "exists", "permanent");
        assert_no_session(&ok);
    }
    let failed = rig(TestHooks::default());
    bind_desktop(&failed).await;
    failed
        .db()
        .execute(
            "ALTER TABLE credentials RENAME TO inaccessible_credentials",
            [],
        )
        .unwrap();
    let result = start_browser(&failed).await;
    error(&result, "login_start_failed", "transient");
    assert_no_session(&failed);
    let entropy = rig(TestHooks {
        entropy: Some(Arc::new(|| None)),
        ..TestHooks::default()
    });
    bind_desktop(&entropy).await;
    error(
        &start_key(&entropy).await,
        "login_start_failed",
        "transient",
    );
    assert_no_session(&entropy);
}

#[tokio::test]
async fn four_starting_logins_reserve_all_slots_before_provider_io() {
    let mut device = DeviceRig::new().await;
    let mut held = Vec::new();
    for corr in 1..=4 {
        let reply = request(
            &device.rig,
            corr,
            "login.start",
            json!({"provider":"xai", "replace":false, "device":true}),
        )
        .await;
        held.push((
            reply,
            device
                .next_outbound("one of the four held authorizations")
                .await,
        ));
    }
    assert_eq!(device.rig.routes.3.registry().active, 4);
    let mut fifth = request(
        &device.rig,
        5,
        "login.start",
        json!({"provider":"xai", "replace":false, "device":true}),
    )
    .await;
    let refused = wait_for_event("fifth login.start refusal or unexpected provider I/O", async {
        tokio::select! {
            biased;
            outbound = device.requests.recv() => {
                assert!(outbound.is_some(), "provider request channel closed before the fifth start replied");
                panic!("fifth login.start reached provider I/O instead of being refused at four active sessions");
            }
            reply = fifth.recv() => frame_result(reply.expect("route sender closed without the fifth start refusal")),
        }
    }).await;
    error(&refused, "login_session_limit", "transient");
    assert_eq!(device.count.load(Ordering::SeqCst), 4);
    goodbye(&device.rig).await;
    assert_no_session(&device.rig);
    for (mut reply, mut outbound) in held {
        wait_for_event(
            "held authorization to be dropped on Goodbye",
            outbound.closed(),
        )
        .await;
        expect_closed(&mut reply, "start reply sender to close on Goodbye").await;
    }
    assert_eq!(device.count.load(Ordering::SeqCst), 4);
    bind_desktop(&device.rig).await;
    assert_eq!(start_key(&device.rig).await["mode"], "key");
}

#[tokio::test]
async fn a_held_start_is_abandoned_at_five_minutes() {
    let mut device = DeviceRig::new().await;
    let params = json!({"provider":"xai", "replace":false, "device":true});
    let mut just_before = request(&device.rig, 1, "login.start", params.clone()).await;
    let before = device.next_outbound("first held authorization").await;
    let mut reply = request(&device.rig, 2, "login.start", params).await;
    let mut outbound = device.next_outbound("second held authorization").await;
    device.clock.step(Duration::from_secs(299));
    respond(before, 200, auth(900));
    let started =
        frame_result(next_reply(&mut just_before, "successful start before the deadline").await);
    assert_eq!(started["mode"], "device");
    device.clock.step(Duration::from_secs(1));
    error(
        &frame_result(next_reply(&mut reply, "device start refusal at the deadline").await),
        "provider_error",
        "transient",
    );
    wait_for_event(
        "held authorization to be dropped at the deadline",
        outbound.closed(),
    )
    .await;
    assert_eq!(device.rig.routes.3.registry().active, 1);
    goodbye(&device.rig).await;
    assert_no_session(&device.rig);
    assert_eq!(device.count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn device_start_returns_only_public_instructions_and_drops_failed_starts() {
    let mut device = DeviceRig::new().await;
    let mut reply = request(
        &device.rig,
        1,
        "login.start",
        json!({"provider":"xai", "replace":false, "device":true}),
    )
    .await;
    respond(
        device
            .next_outbound("authorization request for provider refusal")
            .await,
        503,
        json!({"error":"inert-secret"}),
    );
    let refused = frame_result(next_reply(&mut reply, "provider failure reply").await);
    error(&refused, "provider_error", "transient");
    assert!(!refused.to_string().contains("inert-secret"));
    assert_no_session(&device.rig);

    let mut missing = auth(900);
    missing.as_object_mut().unwrap().remove("verification_uri");
    let refused = device.start("xai", missing).await;
    error(&refused, "provider_error", "transient");
    assert_no_session(&device.rig);

    let mut wire = auth(900);
    wire["verification_uri_complete"] = json!("urn:fixture:verification:complete");
    let complete = device.start("xai", wire).await;
    assert_eq!(complete["mode"], "device");
    assert_eq!(complete["url"], "urn:fixture:verification");
    assert_eq!(
        complete["url_complete"],
        "urn:fixture:verification:complete"
    );
    assert_eq!(complete["user_code"], "TEST-LOGIN");
    assert!(!complete.to_string().contains("inert-private"));

    let standard = device.start("xai", auth(900)).await;
    assert_eq!(standard["url"], "urn:fixture:verification");
    assert!(standard.get("url_complete").is_none());
    let openai = device
        .start(
            "openai",
            json!({"device_auth_id":"inert-private", "user_code":"TEST-LOGIN", "expires_in": 900}),
        )
        .await;
    assert_eq!(openai["mode"], "device");
    assert_eq!(openai["url"], "https://auth.openai.com/codex/device");
    assert!(openai.get("url_complete").is_none());
    assert!(!openai.to_string().contains("inert-private"));
    goodbye(&device.rig).await;
    assert_eq!(device.count.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn device_poll_intervals_and_typed_failures_map_to_terminal_events() {
    for (outcome, reason) in [
        ("access_denied", "provider_denied"),
        ("expired_token", "expired"),
        ("503", "provider_error"),
    ] {
        let mut device = DeviceRig::new().await;
        let started = device.start("xai", auth(900)).await;
        let mut stream = watch_waiting(&device.rig, id(&started), 29).await;
        let poll = device.poll(Duration::from_secs(5)).await;
        respond(
            poll,
            400,
            json!({"error":"authorization_pending", "interval": 7}),
        );
        let poll = device.poll(Duration::from_secs(7)).await;
        respond(poll, 400, json!({"error":"slow_down"}));
        let poll = device.poll(Duration::from_secs(12)).await;
        if outcome == "503" {
            respond(poll, 503, json!({}));
            let poll = device.poll(Duration::from_secs(12)).await;
            respond(poll, 503, json!({}));
            assert!(stream.try_recv().is_err());
            let poll = device.poll(Duration::from_secs(12)).await;
            respond(poll, 503, json!({}));
        } else {
            respond(poll, 400, json!({"error":outcome}));
        }
        watch_event(&mut stream, 29, failure(reason)).await;
        watch_end(&mut stream, 29).await;
        assert_eq!(device.rig.routes.3.registry().active, 0);
    }
}

#[tokio::test]
async fn cancel_deadline_and_route_close_drop_a_poll_in_flight() {
    for end in ["cancelled", "expired", "close"] {
        let mut device = DeviceRig::new().await;
        let started = device.start("xai", auth(6)).await;
        let mut stream = watch_waiting(&device.rig, id(&started), 3).await;
        let mut poll = device.poll(Duration::from_secs(5)).await;
        match end {
            "expired" => device.clock.step(Duration::from_secs(1)),
            "close" => goodbye(&device.rig).await,
            _ => assert_eq!(
                call(
                    &device.rig,
                    "login.cancel",
                    json!({"session": id(&started)})
                )
                .await,
                json!({})
            ),
        }
        wait_for_event(
            &format!("device poll to be dropped after {end}"),
            poll.closed(),
        )
        .await;
        if end == "close" {
            expect_closed(&mut stream, "watch sender to close on Goodbye").await;
            assert_no_session(&device.rig);
        } else {
            watch_event(&mut stream, 3, failure(end)).await;
            watch_end(&mut stream, 3).await;
        }
        device.clock.step(Duration::from_secs(900));
        assert_eq!(device.count.load(Ordering::SeqCst), 2);
        assert_eq!(device.rig.routes.3.registry().active, 0);
    }
}

#[tokio::test]
async fn the_fifth_terminal_evicts_only_the_oldest_entry_on_its_route() {
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    let other = (CHANNEL + 1, EPOCH);
    rig.admin.record_connector_bind(
        other.0,
        other.1,
        Principal::Direct,
        "fixture",
        Some("alfonso-desktop".into()),
        None,
        None,
        None,
    );
    rig.routes.install(other.0, other.1);
    let mut other_started = request_on(
        &rig,
        other,
        1,
        "login.start",
        json!({"provider":"google", "id":"apikey:google", "replace":false}),
    )
    .await;
    let other_started =
        frame_result(next_reply(&mut other_started, "start reply on the other route").await);
    let other_id = id(&other_started);
    error(
        &call(&rig, "login.cancel", json!({"session": other_id})).await,
        "login_session_unknown",
        "permanent",
    );
    let mut other_cancelled =
        request_on(&rig, other, 2, "login.cancel", json!({"session": other_id})).await;
    assert_eq!(
        frame_result(next_reply(&mut other_cancelled, "cancel reply on the other route").await),
        json!({})
    );
    let mut ids = Vec::new();
    for _ in 0..4 {
        let started = start_key(&rig).await;
        ids.push(id(&started).to_owned());
        assert_eq!(
            call(&rig, "login.cancel", json!({"session": id(&started)})).await,
            json!({})
        );
    }
    let oldest = &ids[0];
    let mut old = request(&rig, 35, "login.watch", json!({"session": oldest})).await;
    watch_event(&mut old, 35, failure("cancelled")).await;
    watch_end(&mut old, 35).await;
    let fifth = start_key(&rig).await;
    call(&rig, "login.cancel", json!({"session": id(&fifth)})).await;
    for (method, params) in [
        ("login.watch", json!({"session": oldest})),
        ("login.cancel", json!({"session": oldest})),
        ("login.complete", json!({"session": oldest, "key":"inert"})),
    ] {
        error(
            &call(&rig, method, params).await,
            "login_session_unknown",
            "permanent",
        );
    }
    assert_eq!(
        call(&rig, "login.cancel", json!({"session": ids[1]})).await,
        json!({})
    );
    assert_eq!(rig.routes.3.registry().entries.len(), 5);
    let mut still_retained = request(&rig, 36, "login.watch", json!({"session": ids[1]})).await;
    watch_event(&mut still_retained, 36, failure("cancelled")).await;
    watch_end(&mut still_retained, 36).await;
    goodbye(&rig).await;
    let mut other_terminal =
        request_on(&rig, other, 3, "login.watch", json!({"session": other_id})).await;
    watch_event(&mut other_terminal, 3, failure("cancelled")).await;
    watch_end(&mut other_terminal, 3).await;
    rig.routes.remove(other.0);
    assert_no_session(&rig);
}

#[tokio::test]
async fn login_watch_transport_cancel_and_session_end_only_publish_the_winner() {
    for session_ends_first in [false, true] {
        let rig = rig(TestHooks::default());
        bind_desktop(&rig).await;
        let started = start_key(&rig).await;
        let session = id(&started);
        let corr = 23;
        let (control, _) = mpsc::channel(1);
        let (route, mut rx) = mpsc::channel(4);
        let egress = Egress { control, route };
        handle_frame(
            request_frame(
                (CHANNEL, EPOCH),
                corr,
                "login.watch",
                json!({"session": session}),
            ),
            &egress,
            &rig.surface,
            &rig.admin,
            &rig.routes,
        )
        .await
        .unwrap();
        watch_event(&mut rx, corr, json!({"event": "waiting"})).await;

        let cancel_watch = |corr| {
            handle_frame(
                Frame::build_with_version(
                    PROTOCOL_VERSION,
                    FrameType::Cancel,
                    crate::control_flags(),
                    CHANNEL,
                    EPOCH,
                    corr,
                    Vec::new(),
                )
                .unwrap(),
                &egress,
                &rig.surface,
                &rig.admin,
                &rig.routes,
            )
        };
        cancel_watch(corr + 1).await.unwrap();
        if !session_ends_first {
            cancel_watch(corr).await.unwrap();
        }
        // The request registers its session outcome synchronously. Do not await its
        // reply before racing the transport CANCEL with the watch's terminal send.
        let mut reply = request(&rig, 31, "login.cancel", json!({"session": session})).await;
        cancel_watch(corr).await.unwrap();
        drop(egress);
        assert_eq!(
            frame_result(next_reply(&mut reply, "session cancel reply").await),
            json!({})
        );

        if session_ends_first {
            watch_event(&mut rx, corr, failure("cancelled")).await;
            watch_end(&mut rx, corr).await;
        } else {
            let terminal = next_reply(&mut rx, "CANCEL terminal").await;
            crate::assert_cancelled_watch(&terminal, CHANNEL, EPOCH, corr);
            expect_closed(&mut rx, "watch sender to close after CANCEL terminal").await;
        }
    }
}

#[tokio::test]
async fn second_watch_ends_the_first_and_cancel_ends_the_replacement() {
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    let started = start_key(&rig).await;
    let mut first = watch_waiting(&rig, id(&started), 23).await;
    let mut replacement = watch_waiting(&rig, id(&started), 27).await;
    watch_end(&mut first, 23).await;
    error(
        &call(
            &rig,
            "login.complete",
            json!({"session": id(&started), "callback":"inert"}),
        )
        .await,
        "invalid_params",
        "permanent",
    );
    assert!(replacement.try_recv().is_err());
    assert_eq!(
        call(&rig, "login.cancel", json!({"session": id(&started)})).await,
        json!({})
    );
    watch_event(&mut replacement, 27, failure("cancelled")).await;
    watch_end(&mut replacement, 27).await;
}

fn done() -> Value {
    json!({"event": "done", "id": "chatgpt:openai", "identity": {}, "notes": []})
}

fn browser_port(rig: &Rig, session: &str) -> u16 {
    let registry = rig.routes.3.registry();
    let Phase::Live(live) = &registry.entries[session].phase else {
        panic!("expected a live session")
    };
    let addr = live.listener.as_ref().unwrap().local_addr().unwrap();
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    addr.port()
}

fn browser_state(start: &Value) -> String {
    let url = reqwest::Url::parse(start["url"].as_str().unwrap()).unwrap();
    url.query_pairs()
        .find(|(name, _)| name == "state")
        .unwrap()
        .1
        .into_owned()
}

fn outside(port: u16) -> std::net::TcpListener {
    std::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).unwrap()
}

#[tokio::test]
async fn listener_setup_falls_back_only_for_a_code_display_wire() {
    let outside = outside(0);
    let port = outside.local_addr().unwrap().port();
    for (fail_listener, port) in [(false, port), (true, 0)] {
        let rig = rig(TestHooks {
            fail_listener,
            listener_port: Some(port),
            ..TestHooks::default()
        });
        bind_desktop(&rig).await;
        error(&start_browser(&rig).await, "login_port_busy", "transient");
        assert_no_session(&rig);
        let paste = call(
            &rig,
            "login.start",
            json!({"provider":"anthropic", "replace":false}),
        )
        .await;
        assert_eq!(paste["mode"], "paste");
        let url = reqwest::Url::parse(paste["url"].as_str().unwrap()).unwrap();
        assert!(url.query_pairs().any(|(key, value)| {
            key == "redirect_uri"
                && value
                    == login_provider("anthropic")
                        .unwrap()
                        .code_redirect_uri
                        .unwrap()
        }));
        goodbye(&rig).await;
    }
    drop(outside);
    let rig = rig(TestHooks {
        listener_port: Some(port),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let first = start_browser(&rig).await;
    assert_eq!(browser_port(&rig, id(&first)), port);
    error(&start_browser(&rig).await, "login_port_busy", "transient");
    assert_eq!(rig.routes.3.registry().active, 1);
}

#[tokio::test]
async fn loopback_port_is_released_on_every_session_exit() {
    for reason in ["done", "provider_denied", "cancelled", "expired", "close"] {
        let (clock, _) = Clock::new();
        let rig = rig(TestHooks {
            clock: Some(clock.clone()),
            transport: Some(Arc::new(BrowserReply)),
            ..TestHooks::default()
        });
        bind_desktop(&rig).await;
        let started = start_browser(&rig).await;
        let session = id(&started);
        let port = browser_port(&rig, session);
        let mut watched = watch_waiting(&rig, session, 33).await;
        let state = browser_state(&started);
        match reason {
            "done" => assert_eq!(call(&rig, "login.complete", json!({"session": session, "callback": format!("inert-code#{state}")})).await, json!({})),
            "provider_denied" => assert_eq!(call(&rig, "login.complete", json!({"session": session, "callback": format!("error=access_denied&state={state}")})).await, json!({})),
            "cancelled" => assert_eq!(call(&rig, "login.cancel", json!({"session": session})).await, json!({})),
            "expired" => clock.step(Duration::from_secs(300)),
            _ => goodbye(&rig).await,
        }
        if reason == "close" {
            expect_closed(&mut watched, "loopback watch sender to close on Goodbye").await;
        } else {
            watch_event(
                &mut watched,
                33,
                if reason == "done" {
                    done()
                } else {
                    failure(reason)
                },
            )
            .await;
            watch_end(&mut watched, 33).await;
        }
        drop(outside(port));
        assert_eq!(rig.routes.3.registry().active, 0);
    }
}

#[tokio::test]
async fn retained_and_committing_ids_are_redrawn_and_commit_releases_the_port() {
    let entered = Arc::new(Notify::new());
    let (clock, _) = Clock::new();
    let old_ids = Mutex::new(VecDeque::from([1, 1, 2, 2, 3, 4, 5]));
    let rig = rig(TestHooks {
        entropy: Some(Arc::new(move || {
            old_ids.lock().unwrap().pop_front().map(|b| [b; 16])
        })),
        clock: Some(clock.clone()),
        transport: Some(Arc::new(BrowserReply)),
        lock_waiting: Some(Arc::new({
            let entered = entered.clone();
            move || entered.notify_one()
        })),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let retained = start_key(&rig).await;
    assert_eq!(id(&retained), "01".repeat(16));
    call(&rig, "login.cancel", json!({"session": id(&retained)})).await;
    let committing = start_browser(&rig).await;
    let hold = rig
        .admin
        .login_engine()
        .acquire_admin_lock("chatgpt:openai")
        .await;
    assert_eq!(id(&committing), "02".repeat(16));
    let port = browser_port(&rig, id(&committing));
    let callback = format!("inert-code#{}", browser_state(&committing));
    assert_eq!(
        call(
            &rig,
            "login.complete",
            json!({"session": id(&committing), "callback":callback})
        )
        .await,
        json!({})
    );
    wait_for_event(
        "browser login to reach the commit barrier",
        entered.notified(),
    )
    .await;
    drop(outside(port));
    error(
        &call(
            &rig,
            "login.complete",
            json!({"session": id(&committing), "callback":callback}),
        )
        .await,
        "login_session_closed",
        "permanent",
    );
    let next = start_key(&rig).await;
    assert_eq!(id(&next), "03".repeat(16));
    for _ in 0..2 {
        assert_eq!(start_key(&rig).await["mode"], "key");
    }
    error(&start_key(&rig).await, "login_session_limit", "transient");
    let mut watched = watch_waiting(&rig, id(&committing), 23).await;
    assert_eq!(
        call(&rig, "login.cancel", json!({"session": id(&committing)})).await,
        json!({})
    );
    clock.step(Duration::from_secs(300));
    drop(hold);
    watch_event(&mut watched, 23, done()).await;
    watch_end(&mut watched, 23).await;
}

#[tokio::test]
async fn a_commit_outlives_rebind_without_retaining_or_sending_an_old_outcome() {
    let (clock, _) = Clock::new();
    let entered = Arc::new(Notify::new());
    let finishing = Arc::new(Notify::new());
    let rig = rig(TestHooks {
        clock: Some(clock.clone()),
        lock_waiting: Some(Arc::new({
            let entered = entered.clone();
            move || entered.notify_one()
        })),
        finished: Some(Arc::new({
            let finishing = finishing.clone();
            move || finishing.notify_one()
        })),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let credential = "apikey:cline-pass";
    let started = call(
        &rig,
        "login.start",
        json!({"provider":"cline-pass", "replace":false}),
    )
    .await;
    let hold = rig
        .admin
        .login_engine()
        .acquire_admin_lock(credential)
        .await;
    let mut waiting = watch_waiting(&rig, id(&started), 23).await;
    assert_eq!(
        call(
            &rig,
            "login.complete",
            json!({"session": id(&started), "key":"inert"})
        )
        .await,
        json!({})
    );
    wait_for_event("key login to reach the commit barrier", entered.notified()).await;
    clock.step(Duration::from_secs(300));
    assert!(matches!(
        rig.routes.3.registry().entries[id(&started)].phase,
        Phase::Committing {
            route_closed: false
        }
    ));
    wait_for_event(
        "desktop route rebind",
        rig.bind(EPOCH + 1, Principal::Direct, Some("alfonso-desktop"), None),
    )
    .await;
    expect_closed(&mut waiting, "old watch sender to close on rebind").await;
    assert!(matches!(
        rig.routes.3.registry().entries[id(&started)].phase,
        Phase::Committing { route_closed: true }
    ));
    assert!(matches!(
        rig.store.meta(credential),
        Err(StoreOpError::NotFound)
    ));
    drop(hold);
    wait_for_event(
        "claimed commit to finish after rebind",
        finishing.notified(),
    )
    .await;
    assert_no_session(&rig);
    assert!(rig.store.get(credential).is_ok());
    let audit = rig.store.read_audit(None).unwrap();
    assert!(audit
        .iter()
        .any(|entry| entry.actor == "operator_app:alfonso-desktop"
            && entry.credential_id.as_deref() == Some(credential)));
    let mut watch = request_on(
        &rig,
        (CHANNEL, EPOCH + 1),
        24,
        "login.watch",
        json!({"session": id(&started)}),
    )
    .await;
    error(
        &frame_result(
            next_reply(
                &mut watch,
                "unretained session refusal on the rebound route",
            )
            .await,
        ),
        "login_session_unknown",
        "permanent",
    );
}

async fn browser_callback(port: u16, path: &str, query: &str) -> String {
    let mut stream = wait_for_event(
        "browser connection to the loopback listener",
        TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
    )
    .await
    .unwrap();
    wait_for_event(
        "browser callback to be sent",
        stream.write_all(format!("GET {path}?{query} HTTP/1.1\r\n\r\n").as_bytes()),
    )
    .await
    .unwrap();
    let mut reply = String::new();
    wait_for_event(
        "browser callback response and socket close",
        stream.read_to_string(&mut reply),
    )
    .await
    .unwrap();
    reply
}

#[tokio::test]
async fn the_listener_ignores_invalid_inputs_and_shares_the_atomic_claim() {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(BrowserReply)),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let started = start_browser(&rig).await;
    let session = id(&started);
    let port = browser_port(&rig, session);
    let state = browser_state(&started);
    let path = login_shared::redirect_path(login_provider("openai").unwrap().redirect_uri);
    let mut watched = watch_waiting(&rig, session, 31).await;
    let valid = format!("code=inert-code&state={state}");
    for (path, query) in [
        (path, "code=inert-code"),
        (path, "code=inert-code&state=wrong"),
        (path, "error=access_denied&state=wrong"),
        ("/other", valid.as_str()),
    ] {
        let response = browser_callback(port, path, query).await;
        assert!(response.starts_with("HTTP/1.1 400"));
        assert!(response.contains("<h1>This sign-in didn't come through</h1>"));
        assert!(response.contains("Go back to CortexKit and start the sign-in again."));
        assert!(!response.contains("inert-code"));
        assert!(!response.contains("access_denied"));
        assert!(!response.contains(&state));
        assert!(watched.try_recv().is_err());
    }
    let result = call(
        &rig,
        "login.complete",
        json!({"session":session,"callback":"inert-code#wrong"}),
    )
    .await;
    error(&result, "callback_invalid", "permanent");
    let response = browser_callback(port, path, &valid).await;
    let (headers, page) = response.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200"));
    assert!(headers
        .lines()
        .any(|h| h == "Content-Type: text/html; charset=utf-8"));
    assert!(headers.lines().any(|h| h == "Connection: close"));
    assert!(headers.lines().any(|h| h == "Cache-Control: no-store"));
    let length = headers
        .lines()
        .find_map(|h| h.strip_prefix("Content-Length: "))
        .unwrap();
    assert_eq!(length.parse::<usize>().unwrap(), page.len());
    assert!(page.contains("<h1>You can close this tab</h1>"));
    assert!(page.contains("CortexKit is finishing your sign-in."));
    assert!(!page.contains("inert-code"));
    assert!(!page.contains(&state));
    watch_event(&mut watched, 31, done()).await;
    watch_end(&mut watched, 31).await;
    error(
        &call(
            &rig,
            "login.complete",
            json!({"session":session,"callback":valid}),
        )
        .await,
        "login_session_closed",
        "permanent",
    );
}

#[tokio::test]
async fn desktop_login_and_key_params_are_never_in_request_debug_or_decode_refusals() {
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    let marker = "never-print-inert-input";
    for method in [
        "login.complete",
        "login.start",
        "login.watch",
        "login.cancel",
        "gateway.create",
        "apikey.create",
    ] {
        let malformed = json!({"key":marker,"session":false});
        let request = ReadRequest {
            method: method.into(),
            params: malformed.clone(),
        };
        assert!(!format!("{request:?}").contains(marker));
        let result = call(&rig, method, malformed).await;
        error(&result, "invalid_params", "permanent");
        assert!(!result.to_string().contains(marker));
    }
}

fn create_record(rig: &Rig, id: &str) {
    rig.store
        .create(
            id,
            &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"inert".to_vec(), None),
        )
        .unwrap();
}

#[tokio::test]
async fn login_providers_lists_startable_entries_and_the_token_key() {
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    let listed = call(&rig, "login.providers", json!({})).await;
    let rows = listed["providers"].as_array().unwrap();
    let ids: Vec<&str> = rows.iter().map(|row| row["id"].as_str().unwrap()).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(ids, sorted, "rows are unique and sorted by id");

    // The real resolver over every entry of both tables, each with its own provider key
    // and default id. An entry counts only when the start selects that same entry.
    let sessions = LoginSessions::default();
    let start = |provider: &str, id: &str, account_id: Option<String>| {
        StartParams {
            provider: Some(provider.into()),
            id: Some(id.into()),
            resource: (provider == "mcp").then(|| "https://example.test/mcp".into()),
            replace: Some(false),
            replace_account: None,
            items: None,
            connect_ref: None,
            media: None,
            device: None,
            account_id,
            client_id: None,
            client_secret: None,
            scopes: None,
        }
        .resolve("test", &sessions)
    };
    let mut expected = std::collections::BTreeSet::new();
    for entry in LOGIN_PROVIDERS {
        if let Ok((_, Selection::Browser(wire, _, _) | Selection::Device(wire, _))) =
            start(entry.key, entry.default_id, None)
        {
            if wire.default_id == entry.default_id {
                expected.insert(entry.default_id);
            }
        }
    }
    for entry in API_KEY_PROVIDERS {
        let account = entry
            .account_id_prompt
            .map(|_| "0123456789abcdef0123456789abcdef".to_owned());
        if let Ok((_, Selection::Key(row, _))) = start(entry.key, entry.default_id, account) {
            if row.default_id == entry.default_id {
                expected.insert(entry.default_id);
            }
        }
    }
    expected.insert("tokenkey:appstoreconnect");
    assert_eq!(
        ids.iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        expected
    );

    let row = |id: &str| {
        rows.iter()
            .find(|row| row["id"] == id)
            .unwrap_or_else(|| panic!("{id} is listed"))
            .clone()
    };
    for (id, provider, mode) in [
        ("chatgpt:openai", "openai", "browser"),
        ("apikey:openai", "openai", "key"),
        ("apikey:google", "google", "key"),
        ("apikey:voyage", "voyage", "key"),
        ("copilot:github", "github-copilot", "device"),
    ] {
        assert_eq!(
            (row(id)["provider"].clone(), row(id)["mode"].clone()),
            (json!(provider), json!(mode))
        );
    }
    assert_eq!(
        row("apikey:cloudflare-workers-ai")["account_id"],
        "required"
    );
    assert_eq!(row("apikey:openai")["account_id"], "none");
    assert_eq!(row("apikey:voyage")["display_name"], "Voyage AI");
    let pagerduty = row("apikey:pagerduty");
    assert_eq!(pagerduty["mode"], "key");
    assert_eq!(pagerduty["display_name"], "PagerDuty");
    assert!(pagerduty.get("fields").is_none());
    assert_eq!(
        row("apikey:github"),
        json!({
            "id": "apikey:github", "provider": "github", "display_name": "GitHub",
            "mode": "key", "device_option": false, "account_id": "none",
            "key_url": api_key_provider("github").unwrap().dashboard_url,
        })
    );
    assert_eq!(
        row("apikey:openai")["display_name"],
        api_key_provider("openai").unwrap().display_name
    );
    assert_eq!(row("oauth:xai")["device_option"], true);
    assert_eq!(row("copilot:github")["device_option"], false);
    for (provider, name) in [
        ("notion", "Notion"),
        ("linear", "Linear"),
        ("atlassian", "Atlassian"),
        ("canva", "Canva"),
        ("stripe", "Stripe"),
        ("vercel", "Vercel"),
        ("google-workspace", "Google Workspace"),
        ("slack", "Slack"),
        ("figma", "Figma"),
        ("supabase", "Supabase"),
    ] {
        let id = format!("oauth:{provider}");
        let mut expected = json!({
            "id": id, "provider": provider, "display_name": name,
            "mode": "browser", "device_option": false, "account_id": "none",
        });
        // Only these two sign-ins take the person's own OAuth client.
        if matches!(provider, "google-workspace" | "slack") {
            expected["client"] = json!("own");
        }
        assert_eq!(row(&id), expected);
    }
    // Antigravity signs in through the browser like any other OAuth row.
    assert_eq!(
        row("antigravity:google"),
        json!({
            "id": "antigravity:google", "provider": "antigravity", "display_name": "Antigravity",
            "mode": "browser", "device_option": false, "account_id": "none",
            "warning": {
                "text": "Google doesn't allow using an Antigravity plan in other companies' apps, and it can take Antigravity away from your account. This also counts for reading your usage limits. With an API key you're on the safe side.",
                "rules": {"title": "Google's rules", "url": "https://antigravity.google/terms/"},
                "instead": "apikey:google",
            },
        })
    );
    assert_eq!(
        row("oauth:google"),
        json!({
            "id": "oauth:google", "provider": "google", "display_name": "Gemini",
            "mode": "browser", "device_option": false, "account_id": "none",
        })
    );
    assert!(
        !ids.contains(&"oauth:snowflake"),
        "oauth:snowflake must not be listed"
    );
    for proprietary in ["cursor", "devin", "snowflake", "digitalocean"] {
        assert!(
            rows.iter().all(|row| row["provider"] != proprietary),
            "{proprietary} must not be listed"
        );
    }
    for row in rows
        .iter()
        .filter(|row| row["id"] != "tokenkey:appstoreconnect")
    {
        let mut keys: Vec<&str> = row
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let mut expected = vec![
            "account_id",
            "device_option",
            "display_name",
            "id",
            "mode",
            "provider",
        ];
        if row["mode"] == "key" {
            let catalog_row = api_key_provider(row["provider"].as_str().unwrap()).unwrap();
            let page = catalog_row.key_page();
            assert_eq!(row.get("key_url").and_then(Value::as_str), page);
            if page.is_some() {
                expected.push("key_url");
            }
            let note = catalog_row.note();
            assert_eq!(row.get("note").and_then(Value::as_str), note);
            if let Some(note) = note {
                assert!(!note.is_empty());
                expected.push("note");
            }
            expected.sort_unstable();
        }
        if row["provider"] == "mcp" {
            expected.push("resource_required");
            assert_eq!(row["resource_required"], true);
        }
        if matches!(row["provider"].as_str(), Some("google-workspace" | "slack")) {
            expected.push("client");
            expected.sort_unstable();
        }
        if matches!(
            row["id"].as_str(),
            Some("oauth:anthropic" | "antigravity:google")
        ) {
            expected.push("warning");
        }
        assert_eq!(keys, expected);
    }
    let own_client: Vec<&str> = rows
        .iter()
        .filter(|row| row.get("client").is_some())
        .map(|row| row["provider"].as_str().unwrap())
        .collect();
    assert_eq!(own_client, ["google-workspace", "slack"]);
    // The prompted row is listed, and starting it still needs the account id.
    error(
        &call(
            &rig,
            "login.start",
            json!({"provider":"cloudflare-workers-ai", "replace":false}),
        )
        .await,
        "invalid_params",
        "permanent",
    );
}

#[tokio::test]
async fn media_catalog_advertises_only_key_rows_with_media_defaults_at_ask() {
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    let automatic = call(&rig, "login.providers", json!({})).await;
    assert_eq!(automatic, providers());
    assert!(automatic["providers"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row.get("media_choice").is_none()));

    rig.store
        .record_safety_raises(credentials_core::settings::SafetySettings::STRICT)
        .unwrap();
    let ask = call(&rig, "login.providers", json!({})).await;
    let before = automatic["providers"].as_array().unwrap();
    let after = ask["providers"].as_array().unwrap();
    assert_eq!(before.len(), after.len());
    for (automatic, ask) in before.iter().zip(after) {
        assert_eq!(automatic["id"], ask["id"]);
        let id = ask["id"].as_str().unwrap();
        let expects_choice = ask["mode"] == "key"
            && credentials_core::catalog::category_defaults(id)
                .iter()
                .any(|group| group == "media-provider");
        assert_eq!(
            ask.get("media_choice"),
            expects_choice.then_some(&Value::Bool(true)),
            "{id}"
        );
    }
    assert!(after
        .iter()
        .any(|row| row["id"] == "apikey:openai" && row["media_choice"] == true));
}

#[tokio::test]
async fn media_key_sessions_report_drop_and_honor_yes_with_or_without_connect_ref() {
    use credentials_core::refresh_adapters::fixture::FixtureTransport;
    use credentials_core::settings::SafetySettings;
    let rig = rig(TestHooks {
        transport: Some(Arc::new(FixtureTransport::new(
            (0..4)
                .map(|_| {
                    Ok(HttpResponse {
                        status: 200,
                        body: b"{}".to_vec(),
                    })
                })
                .collect(),
        ))),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    approve_connect(&rig, "openai", "card");
    for (index, label, reference, media, dropped) in [
        (41, "plain-absent", None, None, true),
        (42, "plain-yes", None, Some(true), false),
        (43, "connect-no", Some("card"), Some(false), true),
        (44, "connect-yes", Some("another-card"), Some(true), false),
    ] {
        let credential_id = format!("apikey:openai:{label}");
        let mut params = json!({"provider":"openai", "id":credential_id, "replace":false});
        if let Some(reference) = reference {
            params["connect_ref"] = json!(reference);
        }
        if let Some(media) = media {
            params["media"] = json!(media);
        }
        let started = call(&rig, "login.start", params).await;
        assert_eq!(started["mode"], "key");
        let mut watch = watch_waiting(&rig, id(&started), index).await;
        // Raise the setting after the first session starts, before it deposits.
        rig.store
            .record_safety_raises(SafetySettings::STRICT)
            .unwrap();
        assert_eq!(
            call(
                &rig,
                "login.complete",
                json!({"session": id(&started), "key":"fixture-key"})
            )
            .await,
            json!({})
        );
        let (notes, categories) = if dropped {
            (vec!["media_dropped"], vec!["llm-provider"])
        } else {
            (vec![], vec!["llm-provider", "media-provider"])
        };
        watch_event(
            &mut watch,
            index,
            json!({"event":"done", "id":credential_id, "identity":{}, "notes":notes}),
        )
        .await;
        watch_end(&mut watch, index).await;
        assert_eq!(
            rig.store.meta(&credential_id).unwrap().categories,
            categories
        );
    }
    let pinned: String = rig
        .db()
        .query_row("SELECT credential_id FROM flow_entry_grants", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(pinned, "apikey:openai:connect-no");
}

#[tokio::test]
async fn media_registered_apikey_create_applies_the_explicit_choice_without_a_catalog_row() {
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    rig.store
        .set_registered_provider_audited(
            "fixture-media-service",
            &["media-provider".into()],
            &[],
            AuditCtx::admin(AuditOp::ProviderSet),
        )
        .unwrap();
    rig.store
        .record_safety_raises(credentials_core::settings::SafetySettings::STRICT)
        .unwrap();
    for (label, media, dropped) in [
        ("absent", None, true),
        ("no", Some(false), true),
        ("yes", Some(true), false),
    ] {
        let name = format!("fixture-media-service:{label}");
        let mut params = json!({"name":name,"key":"fixture-key"});
        if let Some(media) = media {
            params["media"] = json!(media);
        }
        let id = format!("apikey:{name}");
        let reply = call(&rig, "apikey.create", params).await;
        let mut expected =
            json!({"id":id,"incarnation":rig.store.credential_incarnation(&id).unwrap()});
        if dropped {
            expected["media_dropped"] = json!(true);
        }
        assert_eq!(reply, expected);
        assert_eq!(
            rig.store.meta(&id).unwrap().categories,
            if dropped {
                vec![]
            } else {
                vec!["media-provider"]
            }
        );
    }
}

#[tokio::test]
async fn media_nonboolean_requests_are_refused_without_writing() {
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    let before = rig.store.audit_tip().unwrap();
    for (method, params) in [
        (
            "login.start",
            json!({"provider":"openai","id":"apikey:openai","replace":false}),
        ),
        (
            "apikey.create",
            json!({"name":"fixture-media-service","key":"fixture-key"}),
        ),
        (
            "key.create",
            json!({"provider":"appstoreconnect","fields":{}}),
        ),
    ] {
        for value in [Value::Null, json!("yes"), json!(1)] {
            let mut request = params.clone();
            request["media"] = value;
            let result = call(&rig, method, request).await;
            assert_eq!(result["error"]["code"], "invalid_params", "{method}");
            assert_eq!(result["error"]["class"], "permanent", "{method}");
            assert_eq!(rig.store.audit_tip().unwrap(), before);
        }
    }
    assert_no_session(&rig);
}

#[tokio::test]
async fn login_start_by_id_derives_the_provider_of_an_existing_record() {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(NoOutbound)),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    for id in [
        "chatgpt:openai",
        "apikey:google",
        "apikey:openai:work",
        "apikey:cloudflare-workers-ai",
        "oauth:google",
        "oauth:snowflake",
        "oauth:not-a-catalog-provider",
    ] {
        create_record(&rig, id);
    }
    for (params, mode) in [
        (json!({"id":"chatgpt:openai", "replace":true}), "loopback"),
        (json!({"id":"apikey:google", "replace":true}), "key"),
        (json!({"id":"apikey:openai:work", "replace":true}), "key"),
        (
            json!({"id":"apikey:cloudflare-workers-ai", "replace":true,
                "account_id":"0123456789abcdef0123456789abcdef"}),
            "key",
        ),
        // Gemini CLI signs in again through the browser like any other OAuth row.
        (json!({"id":"oauth:google", "replace":true}), "loopback"),
    ] {
        let started = call(&rig, "login.start", params.clone()).await;
        assert_eq!(started["mode"], mode, "{params}");
        call(&rig, "login.cancel", json!({"session": id(&started)})).await;
    }
    let audit = rig.store.read_audit(None).unwrap();
    for (params, code) in [
        (
            json!({"id":"chatgpt:openai", "replace":false}),
            "invalid_params",
        ),
        (json!({"replace":true}), "invalid_params"),
        (
            json!({"id":"apikey:openai:work", "replace":true, "device":true}),
            "invalid_params",
        ),
        (
            json!({"id":"apikey:cloudflare-workers-ai", "replace":true}),
            "invalid_params",
        ),
        (
            json!({"id":"oauth:snowflake", "replace":true}),
            "provider_required",
        ),
        (
            json!({"id":"oauth:not-a-catalog-provider", "replace":true}),
            "provider_required",
        ),
    ] {
        error(&call(&rig, "login.start", params).await, code, "permanent");
    }
    let missing = raw_reply(
        &rig,
        "login.start",
        json!({"id":"oauth:anthropic", "replace":true}),
    )
    .await;
    assert_eq!(
        (missing.header.ty, missing.body),
        (
            FrameType::Response,
            serde_json::to_vec(&uniform_not_found()).unwrap()
        )
    );
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    assert_eq!(rig.routes.3.registry().active, 0);
}

/// Resolves a `login.start` for `provider` and `id` without starting anything.
fn resolve_start(provider: &str, id: &str) -> Result<(Target, Selection), Refusal> {
    StartParams {
        provider: Some(provider.to_owned()),
        id: Some(id.to_owned()),
        resource: None,
        replace: Some(false),
        replace_account: None,
        items: None,
        connect_ref: None,
        media: None,
        device: None,
        account_id: None,
        client_id: None,
        client_secret: None,
        scopes: None,
    }
    .resolve("test", &LoginSessions::default())
}

#[tokio::test]
async fn login_start_in_every_mode_refuses_a_label_that_key_create_would_refuse() {
    // Every catalog key row's own default id must still start a key session.
    for row in credentials_core::catalog::PROVIDER_CATALOG.api_keys {
        let name = row.default_id.strip_prefix("apikey:").unwrap();
        assert!(
            crate::login_shared::api_key_id(name).is_ok(),
            "{}",
            row.default_id
        );
    }
    // Every browser or device row that starts with its default id also starts with a
    // labelled id, and refuses a label with a space, as key rows do.
    let mut checked = 0;
    for row in LOGIN_PROVIDERS {
        if resolve_start(row.key, row.default_id).is_err() {
            // Rows that need a server address, or that `login.start` does not serve.
            continue;
        }
        checked += 1;
        let work = format!("{}:work", row.default_id);
        assert!(resolve_start(row.key, &work).is_ok(), "{work}");
        for label in [
            "two words",
            "tab\there",
            "bell\u{7}",
            "pipe|label",
            "a:b",
            "",
        ] {
            let id = format!("{}:{label}", row.default_id);
            assert!(
                matches!(resolve_start(row.key, &id), Err(Refusal::InvalidParams)),
                "{id}"
            );
        }
    }
    assert!(checked > 10, "only {checked} login rows resolved");
    let rig = rig(TestHooks {
        transport: Some(Arc::new(NoOutbound)),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let audit = rig.store.read_audit(None).unwrap();
    for id in [
        "apikey:openai:two words",
        "apikey:openai:tab\there",
        "apikey:openai:bell\u{7}",
        "apikey:openai:pipe|label",
    ] {
        for replace in [false, true] {
            let params = json!({"provider":"openai", "id":id, "replace":replace});
            let reply = call(&rig, "login.start", params).await;
            error(&reply, "invalid_params", "permanent");
        }
        assert!(matches!(rig.store.meta(id), Err(StoreOpError::NotFound)));
    }
    // The same labels are refused for browser and device sign-ins.
    for (provider, id, device) in [
        ("anthropic", "oauth:anthropic:two words", false),
        ("antigravity", "antigravity:google:two words", false),
        ("google", "oauth:google:pipe|label", false),
        ("xai", "oauth:xai:tab\there", true),
        ("github-copilot", "copilot:github:bell\u{7}", false),
    ] {
        for replace in [false, true] {
            let params = json!({"provider":provider, "id":id, "replace":replace, "device":device});
            let reply = call(&rig, "login.start", params).await;
            error(&reply, "invalid_params", "permanent");
        }
        assert!(matches!(rig.store.meta(id), Err(StoreOpError::NotFound)));
    }
    assert_no_session(&rig);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    // A record stored under such an id by another path cannot be signed in to
    // again by id either.
    create_record(&rig, "apikey:openai:two words");
    create_record(&rig, "oauth:anthropic:two words");
    let audit = rig.store.read_audit(None).unwrap();
    for id in ["apikey:openai:two words", "oauth:anthropic:two words"] {
        error(
            &call(&rig, "login.start", json!({"id":id, "replace":true})).await,
            "invalid_params",
            "permanent",
        );
    }
    assert_no_session(&rig);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    let started = call(
        &rig,
        "login.start",
        json!({"provider":"openai", "id":"apikey:openai:work", "replace":false}),
    )
    .await;
    assert_eq!(started["mode"], "key");
    call(&rig, "login.cancel", json!({"session": id(&started)})).await;
}

#[tokio::test]
async fn login_start_by_id_starts_a_device_login_where_the_entry_has_one() {
    for (params, event) in [
        (
            json!({"id":"copilot:github", "replace":true}),
            "copilot device start",
        ),
        (
            json!({"id":"oauth:xai", "replace":true, "device":true}),
            "xai device start",
        ),
    ] {
        let mut device = DeviceRig::new().await;
        create_record(&device.rig, params["id"].as_str().unwrap());
        let mut reply = request(&device.rig, 1, "login.start", params).await;
        respond(
            device.next_outbound("device authorization request").await,
            200,
            auth(900),
        );
        let started = frame_result(next_reply(&mut reply, event).await);
        assert_eq!(started["mode"], "device", "{event}");
    }
}
