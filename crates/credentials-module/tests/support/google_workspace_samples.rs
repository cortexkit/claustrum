use std::collections::BTreeMap;

use base64::Engine as _;
use credentials_core::google_workspace as workspace;
use credentials_core::own_client::{self, Provider as OwnClientProvider};
use credentials_core::refresh_adapters::fixture::FixtureTransport;
use credentials_core::store::{GrantOperation, SelectorKind};
use sha2::{Digest, Sha256};

use super::*;
use crate::operator_op_tests::desktop_samples::sample;

const CLIENT: &str = "fixture-desktop-client";
const SECRET: &str = "fixture-private-workspace-client";
const ACCESS: &str = "fixture-workspace-access";
const REFRESH: &str = "fixture-workspace-refresh";
const GOOGLE_ID: &str = "fixture-google-subject";
const GMAIL: &str = "https://www.googleapis.com/auth/gmail.send";
const CALENDAR: &str = "https://www.googleapis.com/auth/calendar.events";
const ALIAS: &str = "https://www.googleapis.com/auth/userinfo.email";
const EMAIL: &str = "fixture@example.test";

#[derive(Clone, Default)]
pub(super) struct Logs(pub(super) Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Logs {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        self.0.lock().unwrap().push(format!("{span:?}"));
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, fields: &tracing::span::Record<'_>) {
        self.0.lock().unwrap().push(format!("{fields:?}"));
    }
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        self.0.lock().unwrap().push(format!("{event:?}"));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn token(refresh: bool, calendar: bool) -> Result<HttpResponse, RefreshError> {
    let scopes = if calendar {
        format!("openid {GMAIL} {CALENDAR} {ALIAS}")
    } else {
        format!("openid {GMAIL} {ALIAS}")
    };
    let mut body = json!({"access_token": ACCESS, "scope": scopes, "expires_in": 2147483647_i64});
    if refresh {
        body["refresh_token"] = json!(REFRESH);
    }
    response(body)
}

fn response(body: Value) -> Result<HttpResponse, RefreshError> {
    Ok(HttpResponse {
        status: 200,
        body: body.to_string().into_bytes(),
    })
}

fn identity(subject: &str) -> Result<HttpResponse, RefreshError> {
    response(json!({"sub":subject, "email":EMAIL, "email_verified":true}))
}

fn first_params() -> Value {
    json!({"provider":"google-workspace", "replace":false, "client_id":CLIENT,
           "client_secret":SECRET, "scopes":[GMAIL]})
}

fn reconsent_params() -> Value {
    json!({"provider":"google-workspace", "replace":true, "id":workspace::DEFAULT_ID, "scopes":[CALENDAR]})
}

struct SignInCase {
    sample: Value,
    redirect: String,
    challenge: String,
}

async fn capture(rig: &Rig, params: Value, expected: Value) -> SignInCase {
    let start_frame = raw_reply(rig, "login.start", params.clone()).await;
    let mut start = sample(&start_frame);
    let login = start["body"]["result"].clone();
    assert_eq!(login["mode"], "loopback");
    let session = id(&login);
    let url = login["url"].as_str().unwrap();
    let mut authorize = reqwest::Url::parse(url).unwrap();
    assert_eq!(authorize.host_str(), Some("accounts.google.com"));
    assert_eq!(authorize.path(), "/o/oauth2/v2/auth");
    let fields = authorize
        .query_pairs()
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        fields["client_id"],
        params["client_id"].as_str().unwrap_or(CLIENT)
    );
    assert_eq!(fields["prompt"], "consent");
    assert_eq!(fields["access_type"], "offline");
    assert_eq!(fields["include_granted_scopes"], "true");
    assert_eq!(fields["code_challenge_method"], "S256");
    assert_eq!(
        fields["redirect_uri"],
        format!(
            "http://127.0.0.1:{}/oauth2callback",
            browser_port(rig, session)
        )
    );
    let mut wanted = vec!["email", GMAIL, "openid"];
    if params["replace"] == true {
        wanted.extend([ALIAS, CALENDAR]);
    }
    wanted.sort_unstable();
    assert_eq!(
        fields["scope"].split_ascii_whitespace().collect::<Vec<_>>(),
        wanted
    );
    let mut query: Vec<_> = authorize.query_pairs().into_owned().collect();
    for (key, value) in &mut query {
        *value = match key.as_str() {
            "state" => "fixed-fixture-state".into(),
            "code_challenge" => "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            "redirect_uri" => "http://127.0.0.1:49152/oauth2callback".into(),
            _ => continue,
        };
    }
    authorize.query_pairs_mut().clear().extend_pairs(query);
    start["body"]["result"]["url"] = json!(authorize.as_str());

    let mut replies = request(rig, 41, "login.watch", json!({"session":session})).await;
    let waiting = sample(&next_reply(&mut replies, "Workspace waiting").await);
    assert_eq!(
        waiting,
        json!({"frame":"StreamData", "body":{"event":"waiting"}})
    );
    let complete = raw_reply(
        rig,
        "login.complete",
        json!({"session":session, "callback":format!("fixture-code#{}", fields["state"])}),
    )
    .await;
    assert_eq!(frame_result(complete.clone()), json!({}));
    let terminal = sample(&next_reply(&mut replies, "Workspace terminal").await);
    assert_eq!(terminal, json!({"frame":"StreamData", "body":expected}));
    let end = sample(&next_reply(&mut replies, "Workspace stream end").await);
    assert_eq!(end["frame"], "StreamEnd");
    expect_closed(&mut replies, "Workspace watch closes").await;
    if params.get("client_secret").is_some() {
        assert!(!format!("{start} {waiting} {terminal}").contains(SECRET));
    }
    SignInCase {
        sample: json!({"start":start, "complete":sample(&complete), "watch":[waiting, terminal, end]}),
        redirect: fields["redirect_uri"].clone(),
        challenge: fields["code_challenge"].clone(),
    }
}

fn workspace_done() -> Value {
    json!({"event":"done", "id":workspace::DEFAULT_ID,
           "identity":{"account_id":GOOGLE_ID,"email":EMAIL}, "notes":[]})
}

fn assert_exchange(http: &FixtureTransport, index: usize, login: &SignInCase, client: &str) {
    let requests = http.requests();
    let request = &requests[index];
    assert_eq!(request.url, workspace::TOKEN_URL);
    assert_eq!(request.method, "POST");
    let mut form_url = reqwest::Url::parse(workspace::TOKEN_URL).unwrap();
    form_url.set_query(Some(std::str::from_utf8(&request.body).unwrap()));
    let form = form_url
        .query_pairs()
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(form["code"], "fixture-code");
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["redirect_uri"], login.redirect);
    assert_eq!(form["client_id"], client);
    assert!(form["client_secret"] == SECRET);
    assert_eq!(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(form["code_verifier"].as_bytes())),
        login.challenge
    );
}

#[tokio::test]
async fn workspace_desktop_wire_samples_and_read_scope_parity() {
    let logs = Logs::default();
    let _logs = tracing::subscriber::set_default(logs.clone());
    tracing::info!("workspace log capture control");
    let http = Arc::new(FixtureTransport::new(vec![
        token(false, false),
        token(true, false),
        response(json!({"email":EMAIL, "email_verified":true})),
        token(true, false),
        identity(GOOGLE_ID),
        token(false, false),
        token(false, true),
        identity("fixture-other-subject"),
        token(false, true),
        identity(GOOGLE_ID),
        token(false, true),
        identity(GOOGLE_ID),
    ]));
    let (clock, _) = Clock::new();
    let entropy = AtomicUsize::new(0);
    let rig = rig(TestHooks {
        transport: Some(http.clone()),
        clock: Some(clock),
        entropy: Some(Arc::new(move || {
            Some([entropy.fetch_add(1, Ordering::SeqCst) as u8; 16])
        })),
        ..Default::default()
    });
    let mut refusals = serde_json::Map::new();
    rig.bind(EPOCH, Principal::Direct, None, None).await;
    let unstamped = raw_reply(&rig, "login.start", first_params()).await;
    assert_operator_carrier_required(unstamped.header.ty, &unstamped.body, "login.start");
    refusals.insert("operator_carrier_required".into(), sample(&unstamped));
    goodbye(&rig).await;
    bind_desktop(&rig).await;

    let mut invalid_scope = first_params();
    invalid_scope["scopes"] = json!(["not-allowed"]);
    let mut wrong_provider = first_params();
    wrong_provider["provider"] = json!("openai");
    for (code, params) in [
        ("scope_not_allowed", invalid_scope),
        ("invalid_params", wrong_provider),
    ] {
        let frame = raw_reply(&rig, "login.start", params).await;
        error(&frame_result(frame.clone()), code, "permanent");
        refusals.insert(code.into(), sample(&frame));
    }
    assert!(http.requests().is_empty());
    assert_no_session(&rig);

    let untouched = rig.store.read_audit(None).unwrap();
    for reason in ["refresh_token_missing", "identity_missing"] {
        let case = capture(&rig, first_params(), failure(reason)).await;
        refusals.insert(reason.into(), case.sample);
        assert!(matches!(
            rig.store.meta(workspace::DEFAULT_ID),
            Err(StoreOpError::NotFound)
        ));
        assert_eq!(rig.store.read_audit(None).unwrap(), untouched);
    }
    let first = capture(&rig, first_params(), workspace_done()).await;
    assert_exchange(&http, 3, &first, CLIENT);
    let stored = rig.store.get(workspace::DEFAULT_ID).unwrap();
    assert_eq!(stored.identity.account_id.as_deref(), Some(GOOGLE_ID));
    assert_eq!(stored.identity.email.as_deref(), Some(EMAIL));
    assert_eq!(
        own_client::granted_scopes(&stored).unwrap(),
        [GMAIL, ALIAS, "openid"]
    );

    let mut other_client = reconsent_params();
    other_client["client_id"] = json!("fixture-other-client");
    other_client["client_secret"] = json!(SECRET);
    let audit = rig.store.read_audit(None).unwrap();
    for (reason, params, outcome) in [
        (
            "scope_not_granted",
            reconsent_params(),
            json!({"event":"failed", "reason":"scope_not_granted", "missing_scopes":[CALENDAR]}),
        ),
        (
            "account_changed",
            reconsent_params(),
            failure("account_changed"),
        ),
        ("client_mismatch", other_client, failure("client_mismatch")),
    ] {
        let case = capture(&rig, params, outcome).await;
        refusals.insert(reason.into(), case.sample);
        assert_eq!(rig.store.get(workspace::DEFAULT_ID).unwrap(), stored);
        assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    }
    let reconsent = capture(&rig, reconsent_params(), workspace_done()).await;
    assert_exchange(&http, 10, &reconsent, CLIENT);
    let requests = http.requests();
    assert_eq!(requests.len(), 12);
    let userinfo = &requests[11];
    assert_eq!(userinfo.url, workspace::USERINFO_URL);
    assert_eq!(userinfo.method, "GET");
    assert_eq!(
        userinfo.headers,
        [("Authorization".into(), format!("Bearer {ACCESS}"))]
    );
    let persisted = rig.store.get(workspace::DEFAULT_ID).unwrap();
    assert_eq!(persisted.record_version, stored.record_version + 1);
    assert!(
        OwnClientProvider::Workspace
            .credential(&persisted)
            .unwrap()
            .refresh_token
            .expose()
            == REFRESH
    );

    let connectors = call(&rig, "connectors.list", json!({})).await;
    let mut connector = connectors["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == workspace::DEFAULT_ID)
        .unwrap()
        .clone();
    assert_eq!(connector["category"], "connector");
    goodbye(&rig).await;
    let reader = "workspace-reader";
    for op in [GrantOperation::List, GrantOperation::Read] {
        rig.store
            .create_read_grant_audited(
                "reserved",
                reader,
                SelectorKind::Category,
                "connector",
                op,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    rig.bind(EPOCH, reserved(reader), None, None).await;
    let listing = call(&rig, "credential.list_scoped", json!({})).await;
    let mut listed = listing["credentials"][0].clone();
    assert_eq!(listed["id"], workspace::DEFAULT_ID);
    assert_eq!(listed["auth_method"], "oauth");
    assert_eq!(listed["scopes"], json!([CALENDAR, GMAIL, ALIAS, "openid"]));
    assert_eq!(connector["scopes"], listed["scopes"]);
    let get = sample(
        &raw_reply(
            &rig,
            "credential.get_scoped",
            json!({"credential_id":workspace::DEFAULT_ID}),
        )
        .await,
    );
    assert_eq!(
        get["body"]["result"]["hosts"],
        json!([
            "calendarmcp.googleapis.com",
            "chatmcp.googleapis.com",
            "docsmcp.googleapis.com",
            "drivemcp.googleapis.com",
            "gmailmcp.googleapis.com",
            "people.googleapis.com",
            "sheetsmcp.googleapis.com",
            "slidesmcp.googleapis.com",
            "tasksmcp.googleapis.com",
        ])
    );
    assert_eq!(get["body"]["result"]["payload"], json!(ACCESS.as_bytes()));

    let captured = logs.0.lock().unwrap().join("\n");
    assert!(captured.contains("workspace log capture control"));
    let encoded = format!(
        "{listed} {connector} {get} {captured} {:?}",
        rig.store.read_audit(None).unwrap()
    );
    let fingerprint = format!("{:x}", Sha256::digest(CLIENT.as_bytes()));
    for forbidden in [SECRET, REFRESH, CLIENT, &fingerprint[..16]] {
        assert!(!encoded.contains(forbidden));
    }
    let debug = format!(
        "{:?}",
        ReadRequest {
            method: "login.start".into(),
            params: first_params()
        }
    );
    assert!(
        !debug.contains(SECRET),
        "route request Debug must not expose login params"
    );
    assert_eq!(listed["incarnation"], connector["incarnation"]);
    listed["incarnation"] = json!("00000000000000000000000000000000");
    connector["incarnation"] = listed["incarnation"].clone();
    connector["added_at_ms"] = json!(1755000000000_i64);
    let cases = json!({"first_sign_in":first.sample,"reconsent_added_calendar":reconsent.sample,
        "refusals":refusals,"list_scoped":listed,"get_scoped":get,"connectors_list_after_reconsent":connector});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/google-workspace-signin-v1/desktop.json");
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}
