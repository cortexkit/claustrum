use std::collections::BTreeMap;

use base64::Engine as _;
use credentials_core::engine::{EngineError, RefreshEngine};
use credentials_core::record::RecordState;
use credentials_core::refresh_adapters::{fixture::FixtureTransport, registered_refresh_adapters};
use credentials_core::slack;
use credentials_core::test_support::log_capture::CapturedLogs;
use sha2::{Digest, Sha256};

use super::*;
use crate::operator_op_tests::desktop_samples::sample;

const CLIENT: &str = "fixture-slack-client";
const OTHER_CLIENT: &str = "fixture-other-slack-client";
const SECRET: &str = "fixture-slack-client-secret";
const ACCESS: &str = "fixture-slack-access-token";
const REFRESH: &str = "fixture-slack-refresh-token";
const ROTATED: &str = "fixture-slack-rotated-token";
const CODE: &str = "fixture-slack-authorization-code";
const ID: &str = "oauth:slack";

fn token(team: &str, user: &str, scopes: &str) -> Value {
    json!({"ok":true, "access_token":ACCESS, "token_type":"Bearer", "scope":scopes,
           "user_id":user, "app_id":"AFIXTURE", "team":{"id":team,"name":"Example Workspace"},
           "enterprise":{"id":"EFIXTURE"}, "is_enterprise_install":false})
}

fn response(body: Value) -> Result<HttpResponse, RefreshError> {
    Ok(HttpResponse {
        status: 200,
        body: body.to_string().into_bytes(),
    })
}

fn params(replace: bool, scopes: &[&str]) -> Value {
    let mut params = json!({"provider":"slack", "id":ID, "replace":replace, "scopes":scopes});
    if !replace {
        params["client_id"] = json!(CLIENT);
        params["client_secret"] = json!(SECRET);
    }
    params
}

struct Capture {
    wire: Value,
    redirect: String,
    challenge: String,
}

async fn capture(rig: &Rig, params: Value, expected_scopes: &str, expected: Value) -> Capture {
    let mut start = sample(&raw_reply(rig, "login.start", params.clone()).await);
    let result = &start["body"]["result"];
    assert_eq!(result["mode"], "loopback");
    let session = id(result).to_owned();
    let mut authorize = reqwest::Url::parse(result["url"].as_str().unwrap()).unwrap();
    assert_eq!(authorize.scheme(), "https");
    assert_eq!(authorize.host_str(), Some("slack.com"));
    assert_eq!(authorize.path(), "/oauth/v2_user/authorize");
    let fields = authorize
        .query_pairs()
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        fields["client_id"],
        params["client_id"].as_str().unwrap_or(CLIENT)
    );
    assert_eq!(fields["user_scope"], expected_scopes);
    assert!(!fields.contains_key("scope"));
    assert!(!fields.contains_key("client_secret"));
    assert_eq!(fields["code_challenge_method"], "S256");
    assert_eq!(
        fields["redirect_uri"],
        format!(
            "http://127.0.0.1:{}/oauth2callback",
            browser_port(rig, &session)
        )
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
    let waiting = sample(&next_reply(&mut replies, "Slack waiting").await);
    assert_eq!(
        waiting,
        json!({"frame":"StreamData", "body":{"event":"waiting"}})
    );
    let complete = raw_reply(
        rig,
        "login.complete",
        json!({"session":session, "callback":format!("{CODE}#{}", fields["state"])}),
    )
    .await;
    assert_eq!(frame_result(complete.clone()), json!({}));
    let terminal = sample(&next_reply(&mut replies, "Slack terminal").await);
    assert_eq!(terminal, json!({"frame":"StreamData", "body":expected}));
    let end = sample(&next_reply(&mut replies, "Slack stream end").await);
    assert_eq!(end["frame"], "StreamEnd");
    expect_closed(&mut replies, "Slack watch closes").await;
    Capture {
        wire: json!({"start":start,"complete":sample(&complete), "watch":[waiting, terminal, end]}),
        redirect: fields["redirect_uri"].clone(),
        challenge: fields["code_challenge"].clone(),
    }
}

fn assert_exchange(http: &FixtureTransport, index: usize, login: &Capture, client: &str) {
    let requests = http.requests();
    let request = &requests[index];
    assert_eq!(request.url, "https://slack.com/api/oauth.v2.user.access");
    assert_eq!(request.method, "POST");
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{client}:{SECRET}"));
    assert!(request.headers == [("Authorization".into(), format!("Basic {basic}"))]);
    let mut form_url = reqwest::Url::parse(slack::TOKEN_URL).unwrap();
    form_url.set_query(Some(std::str::from_utf8(&request.body).unwrap()));
    let form = form_url.query_pairs().collect::<BTreeMap<_, _>>();
    assert_eq!(form["code"], CODE);
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["redirect_uri"], login.redirect);
    assert!(!form.contains_key("client_id"));
    assert!(!form.contains_key("client_secret"));
    assert_eq!(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(form["code_verifier"].as_bytes())),
        login.challenge
    );
}

#[tokio::test]
async fn slack_desktop_wire_samples_and_refresh() {
    let logs = CapturedLogs::new();
    let _capture = logs.on_this_thread();
    let good = token("TFIXTURE", "UFIXTURE", "search:read,channels:read");
    let mut rejected = good.clone();
    // Include valid-looking tokens and identity so only checking `ok` can reject it.
    rejected["ok"] = json!(false);
    rejected["error"] = json!("invalid_code");
    let mut no_team_id = good.clone();
    no_team_id["team"] = json!({"name":"Example Workspace"});
    let mut no_user_id = good.clone();
    no_user_id["user_id"] = Value::Null;
    let mut rotating = good.clone();
    rotating["refresh_token"] = json!(REFRESH);
    rotating["expires_in"] = json!(3600);
    let http = Arc::new(FixtureTransport::new(vec![
        response(rejected),
        response(no_team_id),
        response(no_user_id),
        response(token("TFIXTURE", "UFIXTURE", "channels:read")),
        response(good.clone()),
        response(token("TOTHER", "UFIXTURE", "search:read,channels:read")),
        response(token("TFIXTURE", "UOTHER", "search:read,channels:read")),
        response(good),
        response(rotating),
    ]));
    let (clock, _) = Clock::new();
    let entropy = AtomicUsize::new(0);
    let rig = rig(TestHooks {
        transport: Some(http.clone()),
        clock: Some(clock),
        entropy: Some(Arc::new(move || {
            Some([entropy.fetch_add(1, Ordering::SeqCst) as u8; 16])
        })),
        deposited: Some(log_from_the_commit()),
        ..Default::default()
    });
    bind_desktop(&rig).await;
    let scopes = ["search:read", "channels:read"];
    let joined = "channels:read,search:read";
    let done = json!({"event":"done", "id":ID, "identity":{"account_id":"EFIXTURE:TFIXTURE:UFIXTURE","org_name":"Example Workspace"}, "notes":[]});
    let mut refusals = serde_json::Map::new();
    let empty_audit = rig.store.read_audit(None).unwrap();
    for (name, expected) in [
        ("ok_false", failure("callback_invalid")),
        ("missing_team", failure("identity_missing")),
        ("missing_user", failure("identity_missing")),
        (
            "missing_scope",
            json!({"event":"failed", "reason":"scope_not_granted", "missing_scopes":["search:read"]}),
        ),
    ] {
        let attempt = capture(&rig, params(false, &scopes), joined, expected).await;
        refusals.insert(name.into(), attempt.wire);
        assert!(
            matches!(rig.store.meta(ID), Err(StoreOpError::NotFound)),
            "{name} must not store a token"
        );
        assert_eq!(rig.store.read_audit(None).unwrap(), empty_audit);
    }
    let first = capture(&rig, params(false, &scopes), joined, done.clone()).await;
    assert_exchange(&http, 4, &first, CLIENT);
    let stored = rig.store.get(ID).unwrap();
    let oauth = stored.oauth.as_ref().unwrap();
    assert!(oauth.access_token.expose() == ACCESS);
    assert!(oauth.refresh_token.expose().is_empty());
    assert_eq!(oauth.expires_at_ms, None);

    // Forcing a read of a non-rotating token must not call the endpoint.
    let refresh_http = Arc::new(FixtureTransport::new(vec![
        Err(RefreshError::Transport(format!(
            "test transport echoed {SECRET}"
        ))),
        response(
            json!({"ok":true, "access_token":"fixture-slack-fresh-access", "refresh_token":ROTATED, "expires_in":3600}),
        ),
        response(json!({"ok":true, "access_token":ACCESS, "expires_in":3600})),
        response(
            json!({"ok":false, "error":"token_revoked", "access_token":ACCESS, "expires_in":3600}),
        ),
    ]));
    let engine = RefreshEngine::new(
        rig.store.clone(),
        registered_refresh_adapters(Default::default()),
        refresh_http.clone(),
    );
    assert_eq!(engine.get(ID, None, true).await.unwrap(), stored);
    assert_eq!(engine.get(ID, Some(i64::MAX), false).await.unwrap(), stored);
    assert!(refresh_http.requests().is_empty());

    let mut other_client = params(true, &[]);
    other_client["client_id"] = json!(OTHER_CLIENT);
    other_client["client_secret"] = json!(SECRET);
    let audit = rig.store.read_audit(None).unwrap();
    let other_account = account_changed_under_one_name(ID, "Example Workspace");
    for (name, params, end) in [
        ("different_team", params(true, &[]), other_account.clone()),
        ("different_user", params(true, &[]), other_account),
        ("different_client", other_client, failure("client_mismatch")),
    ] {
        let attempt = capture(&rig, params, joined, end).await;
        refusals.insert(name.into(), attempt.wire);
        assert_eq!(rig.store.get(ID).unwrap(), stored);
        assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    }
    let reconsent = capture(&rig, params(true, &[]), joined, done).await;
    assert_exchange(&http, 8, &reconsent, CLIENT);
    let before_refresh = rig.store.get(ID).unwrap();
    assert!(
        before_refresh
            .oauth
            .as_ref()
            .unwrap()
            .refresh_token
            .expose()
            == REFRESH
    );
    assert!(before_refresh.expires_at_ms.is_some());

    rig.forget_sign_in_times();
    let connectors = call(&rig, "connectors.list", json!({})).await;
    let mut row = connectors["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == ID)
        .unwrap()
        .clone();
    assert_eq!(row["scopes"], json!(["channels:read", "search:read"]));
    assert_eq!(row["category"], "connector");
    row["incarnation"] = json!("00000000000000000000000000000000");
    row["added_at_ms"] = json!(1755000000000_i64);

    assert!(matches!(
        engine.get(ID, None, true).await,
        Err(EngineError::RefreshFailed(RefreshError::Transport(_)))
    ));
    assert_eq!(rig.store.meta(ID).unwrap().state, RecordState::Active);
    let refreshed = engine.get(ID, None, true).await.unwrap();
    assert!(refreshed.oauth.as_ref().unwrap().refresh_token.expose() == ROTATED);
    assert!(
        refreshed.oauth.as_ref().unwrap().access_token.expose() == "fixture-slack-fresh-access"
    );
    let retained = engine.get(ID, None, true).await.unwrap();
    assert!(retained.oauth.as_ref().unwrap().refresh_token.expose() == ROTATED);
    assert!(matches!(
        engine.get(ID, None, true).await,
        Err(EngineError::RefreshFailed(RefreshError::InvalidGrant(_)))
    ));
    assert_eq!(rig.store.meta(ID).unwrap().state, RecordState::NeedsReauth);
    assert!(engine.get(ID, None, true).await.is_err());
    let requests = refresh_http.requests();
    assert_eq!(requests.len(), 4);
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT}:{SECRET}"));
    for (request, refresh) in requests.iter().zip([REFRESH, REFRESH, ROTATED, ROTATED]) {
        assert_eq!(request.url, slack::TOKEN_URL);
        assert!(request.headers == [("Authorization".into(), format!("Basic {basic}"))]);
        assert!(
            request.body == format!("grant_type=refresh_token&refresh_token={refresh}").as_bytes()
        );
    }

    let cases = json!({"first_sign_in":first.wire, "reconsent_with_rotation":reconsent.wire, "refusals":refusals, "connectors_list":row});
    let bytes = serde_json::to_string_pretty(&cases).unwrap() + "\n";
    let audit = format!("{:?}", rig.store.read_audit(None).unwrap());
    let request_debug = format!(
        "{:?}",
        ReadRequest {
            method: "login.start".into(),
            params: params(false, &scopes)
        }
    );
    let private = [
        SECRET,
        ACCESS,
        REFRESH,
        ROTATED,
        CODE,
        "fixture-slack-fresh-access",
        &basic,
    ];
    // The refused refresh above has a log line with the sign-in's id.
    logs.assert_never_logged(ID, private);
    logs.assert_never_logged(COMMITTED, private);
    for forbidden in private {
        assert!(!bytes.contains(forbidden));
        assert!(!audit.contains(forbidden));
        assert!(!request_debug.contains(forbidden));
    }
    let path = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/slack-signin-v1/desktop.json");
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}
