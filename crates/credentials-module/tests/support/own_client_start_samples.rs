use std::collections::BTreeMap;

use credentials_core::refresh_adapters::fixture::FixtureTransport;
use credentials_core::refresh_adapters::{HttpResponse, RefreshError};

use super::*;
use crate::operator_op_tests::desktop_samples::sample;

const CLIENT_SECRET_PLACEHOLDER: &str = "<client-secret>";
const CODE: &str = "synthetic-own-client-authorization-code";

const WORKSPACE_ID: &str = "oauth:google-workspace:own-client-start";
const WORKSPACE_CLIENT: &str = "synthetic-workspace-client";
const WORKSPACE_OTHER_CLIENT: &str = "synthetic-other-workspace-client";
const WORKSPACE_SECRET: &str = "synthetic-workspace-private-client";
const WORKSPACE_OTHER_SECRET: &str = "synthetic-other-workspace-private-client";
const WORKSPACE_ACCESS: &str = "synthetic-workspace-private-access";
const WORKSPACE_REFRESH: &str = "synthetic-workspace-private-refresh";
const WORKSPACE_SUBJECT: &str = "synthetic-google-subject";
const WORKSPACE_EMAIL: &str = "workspace@example.test";
const GMAIL: &str = "https://www.googleapis.com/auth/gmail.send";
const CALENDAR: &str = "https://www.googleapis.com/auth/calendar.events";
const DRIVE: &str = "https://www.googleapis.com/auth/drive.readonly";

const SLACK_ID: &str = "oauth:slack:own-client-start";
const SLACK_CLIENT: &str = "synthetic-slack-client";
const SLACK_OTHER_CLIENT: &str = "synthetic-other-slack-client";
const SLACK_SECRET: &str = "synthetic-slack-private-client";
const SLACK_OTHER_SECRET: &str = "synthetic-other-slack-private-client";
const SLACK_ACCESS: &str = "synthetic-slack-private-access";

struct ProviderSpec {
    provider: &'static str,
    id: &'static str,
    client: &'static str,
    other_client: &'static str,
    secret: &'static str,
    other_secret: &'static str,
    first_scope: &'static str,
    added_scope: &'static str,
    missing_scope: &'static str,
    replies: Vec<Result<HttpResponse, RefreshError>>,
    expected_requests: usize,
}

fn response(body: Value) -> Result<HttpResponse, RefreshError> {
    Ok(HttpResponse {
        status: 200,
        body: body.to_string().into_bytes(),
    })
}

fn workspace_token(scopes: String, refresh: bool) -> Result<HttpResponse, RefreshError> {
    let mut body = json!({
        "access_token": WORKSPACE_ACCESS,
        "scope": scopes,
        "expires_in": 3600,
    });
    if refresh {
        body["refresh_token"] = json!(WORKSPACE_REFRESH);
    }
    response(body)
}

fn workspace_identity() -> Result<HttpResponse, RefreshError> {
    response(json!({
        "sub": WORKSPACE_SUBJECT,
        "email": WORKSPACE_EMAIL,
        "email_verified": true,
    }))
}

fn slack_token(scopes: &str) -> Result<HttpResponse, RefreshError> {
    response(json!({
        "ok": true,
        "access_token": SLACK_ACCESS,
        "token_type": "Bearer",
        "scope": scopes,
        "user_id": "synthetic-user",
        "app_id": "SYNTHETICAPP",
        "team": {"id": "synthetic-team", "name": "Synthetic Workspace"},
        "enterprise": null,
        "is_enterprise_install": false,
    }))
}

fn workspace_spec() -> ProviderSpec {
    let initial = format!("openid email {GMAIL}");
    let replaced = format!("openid email {GMAIL} {CALENDAR}");
    ProviderSpec {
        provider: "google-workspace",
        id: WORKSPACE_ID,
        client: WORKSPACE_CLIENT,
        other_client: WORKSPACE_OTHER_CLIENT,
        secret: WORKSPACE_SECRET,
        other_secret: WORKSPACE_OTHER_SECRET,
        first_scope: GMAIL,
        added_scope: CALENDAR,
        missing_scope: DRIVE,
        replies: vec![
            workspace_token(initial, true),
            workspace_identity(),
            workspace_token(replaced.clone(), false),
            workspace_identity(),
            workspace_token(replaced.clone(), false),
            workspace_identity(),
            workspace_token(replaced, false),
        ],
        expected_requests: 7,
    }
}

fn slack_spec() -> ProviderSpec {
    ProviderSpec {
        provider: "slack",
        id: SLACK_ID,
        client: SLACK_CLIENT,
        other_client: SLACK_OTHER_CLIENT,
        secret: SLACK_SECRET,
        other_secret: SLACK_OTHER_SECRET,
        first_scope: "search:read",
        added_scope: "channels:read",
        missing_scope: "files:read",
        replies: vec![
            slack_token("search:read"),
            slack_token("channels:read,search:read"),
            slack_token("channels:read,search:read"),
            slack_token("channels:read,search:read"),
        ],
        expected_requests: 4,
    }
}

fn first_params(spec: &ProviderSpec) -> Value {
    json!({
        "provider": spec.provider,
        "id": spec.id,
        "replace": false,
        "client_id": spec.client,
        "client_secret": spec.secret,
        "scopes": [spec.first_scope],
    })
}

fn replacement_params(spec: &ProviderSpec, scopes: &[&str]) -> Value {
    json!({
        "provider": spec.provider,
        "id": spec.id,
        "replace": true,
        "scopes": scopes,
    })
}

fn public_params(params: &Value) -> Value {
    let mut params = params.clone();
    if params.get("client_secret").is_some() {
        params["client_secret"] = json!(CLIENT_SECRET_PLACEHOLDER);
    }
    params
}

fn recording(params: &Value, reply: Value) -> Value {
    json!({
        "request": {"method": "login.start", "params": public_params(params)},
        "reply": reply,
    })
}

fn insert_case(cases: &mut serde_json::Map<String, Value>, name: String, case: Value) {
    assert!(cases.insert(name, case).is_none(), "duplicate sample case");
}

async fn capture_refusal(rig: &Rig, params: Value) -> Value {
    let frame = raw_reply(rig, "login.start", params.clone()).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let reply = sample(&frame);
    assert_eq!(
        reply,
        json!({"frame":"Response", "body":{"result":{"error":{
            "class":"permanent",
            "code":"invalid_params",
            "message":"The login parameters are invalid.",
        }}}})
    );
    assert_no_session(rig);
    recording(&params, reply)
}

fn expected_scope(spec: &ProviderSpec, url: &BTreeMap<String, String>) -> String {
    match spec.provider {
        "google-workspace" => url["scope"].clone(),
        "slack" => url["user_scope"].clone(),
        _ => unreachable!(),
    }
}

async fn capture_completion(
    rig: &Rig,
    spec: &ProviderSpec,
    params: Value,
    wanted_scope: &str,
    expected_terminal: Value,
) -> Value {
    let frame = raw_reply(rig, "login.start", params.clone()).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let mut reply = sample(&frame);
    let result = reply["body"]["result"].clone();
    assert_eq!(result["mode"], "loopback");
    let session = id(&result).to_owned();
    assert_eq!(session.len(), 32);
    assert!(session
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));

    let mut authorize = reqwest::Url::parse(result["url"].as_str().unwrap()).unwrap();
    let (host, path) = match spec.provider {
        "google-workspace" => ("accounts.google.com", "/o/oauth2/v2/auth"),
        "slack" => ("slack.com", "/oauth/v2_user/authorize"),
        _ => unreachable!(),
    };
    assert_eq!(authorize.scheme(), "https");
    assert_eq!(authorize.host_str(), Some(host));
    assert_eq!(authorize.path(), path);
    let fields = authorize
        .query_pairs()
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        fields["client_id"],
        params["client_id"].as_str().unwrap_or(spec.client)
    );
    assert_eq!(expected_scope(spec, &fields), wanted_scope);
    assert_eq!(fields["code_challenge_method"], "S256");
    assert_eq!(
        fields["redirect_uri"],
        format!(
            "http://127.0.0.1:{}/oauth2callback",
            browser_port(rig, &session)
        )
    );
    assert!(!fields.contains_key("client_secret"));
    if spec.provider == "google-workspace" {
        assert_eq!(fields["prompt"], "consent");
        assert_eq!(fields["access_type"], "offline");
        assert_eq!(fields["include_granted_scopes"], "true");
    } else {
        assert!(!fields.contains_key("scope"));
    }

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
    reply["body"]["result"]["url"] = json!(authorize.as_str());

    let mut watch = request(rig, 41, "login.watch", json!({"session": session})).await;
    let waiting = sample(&next_reply(&mut watch, "own-client waiting").await);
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
    assert_eq!(frame_result(complete), json!({}));
    let terminal = sample(&next_reply(&mut watch, "own-client terminal").await);
    assert_eq!(
        terminal,
        json!({"frame":"StreamData", "body":expected_terminal})
    );
    let end = sample(&next_reply(&mut watch, "own-client stream end").await);
    assert_eq!(end["frame"], "StreamEnd");
    expect_closed(&mut watch, "own-client watch closes").await;

    let mut case = recording(&params, reply);
    case["terminal"] = terminal;
    case
}

fn terminal(spec: &ProviderSpec) -> Value {
    match spec.provider {
        "google-workspace" => json!({
            "event": "done",
            "id": spec.id,
            "identity": {"account_id":WORKSPACE_SUBJECT, "email":WORKSPACE_EMAIL},
            "notes": [],
        }),
        "slack" => json!({
            "event": "done",
            "id": spec.id,
            "identity": {
                "account_id":"synthetic-team:synthetic-user",
                "org_name":"Synthetic Workspace",
            },
            "notes": [],
        }),
        _ => unreachable!(),
    }
}

async fn record_provider(mut spec: ProviderSpec, cases: &mut serde_json::Map<String, Value>) {
    let http = Arc::new(FixtureTransport::new(std::mem::take(&mut spec.replies)));
    let (clock, _) = Clock::new();
    let draws = Arc::new(AtomicUsize::new(0));
    let entropy = Arc::clone(&draws);
    let rig = rig(TestHooks {
        transport: Some(http.clone()),
        clock: Some(clock),
        entropy: Some(Arc::new(move || {
            Some([entropy.fetch_add(1, Ordering::SeqCst) as u8; 16])
        })),
        ..Default::default()
    });
    bind_desktop(&rig).await;

    let audit = rig.store.read_audit(None).unwrap();
    let mut connect_ref = first_params(&spec);
    connect_ref["connect_ref"] = json!("catalog-connect");
    let refusals = [
        (
            format!("{}_partial_client", spec.provider),
            json!({
                "provider":spec.provider,
                "id":spec.id,
                "replace":false,
                "client_id":spec.client,
            }),
        ),
        (
            format!("{}_new_id_without_client", spec.provider),
            json!({
                "provider":spec.provider,
                "id":spec.id,
                "replace":false,
                "scopes":[spec.first_scope],
            }),
        ),
        (format!("{}_connect_ref", spec.provider), connect_ref),
    ];
    for (name, params) in refusals {
        insert_case(cases, name, capture_refusal(&rig, params).await);
    }
    if spec.provider == "google-workspace" {
        let params = json!({
            "provider":"anthropic",
            "id":"oauth:anthropic",
            "replace":false,
            "client_id":"synthetic-anthropic-client",
            "client_secret":WORKSPACE_SECRET,
        });
        insert_case(
            cases,
            "anthropic_client_fields".into(),
            capture_refusal(&rig, params).await,
        );
    }
    assert!(http.requests().is_empty(), "refusals reached provider I/O");
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);

    let first_scope = match spec.provider {
        "google-workspace" => format!("email {GMAIL} openid"),
        "slack" => "search:read".into(),
        _ => unreachable!(),
    };
    let first = capture_completion(
        &rig,
        &spec,
        first_params(&spec),
        &first_scope,
        terminal(&spec),
    )
    .await;
    insert_case(cases, format!("{}_new_id", spec.provider), first);
    assert_eq!(rig.store.get(spec.id).unwrap().record_version, 1);

    let replacement_scope = match spec.provider {
        "google-workspace" => format!("email {CALENDAR} {GMAIL} openid"),
        "slack" => "channels:read,search:read".into(),
        _ => unreachable!(),
    };
    let replacement = capture_completion(
        &rig,
        &spec,
        replacement_params(&spec, &[spec.first_scope, spec.added_scope]),
        &replacement_scope,
        terminal(&spec),
    )
    .await;
    insert_case(
        cases,
        format!("{}_replace_reuse", spec.provider),
        replacement,
    );
    let stored = rig.store.get(spec.id).unwrap();
    assert_eq!(stored.record_version, 2);
    let audit = rig.store.read_audit(None).unwrap();

    let mut different = replacement_params(&spec, &[]);
    different["client_id"] = json!(spec.other_client);
    different["client_secret"] = json!(spec.other_secret);
    let mismatch_name = match spec.provider {
        "google-workspace" => "client_mismatch",
        "slack" => "different_client",
        _ => unreachable!(),
    };
    let mismatch = capture_completion(
        &rig,
        &spec,
        different,
        &replacement_scope,
        failure("client_mismatch"),
    )
    .await;
    insert_case(
        cases,
        format!("{}_{mismatch_name}", spec.provider),
        mismatch,
    );
    assert_eq!(rig.store.get(spec.id).unwrap(), stored);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);

    let missing_scope = match spec.provider {
        "google-workspace" => format!("email {CALENDAR} {DRIVE} {GMAIL} openid"),
        "slack" => "channels:read,files:read,search:read".into(),
        _ => unreachable!(),
    };
    let missing_name = match spec.provider {
        "google-workspace" => "scope_not_granted",
        "slack" => "missing_scope",
        _ => unreachable!(),
    };
    let missing = capture_completion(
        &rig,
        &spec,
        replacement_params(
            &spec,
            &[spec.first_scope, spec.added_scope, spec.missing_scope],
        ),
        &missing_scope,
        json!({
            "event":"failed",
            "reason":"scope_not_granted",
            "missing_scopes":[spec.missing_scope],
        }),
    )
    .await;
    insert_case(cases, format!("{}_{missing_name}", spec.provider), missing);
    assert_eq!(rig.store.get(spec.id).unwrap(), stored);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    assert_eq!(http.requests().len(), spec.expected_requests);
}

#[tokio::test]
async fn own_client_start_samples_are_producer_generated_and_pinned() {
    let mut cases = serde_json::Map::new();
    record_provider(workspace_spec(), &mut cases).await;
    record_provider(slack_spec(), &mut cases).await;
    let corpus = json!({"v":"ck-own-client-start-samples/v1", "cases":cases});
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    for private in [
        WORKSPACE_SECRET,
        WORKSPACE_OTHER_SECRET,
        WORKSPACE_ACCESS,
        WORKSPACE_REFRESH,
        SLACK_SECRET,
        SLACK_OTHER_SECRET,
        SLACK_ACCESS,
        CODE,
    ] {
        assert!(!bytes.contains(private), "sample contains private input");
    }
    super::desktop_samples::pin_samples(
        "own-client-start-v1",
        &[
            (
                "README.md",
                include_bytes!("../fixtures/own-client-start-v1/README.md"),
            ),
            ("cases.json", bytes.as_bytes()),
        ],
    );
}
