use super::super::mcp_tests::{
    client_document_reply, document_discovery_replies, provider_reply, sign_in_replies,
    CLIENT_DOCUMENT_URL,
};
use super::*;
use credentials_core::refresh_adapters::fixture::FixtureTransport;

const RESOURCE: &str = "https://mcp.example.test/team/mcp";
const OTHER_RESOURCE: &str = "https://mcp.example.test/personal/mcp";
const ISSUER: &str = "https://issuer.example.test";
const DEFAULT_ID: &str = "oauth:mcp:mcp.example.test";
const EXPLICIT_ID: &str = "oauth:mcp:personal";
const HOSTED_ID: &str = "oauth:notion";
const ORDINARY_ID: &str = "oauth:anthropic";
const CALLBACK_CODE: &str = "fixture-mcp-code";
const ACCESS: &str = "mcp-inert-access";
const REFRESH: &str = "fixture-mcp-refresh";

fn issuer_replies(resource: &str) -> impl Iterator<Item = HttpResponse> {
    [
        provider_reply(401, json!(null)),
        provider_reply(
            200,
            json!({"resource":resource,"authorization_servers":[ISSUER],"scopes_supported":["read"]}),
        ),
    ]
    .into_iter()
    .chain(sign_in_replies(ISSUER, "fixture-mcp-client", REFRESH))
}

fn reply(frame: &Frame) -> Value {
    json!({
        "frame":format!("{:?}", frame.header.ty),
        "body_utf8":std::str::from_utf8(&frame.body).unwrap(),
    })
}

fn case(description: &str, method: &str, params: Value, replies: Vec<Value>) -> Value {
    json!({"description":description,"method":method,"params":params,"replies":replies})
}

fn reply_replacing_string(frame: &Frame, from: &str, to: &str) -> Value {
    let mut captured = reply(frame);
    let body = captured["body_utf8"].as_str().unwrap();
    let from = serde_json::to_string(from).unwrap();
    let to = serde_json::to_string(to).unwrap();
    assert_eq!(body.matches(&from).count(), 1);
    captured["body_utf8"] = json!(body.replacen(&from, &to, 1));
    captured
}

fn pin_start_url(frame: &Frame, url: &str, port: u16) -> Value {
    let (endpoint, query) = url.split_once('?').unwrap();
    // Keep the emitted query order and encoding, replacing only the random
    // OAuth values and the OS-assigned callback port.
    let mut replaced = 0;
    let query = query
        .split('&')
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap();
            let fixed = match key {
                "state" => "00000000000000000000000000000000".to_owned(),
                "code_challenge" => "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                "redirect_uri" => {
                    let port = format!("%3A{port}%2F");
                    assert!(value.contains(&port));
                    value.replacen(&port, "%3A49152%2F", 1)
                }
                _ => return pair.to_owned(),
            };
            assert!(!value.is_empty());
            replaced += 1;
            format!("{key}={fixed}")
        })
        .collect::<Vec<_>>()
        .join("&");
    assert_eq!(replaced, 3);

    reply_replacing_string(frame, url, &format!("{endpoint}?{query}"))
}

async fn capture_browser_sign_in(
    rig: &Rig,
    params: Value,
    credential_id: &str,
    description: &str,
) -> (Value, Value) {
    let response = raw_reply(rig, "login.start", params.clone()).await;
    assert_eq!(response.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    let start = &body["result"];
    assert_eq!(start["mode"], "loopback");
    let session = id(start);
    let resource = params["resource"].as_str().unwrap();
    let url = start["url"].as_str().unwrap();
    assert!(reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .any(|(key, value)| key == "resource" && value == resource));
    let captured = pin_start_url(&response, url, browser_port(rig, session));

    let watch_params = json!({"session":session});
    let mut watch = request(rig, 41, "login.watch", watch_params.clone()).await;
    let waiting = next_reply(&mut watch, "MCP sign-in waiting").await;
    assert_eq!(waiting.header.ty, FrameType::StreamData);
    assert_eq!(frame_body(&waiting), json!({"event":"waiting"}));

    // Submit the synthetic browser callback through the desktop RPC so the
    // recording never has to open a browser or connect to a socket.
    let state = browser_state(start);
    let complete = json!({"session":session,"callback":format!("{CALLBACK_CODE}#{state}")});
    assert_eq!(call(rig, "login.complete", complete).await, json!({}));

    let done = next_reply(&mut watch, "MCP sign-in done").await;
    assert_eq!(done.header.ty, FrameType::StreamData);
    assert_eq!(
        frame_body(&done),
        json!({"event":"done","id":credential_id,"identity":{},"notes":[]})
    );
    let end = next_reply(&mut watch, "MCP sign-in stream end").await;
    assert_eq!(end.header.ty, FrameType::StreamEnd);
    expect_closed(&mut watch, "MCP sign-in watch to close").await;
    assert_eq!(
        rig.store.meta(credential_id).unwrap().resource.as_deref(),
        Some(resource)
    );
    (
        case(description, "login.start", params, vec![captured]),
        case(
            "The fake issuer completes sign-in and the watch returns the stored credential id.",
            "login.watch",
            watch_params,
            vec![reply(&waiting), reply(&done), reply(&end)],
        ),
    )
}

fn frame_body(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}

async fn capture_connectors(rig: &Rig) -> [(String, Value); 2] {
    for (id, adapter) in [(HOSTED_ID, "hosted-mcp"), (ORDINARY_ID, "anthropic")] {
        let oauth = credentials_core::OAuthCredential {
            access_token: ACCESS.to_owned().into(),
            refresh_token: REFRESH.to_owned().into(),
            expires_at_ms: None,
            token_url: format!("{ISSUER}/token"),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        };
        let record = VaultRecord::new_oauth("fixture", adapter, oauth, ACCESS.as_bytes().to_vec());
        assert!(record.resource.is_none());
        rig.store.create(id, &record).unwrap();
    }
    for (index, id) in [DEFAULT_ID, EXPLICIT_ID, HOSTED_ID, ORDINARY_ID]
        .into_iter()
        .enumerate()
    {
        rig.store
            .force_credential_incarnation_for_test(id, &format!("{:032x}", index + 1));
    }
    rig.db()
        .execute("UPDATE credentials SET created_at_ms = 1755000000000", [])
        .unwrap();

    // This set was published before the vault recorded grants and sign-in times. Turn
    // the two sign-ins into records from then, so that the rows and their digest keep
    // the published bytes.
    rig.forget_sign_in_times();
    for id in [DEFAULT_ID, EXPLICIT_ID] {
        let mut record = rig.store.get(id).unwrap();
        assert!(record.granted_scopes.take().is_some());
        rig.store.replace_envelope_for_test(id, record);
    }

    let mut watch = request(rig, 42, "connectors.watch", json!({})).await;
    let notice_frame = next_reply(&mut watch, "first connector notice").await;
    assert_eq!(notice_frame.header.ty, FrameType::StreamData);
    let notice = frame_body(&notice_frame);
    let epoch = notice["epoch"].as_str().unwrap();
    assert_eq!(epoch.len(), 32);
    let captured_notice =
        reply_replacing_string(&notice_frame, epoch, "cccccccccccccccccccccccccccccccc");

    let listing_frame = raw_reply(rig, "connectors.list", json!({})).await;
    assert_eq!(listing_frame.header.ty, FrameType::Response);
    let listing = frame_body(&listing_frame);
    let result = &listing["result"];
    assert!(result["version"].is_string());
    assert_eq!(
        notice,
        json!({"kind":"changed","epoch":epoch,"seq":1,"version":result["version"]})
    );
    let rows = result["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for (id, resource) in [
        (DEFAULT_ID, Some(json!(RESOURCE))),
        (EXPLICIT_ID, Some(json!(OTHER_RESOURCE))),
        (HOSTED_ID, Some(json!("https://mcp.notion.com/mcp"))),
        (ORDINARY_ID, None),
    ] {
        let row = rows.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(row.get("resource"), resource.as_ref(), "{id}");
    }

    [
        (
            "watch_connector_version".into(),
            case(
                "The first connector notice announces the version of the inventory, without rows.",
                "connectors.watch",
                json!({}),
                vec![captured_notice],
            ),
        ),
        (
            "list_connectors_after_notice".into(),
            case(
                "Reading the announced version shows generic and hosted MCP addresses beside an ordinary login.",
                "connectors.list",
                json!({}),
                vec![reply(&listing_frame)],
            ),
        ),
    ]
}

async fn capture_describe(rig: &Rig) -> [(String, Value); 2] {
    const UNCONNECTED_RESOURCE: &str = "https://mcp.example.test/other/mcp";
    let params = json!({"providers":["mcp"],"resources":[RESOURCE, UNCONNECTED_RESOURCE]});
    let description = raw_reply(rig, "connect.describe", params.clone()).await;
    assert_eq!(description.header.ty, FrameType::Response);
    assert_eq!(
        frame_body(&description)["result"],
        json!({
            "providers":{"mcp":{"display_name":"MCP server","mode":"browser"}},
            "resources":{
                (RESOURCE):{"connected":true},
                (UNCONNECTED_RESOURCE):{"connected":false},
            },
        })
    );

    let invalid_params = json!({
        "providers":["mcp"],"resources":["http://mcp.example.test/team/mcp"],
    });
    let refusal = raw_reply(rig, "connect.describe", invalid_params.clone()).await;
    assert_eq!(refusal.header.ty, FrameType::Error);
    assert_eq!(frame_body(&refusal)["code"], "invalid_params");

    [
        (
            "describe_stored_resources".into(),
            case(
                "Only the exact signed-in path is connected; the other path on the same host is not.",
                "connect.describe",
                params,
                vec![reply(&description)],
            ),
        ),
        (
            "describe_refuse_invalid_resource".into(),
            case(
                "Connect refuses a non-loopback HTTP address in resources.",
                "connect.describe",
                invalid_params,
                vec![reply(&refusal)],
            ),
        ),
    ]
}

#[test]
fn desktop_mcp_signin_samples_regenerate_byte_for_byte() {
    crate::test_support::run_recording(record_desktop_mcp_signin_samples);
}

async fn record_desktop_mcp_signin_samples() {
    let transport = Arc::new(FixtureTransport::new(
        [RESOURCE, OTHER_RESOURCE]
            .into_iter()
            .flat_map(issuer_replies)
            .chain(document_discovery_replies(RESOURCE, ISSUER, false))
            .chain([
                client_document_reply(),
                provider_reply(
                    200,
                    json!({"access_token":ACCESS,"refresh_token":REFRESH,"expires_in":3456}),
                ),
            ])
            .map(Ok)
            .collect(),
    ));
    let (clock, _) = Clock::new();
    let rig = rig(TestHooks {
        clock: Some(clock),
        transport: Some(transport.clone()),
        ..sample_hooks()
    });
    for id in ["apikey:active", "apikey:dead"] {
        rig.store
            .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }
    bind_desktop(&rig).await;

    let (default_start, default_watch) = capture_browser_sign_in(
        &rig,
        json!({"provider":"mcp","resource":RESOURCE,"replace":false}),
        DEFAULT_ID,
        "Start browser sign-in without an id; the credential id is derived from the server host.",
    )
    .await;
    let (explicit_start, explicit_watch) = capture_browser_sign_in(
        &rig,
        json!({"provider":"mcp","resource":OTHER_RESOURCE,"id":"oauth:mcp:personal","replace":false}),
        EXPLICIT_ID,
        "Start browser sign-in with an explicit credential id.",
    )
    .await;

    let mut cases = Map::from_iter([
        ("start_default_id".into(), default_start),
        ("watch_default_id".into(), default_watch),
        ("start_explicit_id".into(), explicit_start),
        ("watch_explicit_id".into(), explicit_watch),
    ]);
    cases.extend(capture_describe(&rig).await);
    cases.extend(capture_connectors(&rig).await);
    let outbound_count = transport.requests().len();
    for (name, description, code, params) in [
        (
            "refuse_missing_resource",
            "Generic MCP sign-in requires a server URL.",
            "invalid_params",
            json!({"provider":"mcp","replace":false}),
        ),
        (
            "refuse_malformed_resource",
            "Generic MCP sign-in refuses a server URL with a fragment.",
            "address_refused",
            json!({"provider":"mcp","resource":format!("{RESOURCE}#fragment"),"replace":false}),
        ),
        (
            "refuse_resource_for_other_provider",
            "A provider other than generic MCP does not accept a server URL.",
            "invalid_params",
            json!({"provider":"openai","resource":RESOURCE,"replace":false}),
        ),
    ] {
        let frame = raw_reply(&rig, "login.start", params.clone()).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        error(&frame_body(&frame)["result"], code, "permanent");
        assert!(cases
            .insert(
                name.into(),
                case(description, "login.start", params, vec![reply(&frame)]),
            )
            .is_none());
    }
    assert_eq!(transport.requests().len(), outbound_count);
    let (document_start, document_watch) = capture_browser_sign_in(
        &rig,
        json!({"provider":"mcp","resource":RESOURCE,"replace":true}),
        DEFAULT_ID,
        "On replacement, use the hosted client document when the server advertises document support.",
    )
    .await;
    assert_eq!(
        transport.requests()[outbound_count + 3].url,
        CLIENT_DOCUMENT_URL
    );
    assert_eq!(transport.requests().len(), outbound_count + 5);
    let oauth = rig.store.get(DEFAULT_ID).unwrap().oauth.unwrap();
    assert_eq!(oauth.client_id.as_deref(), Some(CLIENT_DOCUMENT_URL));
    assert!(oauth.client_secret.is_none());
    cases.insert("start_document_client".into(), document_start);
    cases.insert("watch_document_client".into(), document_watch);
    goodbye(&rig).await;

    let corpus = json!({"v":"ck-desktop-mcp-signin-samples/v1","cases":cases});
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    for private in [CALLBACK_CODE, ACCESS, REFRESH] {
        assert!(!bytes.contains(private), "sample contains private input");
    }
    pin_sample_directory(
        Path::new("tests/vectors/desktop-mcp-signin-v1"),
        &[("cases.json", bytes.as_bytes())],
    );
}
