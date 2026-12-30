use super::*;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use credentials_core::{
    engine::RefreshEngine,
    http::ReqwestTransport,
    refresh_adapters::{
        fixture::{FixtureTransport, RecordedRequest},
        mcp, registered_refresh_adapters,
    },
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use tokio::io::{AsyncBufReadExt, BufReader};

struct StandIn {
    addr: std::net::SocketAddr,
    http: ReqwestTransport,
}

impl StandIn {
    fn loopback(&self, url: &str) -> String {
        // Production still sees and pins the vendor URLs. Route only the test
        // transport to the socket, preserving the original host and path.
        format!(
            "http://{}/{}",
            self.addr,
            url.strip_prefix("https://").unwrap()
        )
    }

    async fn start(
        replies: Vec<HttpResponse>,
    ) -> (Arc<Self>, tokio::task::JoinHandle<Vec<RecordedRequest>>) {
        Self::start_with(false, |_| {
            replies
                .into_iter()
                .map(|reply| (reply, String::new()))
                .collect()
        })
        .await
    }

    async fn start_with(
        direct: bool,
        replies: impl FnOnce(std::net::SocketAddr) -> Vec<(HttpResponse, String)>,
    ) -> (Arc<Self>, tokio::task::JoinHandle<Vec<RecordedRequest>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let replies = replies(addr);
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for (reply, extra_headers) in replies {
                let (mut stream, _) = wait_for_event("MCP provider request", listener.accept())
                    .await
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let (method, tail) = line.split_once(" /").unwrap();
                let (target, _) = tail.split_once(' ').unwrap();
                let mut request = RecordedRequest {
                    method: method.into(),
                    url: if direct {
                        format!("http://{addr}/{target}")
                    } else {
                        format!("https://{target}")
                    },
                    headers: Vec::new(),
                    content_type: String::new(),
                    body: Vec::new(),
                };
                let mut length = 0;
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    let (key, value) = line.trim_end().split_once(':').unwrap();
                    match key.to_ascii_lowercase().as_str() {
                        "content-length" => length = value.trim().parse().unwrap(),
                        "content-type" => request.content_type = value.trim().to_owned(),
                        "authorization" | "user-agent" => request
                            .headers
                            .push((key.to_ascii_lowercase(), value.trim().into())),
                        _ => (),
                    }
                }
                request.body.resize(length, 0);
                reader.read_exact(&mut request.body).await.unwrap();
                requests.push(request);
                let head = format!("HTTP/1.1 {} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n", reply.status, reply.body.len());
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&reply.body).await.unwrap();
            }
            requests
        });
        (
            Arc::new(Self {
                addr,
                http: ReqwestTransport::new().unwrap(),
            }),
            task,
        )
    }
}

#[async_trait::async_trait]
impl HttpTransport for StandIn {
    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        self.http.get(&self.loopback(url), headers).await
    }

    async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        self.http
            .post(&self.loopback(url), headers, content_type, body)
            .await
    }
}

pub(super) fn provider_reply(status: u16, body: Value) -> HttpResponse {
    HttpResponse {
        status,
        body: body.to_string().into_bytes(),
    }
}

pub(super) fn sign_in_replies(issuer: &str, client_id: &str, refresh: &str) -> [HttpResponse; 3] {
    [
        provider_reply(
            200,
            json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/discovered-authorization"),
                "registration_endpoint": format!("{issuer}/discovered-registration"),
                "token_endpoint": format!("{issuer}/discovered-token"),
                "code_challenge_methods_supported": ["S256"],
            }),
        ),
        provider_reply(
            201,
            json!({"client_id": client_id, "token_endpoint_auth_method": "none"}),
        ),
        provider_reply(
            200,
            json!({"access_token":"mcp-inert-access", "refresh_token":refresh, "expires_in":3456}),
        ),
    ]
}

pub(super) const CLIENT_DOCUMENT_URL: &str =
    "https://account.cortexkit.io/oauth/mcp-client-v1.json";

pub(super) fn client_document_reply() -> HttpResponse {
    HttpResponse {
        status: 200,
        body: include_bytes!("../../../claustrum-providers/tests/fixtures/mcp-client-v1.json")
            .to_vec(),
    }
}

pub(super) fn document_discovery_replies(
    resource: &str,
    issuer: &str,
    offer_dcr: bool,
) -> [HttpResponse; 3] {
    let mut metadata = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/discovered-authorization"),
        "token_endpoint": format!("{issuer}/discovered-token"),
        "code_challenge_methods_supported": ["S256"],
        "client_id_metadata_document_supported": true,
    });
    if offer_dcr {
        metadata["registration_endpoint"] = json!(format!("{issuer}/discovered-registration"));
    }
    [
        provider_reply(401, json!(null)),
        provider_reply(
            200,
            json!({"resource":resource,"authorization_servers":[issuer],"scopes_supported":["read"]}),
        ),
        provider_reply(200, metadata),
    ]
}

fn params(raw: &[u8]) -> BTreeMap<String, String> {
    reqwest::Url::parse("http://127.0.0.1/")
        .map(|mut url| {
            url.set_query(Some(std::str::from_utf8(raw).unwrap()));
            url.query_pairs().into_owned().collect()
        })
        .unwrap()
}

async fn sign_in(rig: &Rig, start_params: Value, credential_id: &str) -> reqwest::Url {
    let start = call(rig, "login.start", start_params).await;
    finish_sign_in(rig, start, credential_id).await
}

async fn finish_sign_in(rig: &Rig, start: Value, credential_id: &str) -> reqwest::Url {
    finish_sign_in_from(rig, start, credential_id, None).await
}

/// Finish with a callback that carries the authorization server's own address as `iss`.
async fn finish_sign_in_from(
    rig: &Rig,
    start: Value,
    credential_id: &str,
    iss: Option<&str>,
) -> reqwest::Url {
    assert_eq!(start["mode"], "loopback");
    let authorize = reqwest::Url::parse(start["url"].as_str().unwrap()).unwrap();
    let session = id(&start);
    let port = browser_port(rig, session);
    let mut watch = watch_waiting(rig, session, 41).await;
    let iss = iss.map_or_else(String::new, |iss| format!("&iss={iss}"));
    let reply = browser_callback(
        port,
        "/callback",
        &format!("code=mcp-test-code&state={}{iss}", browser_state(&start)),
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 200"));
    watch_event(
        &mut watch,
        41,
        json!({"event": "done", "id": credential_id, "identity": {}, "notes": []}),
    )
    .await;
    watch_end(&mut watch, 41).await;
    authorize
}

const DOCUMENT_RESOURCE: &str = "https://mcp.example.test/team/mcp?instance=example";
const DOCUMENT_ISSUER: &str = "https://issuer.example.test";

fn document_transport(
    responses: impl IntoIterator<Item = Result<HttpResponse, RefreshError>>,
) -> Arc<FixtureTransport> {
    Arc::new(FixtureTransport::new(
        document_discovery_replies(DOCUMENT_RESOURCE, DOCUMENT_ISSUER, true)
            .into_iter()
            .map(Ok)
            .chain(responses)
            .collect(),
    ))
}

#[tokio::test]
async fn generic_mcp_document_start_and_refresh_use_the_public_document_client() {
    let refresh_token = "fixture-document-refresh";
    let http = document_transport([
        Ok(client_document_reply()),
        Ok(provider_reply(
            200,
            json!({
                "access_token":"fixture-document-access", "refresh_token":refresh_token, "expires_in":3456
            }),
        )),
        Ok(provider_reply(
            200,
            json!({"access_token":"fixture-refreshed-access","expires_in":3600}),
        )),
    ]);
    let rig = rig(TestHooks {
        transport: Some(http.clone()),
        ..Default::default()
    });
    bind_desktop(&rig).await;
    let credential_id = "oauth:mcp:mcp.example.test";
    let start = call(
        &rig,
        "login.start",
        json!({"provider":"mcp", "resource":DOCUMENT_RESOURCE, "replace":false}),
    )
    .await;
    assert_eq!(start["mode"], "loopback", "{start}");
    let authorize = reqwest::Url::parse(start["url"].as_str().unwrap()).unwrap();
    let query = params(authorize.query().unwrap().as_bytes());
    assert_eq!(query["client_id"], CLIENT_DOCUMENT_URL);
    assert_eq!(query["resource"], DOCUMENT_RESOURCE);
    assert_eq!(query["code_challenge_method"], "S256");
    let before_browser = http.requests();
    assert_eq!(before_browser.len(), 4);
    assert_eq!(before_browser[3].method, "GET");
    assert_eq!(before_browser[3].url, CLIENT_DOCUMENT_URL);
    assert!(before_browser[3].body.is_empty());

    finish_sign_in(&rig, start, credential_id).await;
    let record = rig.store.get(credential_id).unwrap();
    assert_eq!(record.resource.as_deref(), Some(DOCUMENT_RESOURCE));
    assert_eq!(record.issuer.as_deref(), Some(DOCUMENT_ISSUER));
    let oauth = record.oauth.unwrap();
    assert_eq!(oauth.client_id.as_deref(), Some(CLIENT_DOCUMENT_URL));
    assert!(oauth.client_secret.is_none());
    let token_url = format!("{DOCUMENT_ISSUER}/discovered-token");
    assert_eq!(oauth.token_url, token_url);

    let engine = RefreshEngine::new(
        rig.store.clone(),
        registered_refresh_adapters(Default::default()),
        http.clone(),
    );
    let refreshed = engine
        .get_with_refresh_status(credential_id, None, true)
        .await
        .unwrap();
    assert_eq!(
        refreshed.record.oauth.unwrap().access_token.expose(),
        "fixture-refreshed-access"
    );

    let requests = http.requests();
    assert_eq!(requests.len(), 6);
    for request in &requests[4..] {
        assert_eq!(request.method, "POST");
        assert_eq!(request.url, token_url);
        assert!(!request
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("authorization")));
        let body = params(&request.body);
        assert_eq!(body["client_id"], CLIENT_DOCUMENT_URL);
        assert_eq!(body["resource"], DOCUMENT_RESOURCE);
        assert!(!body.contains_key("client_secret"));
    }
    let exchange = params(&requests[4].body);
    assert_eq!(exchange["grant_type"], "authorization_code");
    assert_eq!(exchange["redirect_uri"], query["redirect_uri"]);
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(exchange["code_verifier"].as_bytes())),
        query["code_challenge"]
    );
    let refresh = params(&requests[5].body);
    assert_eq!(refresh["grant_type"], "refresh_token");
    assert_eq!(refresh["refresh_token"], refresh_token);
}

#[tokio::test]
async fn generic_mcp_post_secret_is_sealed_used_only_at_token_and_can_expire() {
    let cases: Value = serde_json::from_slice(include_bytes!(
        "../../../claustrum-providers/tests/fixtures/generic-mcp-discovery/dynamic-registration-cases.json"
    )).unwrap();
    let registration = &cases["coda"]["reply"];
    let secret = registration["client_secret"].as_str().unwrap();
    let client = registration["client_id"].as_str().unwrap();
    let http = Arc::new(FixtureTransport::new(
        document_discovery_replies(DOCUMENT_RESOURCE, DOCUMENT_ISSUER, true)
            .into_iter()
            .enumerate()
            .map(|(index, reply)| {
                if index == 2 {
                    let mut metadata: Value = serde_json::from_slice(&reply.body).unwrap();
                    metadata["client_id_metadata_document_supported"] = json!(false);
                    Ok(provider_reply(200, metadata))
                } else {
                    Ok(reply)
                }
            })
            .chain([
                Ok(provider_reply(201, registration.clone())),
                Ok(provider_reply(200, json!({"access_token":"inert-access", "refresh_token":"inert-refresh", "expires_in":3456}))),
                Ok(provider_reply(200, json!({"access_token":"inert-rotation", "expires_in":3600}))),
                Ok(provider_reply(401, json!({"error":"invalid_client", "error_description":secret}))),
            ])
            .collect(),
    ));
    let rig = rig(TestHooks {
        transport: Some(http.clone()),
        ..Default::default()
    });
    bind_desktop(&rig).await;
    let credential_id = "oauth:mcp:mcp.example.test";
    let start = call(
        &rig,
        "login.start",
        json!({"provider":"mcp", "resource":DOCUMENT_RESOURCE, "replace":false}),
    )
    .await;
    assert!(!start.to_string().contains(secret));
    finish_sign_in(&rig, start, credential_id).await;
    let record = rig.store.get(credential_id).unwrap();
    assert!(!format!("{record:?}").contains(secret));
    let oauth = record.oauth.unwrap();
    assert!(!format!("{oauth:?}").contains(secret));
    assert!(oauth
        .client_secret
        .as_ref()
        .is_some_and(|s| s.expose() == secret));

    let engine = RefreshEngine::new(
        rig.store.clone(),
        registered_refresh_adapters(Default::default()),
        http.clone(),
    );
    assert!(engine
        .get_with_refresh_status(credential_id, None, true)
        .await
        .is_ok());
    let expired = engine
        .get_with_refresh_status(credential_id, None, true)
        .await
        .err()
        .unwrap();
    assert!(!format!("{expired} {expired:?}").contains(secret));
    assert_eq!(
        rig.store.meta(credential_id).unwrap().state,
        credentials_core::store::RecordState::NeedsReauth
    );

    let requests = http.requests();
    assert_eq!(requests.len(), 7);
    let dcr: Value = serde_json::from_slice(&requests[3].body).unwrap();
    assert_eq!(dcr["token_endpoint_auth_method"], "none");
    let token_url = format!("{DOCUMENT_ISSUER}/discovered-token");
    for request in &requests[..4] {
        assert_ne!(request.url, token_url);
        assert!(!String::from_utf8_lossy(&request.body).contains(secret));
    }
    for (request, grant) in
        requests[4..]
            .iter()
            .zip(["authorization_code", "refresh_token", "refresh_token"])
    {
        assert_eq!(request.url, token_url);
        assert!(!request
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("authorization")));
        let body = params(&request.body);
        assert_eq!(body["grant_type"], grant);
        assert_eq!(body["client_id"], client);
        assert!(body.get("client_secret").is_some_and(|s| s == secret));
    }
}

/// OAuth lets a server leave out the refresh token. The login then works until its token
/// ends, and asking for a fresh one doesn't end it earlier.
#[tokio::test]
async fn generic_mcp_sign_in_without_a_refresh_token_lasts_until_its_token_ends() {
    let credential_id = "oauth:mcp:mcp.example.test";
    for (refresh_token, expires_in) in [
        (None, Some(json!(3600))),
        (Some(""), Some(json!("3600"))),
        (None, None),
    ] {
        let mut reply = json!({"access_token": "fixture-access"});
        if let Some(refresh_token) = refresh_token {
            reply["refresh_token"] = json!(refresh_token);
        }
        if let Some(expires_in) = &expires_in {
            reply["expires_in"] = expires_in.clone();
        }
        let http =
            document_transport([Ok(client_document_reply()), Ok(provider_reply(200, reply))]);
        let rig = rig(TestHooks {
            transport: Some(http.clone()),
            ..Default::default()
        });
        bind_desktop(&rig).await;
        sign_in(
            &rig,
            json!({"provider":"mcp", "resource":DOCUMENT_RESOURCE, "replace":false}),
            credential_id,
        )
        .await;
        let engine = RefreshEngine::new(
            rig.store.clone(),
            registered_refresh_adapters(Default::default()),
            http.clone(),
        );
        let served = engine.get(credential_id, None, true).await.unwrap();
        assert_eq!(served.payload.expose(), b"fixture-access");
        let oauth = served.oauth.unwrap();
        assert!(oauth.refresh_token.expose().is_empty());
        assert_eq!(oauth.expires_at_ms.is_some(), expires_in.is_some());
        let meta = rig.store.meta(credential_id).unwrap();
        assert_eq!(meta.state, credentials_core::store::RecordState::Active);
        assert_eq!(meta.token_ends_at_ms, oauth.expires_at_ms);
        assert_eq!(
            http.requests().len(),
            5,
            "nothing was asked for a new token"
        );
    }
}

/// The built-in connectors promise a login that renews itself.
#[tokio::test]
async fn hosted_mcp_sign_in_still_needs_a_refresh_token() {
    let [metadata, registration, _] = sign_in_replies("https://mcp.notion.com", "client", "");
    let token = provider_reply(200, json!({"access_token": "inert", "expires_in": 3600}));
    let http = Arc::new(FixtureTransport::new(
        [metadata, registration, token].map(Ok).into(),
    ));
    let rig = rig(TestHooks {
        transport: Some(http),
        ..Default::default()
    });
    bind_desktop(&rig).await;
    let start = call(
        &rig,
        "login.start",
        json!({"provider":"notion", "replace":false}),
    )
    .await;
    let session = id(&start);
    let mut watch = watch_waiting(&rig, session, 43).await;
    browser_callback(
        browser_port(&rig, session),
        "/callback",
        &format!("code=mcp-test-code&state={}", browser_state(&start)),
    )
    .await;
    watch_event(
        &mut watch,
        43,
        json!({"event": "failed", "reason": "provider_error"}),
    )
    .await;
    assert!(rig.store.get("oauth:notion").is_err());
}

/// The page the person approved on belongs to another service. The vault must neither
/// send that service's code to the server nor store anything.
#[tokio::test]
async fn generic_mcp_callback_naming_another_service_ends_the_session_without_an_exchange() {
    let http = document_transport([Ok(client_document_reply())]);
    let rig = rig(TestHooks {
        transport: Some(http.clone()),
        ..Default::default()
    });
    bind_desktop(&rig).await;
    let start = call(
        &rig,
        "login.start",
        json!({"provider":"mcp", "resource":DOCUMENT_RESOURCE, "replace":false}),
    )
    .await;
    let session = id(&start);
    let mut watch = watch_waiting(&rig, session, 42).await;
    browser_callback(
        browser_port(&rig, session),
        "/callback",
        &format!(
            "code=mcp-test-code&state={}&iss=https%3A%2F%2Fhonest.test",
            browser_state(&start)
        ),
    )
    .await;
    watch_event(
        &mut watch,
        42,
        json!({"event": "failed", "reason": "callback_invalid"}),
    )
    .await;
    watch_end(&mut watch, 42).await;
    assert_eq!(http.requests().len(), 4, "only discovery and the document");
    assert!(rig.store.get("oauth:mcp:mcp.example.test").is_err());
}

#[tokio::test]
async fn generic_mcp_start_refuses_a_sign_in_page_of_another_service() {
    let [probe, resource, _] = document_discovery_replies(DOCUMENT_RESOURCE, DOCUMENT_ISSUER, true);
    let metadata = json!({
        "issuer": DOCUMENT_ISSUER,
        "authorization_endpoint": "https://honest.test/authorize",
        "token_endpoint": format!("{DOCUMENT_ISSUER}/token"),
        "registration_endpoint": format!("{DOCUMENT_ISSUER}/register"),
        "code_challenge_methods_supported": ["S256"],
    });
    let http = Arc::new(FixtureTransport::new(vec![
        Ok(probe),
        Ok(resource),
        Ok(provider_reply(200, metadata)),
    ]));
    let rig = rig(TestHooks {
        transport: Some(http.clone()),
        ..Default::default()
    });
    bind_desktop(&rig).await;
    let refused = call(
        &rig,
        "login.start",
        json!({"provider":"mcp", "resource":DOCUMENT_RESOURCE, "replace":false}),
    )
    .await;
    assert_eq!(
        refused["error"],
        json!({
            "code": "discovery_failed",
            "class": "permanent",
            "message": "The sign-in page belongs to another service than the server you entered. Nothing was sent.",
        })
    );
    assert_eq!(http.requests().len(), 3, "no client was registered");
}

#[tokio::test]
async fn generic_mcp_document_hash_mismatch_refuses_permanently() {
    let mut changed = client_document_reply();
    // Whitespace alone must refuse: the pin covers bytes, not JSON values.
    changed.body.push(b'\n');
    assert_document_start_refuses(Ok(changed), "mcp_client_document_changed", "permanent").await;
}

#[tokio::test]
async fn generic_mcp_document_fetch_failures_refuse_transiently() {
    for failure in [
        Err(RefreshError::Transport("fixture request timed out".into())),
        Ok(provider_reply(302, json!({}))),
        Ok(provider_reply(404, json!({}))),
        Ok(provider_reply(503, json!({}))),
    ] {
        assert_document_start_refuses(failure, "login_start_failed", "transient").await;
    }
}

#[tokio::test]
async fn generic_mcp_document_server_refusals_do_not_retry_with_registration() {
    for (denied_at_authorize, reason) in [(true, "provider_denied"), (false, "provider_error")] {
        let http = document_transport(
            [Ok(client_document_reply())].into_iter().chain(
                (!denied_at_authorize)
                    .then(|| Ok(provider_reply(400, json!({"error":"invalid_client"})))),
            ),
        );
        let rig = rig(TestHooks {
            transport: Some(http.clone()),
            ..Default::default()
        });
        bind_desktop(&rig).await;
        let start = call(
            &rig,
            "login.start",
            json!({"provider":"mcp", "resource":DOCUMENT_RESOURCE, "replace":false}),
        )
        .await;
        assert_eq!(start["mode"], "loopback", "{start}");
        let session = id(&start);
        let state = browser_state(&start);
        let mut watch = watch_waiting(&rig, session, 41).await;
        let callback = if denied_at_authorize {
            format!("error=invalid_client&state={state}")
        } else {
            format!("fixture-code#{state}")
        };
        assert_eq!(
            call(
                &rig,
                "login.complete",
                json!({"session":session,"callback":callback})
            )
            .await,
            json!({})
        );
        watch_event(&mut watch, 41, failure(reason)).await;
        watch_end(&mut watch, 41).await;
        assert_eq!(rig.routes.3.registry().active, 0);
        assert!(rig.store.get("oauth:mcp:mcp.example.test").is_err());
        assert_eq!(
            http.requests().len(),
            if denied_at_authorize { 4 } else { 5 }
        );
    }
}

async fn assert_document_start_refuses(
    response: Result<HttpResponse, RefreshError>,
    code: &str,
    class: &str,
) {
    let http = document_transport([response]);
    let rig = rig(TestHooks {
        transport: Some(http.clone()),
        ..Default::default()
    });
    bind_desktop(&rig).await;
    let reply = call(
        &rig,
        "login.start",
        json!({"provider":"mcp", "resource":DOCUMENT_RESOURCE, "replace":false}),
    )
    .await;
    assert_eq!(reply["error"]["code"], code, "{reply}");
    assert_eq!(reply["error"]["class"], class, "{reply}");
    assert!(reply.get("url").is_none());
    assert_no_session(&rig);
    let requests = http.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[3].method, "GET");
    assert_eq!(requests[3].url, CLIENT_DOCUMENT_URL);
}

/// The replies of a server that names itself `name` and registers clients.
fn named_server_replies(name: &str, documents: usize) -> Vec<HttpResponse> {
    let mut replies = vec![provider_reply(401, json!(null))];
    replies.extend((0..documents).map(|_| {
        provider_reply(
            200,
            json!({"resource": name, "authorization_servers": [DOCUMENT_ISSUER]}),
        )
    }));
    replies.extend(sign_in_replies(
        DOCUMENT_ISSUER,
        "public-mcp",
        "inert-refresh",
    ));
    replies
}

/// Airtable and Stripe name their whole server, not the address the person enters. The
/// authorization server wants its own name in all three requests, while other programs
/// find the login by the person's address.
#[tokio::test]
async fn generic_mcp_sends_the_servers_own_name_and_shows_the_entered_address() {
    // Without a hint from the server, Airtable's document is found below `/mcp` first, and
    // the one at the origin confirms it. Stripe's address is the origin already.
    for (address, name, documents) in [
        (
            "https://mcp.airtable.com/mcp",
            "https://mcp.airtable.com",
            2,
        ),
        ("https://mcp.stripe.com/", "https://mcp.stripe.com", 1),
    ] {
        let rotated = |n: u8| {
            provider_reply(
                200,
                json!({"access_token": format!("inert-{n}"), "refresh_token": format!("inert-next-{n}"), "expires_in": 3600}),
            )
        };
        let mut replies = named_server_replies(name, documents);
        replies.extend([rotated(1), rotated(2)]);
        // On the second sign-in, the server uses the person's address as its name.
        replies.extend(named_server_replies(address, 1));
        replies.push(rotated(3));
        let http = Arc::new(FixtureTransport::new(replies.into_iter().map(Ok).collect()));
        let rig = rig(TestHooks {
            transport: Some(http.clone()),
            ..Default::default()
        });
        bind_desktop(&rig).await;
        let credential_id = format!("oauth:mcp:{}", name.strip_prefix("https://").unwrap());
        let start = json!({"provider": "mcp", "resource": address, "replace": false});
        let authorize = sign_in(&rig, start, &credential_id).await;
        assert_eq!(
            params(authorize.query().unwrap().as_bytes())["resource"],
            name
        );

        let engine = RefreshEngine::new(
            rig.store.clone(),
            registered_refresh_adapters(Default::default()),
            http.clone(),
        );
        // The second refresh reads the record that the first one wrote.
        for _ in 0..2 {
            engine
                .get_with_refresh_status(&credential_id, None, true)
                .await
                .unwrap();
        }
        let requests = http.requests();
        let sent: Vec<_> = requests
            .iter()
            .filter(|request| request.url.ends_with("/discovered-token"))
            .map(|request| params(&request.body))
            .map(|body| (body["grant_type"].clone(), body["resource"].clone()))
            .collect();
        assert_eq!(
            sent,
            ["authorization_code", "refresh_token", "refresh_token"]
                .map(|grant| (grant.to_owned(), name.to_owned()))
        );

        let record = rig.store.get(&credential_id).unwrap();
        assert_eq!(record.resource.as_deref(), Some(address));
        assert_eq!(
            record.oauth.unwrap().service_resource.as_deref(),
            Some(name)
        );
        let meta = rig.store.meta(&credential_id).unwrap();
        assert_eq!(meta.resource.as_deref(), Some(address));
        let listed = call(&rig, "connectors.list", json!({})).await;
        let row = listed["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == credential_id)
            .unwrap();
        assert_eq!(row["resource"], address);
        assert!(!listed.to_string().contains(&format!("\"{name}\"")));

        // Signing in again replaces the recorded name together with the tokens.
        let again =
            json!({"provider": "mcp", "resource": address, "id": credential_id, "replace": true});
        let authorize = sign_in(&rig, again, &credential_id).await;
        assert_eq!(
            params(authorize.query().unwrap().as_bytes())["resource"],
            address
        );
        engine
            .get_with_refresh_status(&credential_id, None, true)
            .await
            .unwrap();
        let last = http.requests().pop().unwrap();
        assert_eq!(params(&last.body)["resource"], address);
        let record = rig.store.get(&credential_id).unwrap();
        assert_eq!(record.oauth.unwrap().service_resource, None);
    }
}

#[tokio::test]
async fn an_mcp_service_that_refuses_to_register_the_vault_is_not_worth_a_retry() {
    let figma = RECORDED.iter().find(|row| row.key == "figma").unwrap();
    let [probe, protected, _] =
        document_discovery_replies(DOCUMENT_RESOURCE, DOCUMENT_ISSUER, true);
    let [metadata, _, _] = sign_in_replies(DOCUMENT_ISSUER, "", "");
    for (start, before) in [
        (
            json!({"provider": "mcp", "resource": DOCUMENT_RESOURCE, "replace": false}),
            vec![probe, protected, metadata],
        ),
        (
            json!({"provider": "figma", "replace": false}),
            vec![figma.metadata_reply()],
        ),
    ] {
        for (status, expected) in [
            (
                403,
                json!({
                    "code": "registration_refused",
                    "class": "permanent",
                    "message": "This service only lets in programs it has approved, and CortexKit isn't one of them yet.",
                }),
            ),
            (
                500,
                json!({
                    "code": "login_start_failed",
                    "class": "transient",
                    "message": "The vault could not start login.",
                }),
            ),
        ] {
            let replies = before
                .iter()
                .cloned()
                .chain([provider_reply(status, json!({"error": "refused"}))])
                .map(Ok);
            let http = Arc::new(FixtureTransport::new(replies.collect()));
            let rig = rig(TestHooks {
                transport: Some(http.clone()),
                ..Default::default()
            });
            bind_desktop(&rig).await;
            let reply = call(&rig, "login.start", start.clone()).await;
            assert_eq!(reply["error"], expected);
            assert_no_session(&rig);
            assert_eq!(http.requests().len(), before.len() + 1);
        }
    }
}

#[tokio::test]
async fn generic_mcp_desktop_uses_the_resource_hint_for_registration_token_and_refresh() {
    let (standin, server) = StandIn::start_with(true, |addr| {
        let origin = format!("http://{addr}");
        let audience = format!("{origin}/team/mcp");
        vec![
            (provider_reply(401, json!(null)), format!("WWW-Authenticate: Basic realm=\"other\", Bearer resource_metadata=\"{origin}/hint\", scope=\"read write\"\r\n")),
            (provider_reply(200, json!({"resource":audience, "authorization_servers":[format!("{origin}/issuer")], "scopes_supported":["fallback"]})), String::new()),
            (provider_reply(200, json!({"issuer":format!("{origin}/issuer"), "registration_endpoint":format!("{origin}/register"), "authorization_endpoint":format!("{origin}/authorize"), "token_endpoint":format!("{origin}/token"), "code_challenge_methods_supported":["S256"]})), String::new()),
            (provider_reply(201, json!({"client_id":"public-mcp", "client_secret":"inert-extra-secret", "token_endpoint_auth_method":"none"})), String::new()),
            (provider_reply(200, json!({"user_approved":true})), String::new()),
            (provider_reply(200, json!({"access_token":"inert-access", "refresh_token":"inert-refresh", "expires_in":3456})), String::new()),
            (provider_reply(200, json!({"access_token":"inert-rotation", "expires_in":3600})), String::new()),
            (provider_reply(400, json!({"error":"invalid_grant", "error_description":"inert-refresh"})), String::new()),
        ]
    }).await;
    let (clock, _) = Clock::new();
    let http = Arc::new(ReqwestTransport::new().unwrap());
    let rig = rig(TestHooks {
        clock: Some(clock),
        transport: Some(http.clone()),
        ..Default::default()
    });
    bind_desktop(&rig).await;
    let origin = format!("http://{}", standin.addr);
    let resource = format!("{origin}/team/mcp");
    let credential_id = "oauth:mcp:127.0.0.1";
    let started = call(
        &rig,
        "login.start",
        json!({"provider":"mcp", "resource":resource, "replace":false}),
    )
    .await;
    let authorize_url = started["url"].as_str().unwrap();
    assert_eq!(http.get(authorize_url, &[]).await.unwrap().status, 200);
    let authorize = finish_sign_in(&rig, started, credential_id).await;
    let query = params(authorize.query().unwrap().as_bytes());
    assert_eq!(query["resource"], resource);
    assert_eq!(query["scope"], "read write");
    assert_eq!(query["code_challenge_method"], "S256");

    let record = rig.store.get(credential_id).unwrap();
    assert_eq!(record.kind, CredentialKind::Oauth);
    assert_eq!(record.refresh_adapter.as_deref(), Some("mcp"));
    assert_eq!(record.resource.as_deref(), Some(resource.as_str()));
    let stored = rig.store.meta(credential_id).unwrap();
    assert_eq!(stored.resource, record.resource);
    assert_eq!(stored.categories, ["connector", "mcp-native"]);
    let oauth = record.oauth.unwrap();
    assert_eq!(oauth.client_id.as_deref(), Some("public-mcp"));
    assert!(oauth
        .client_secret
        .is_some_and(|secret| secret.expose() == "inert-extra-secret"));
    assert_eq!(oauth.token_url, format!("{origin}/token"));

    let engine = RefreshEngine::new(
        rig.store.clone(),
        registered_refresh_adapters(Default::default()),
        http,
    );
    assert_eq!(
        engine
            .get_with_refresh_status(credential_id, None, true)
            .await
            .unwrap()
            .record
            .resource
            .as_deref(),
        Some(resource.as_str())
    );
    assert!(engine
        .get_with_refresh_status(credential_id, None, true)
        .await
        .is_err());
    assert_eq!(
        rig.store.meta(credential_id).unwrap().state,
        credentials_core::store::RecordState::NeedsReauth
    );

    let requests = wait_for_event("generic MCP provider requests", server)
        .await
        .unwrap();
    assert_eq!(
        requests
            .iter()
            .map(|request| request.method.as_str())
            .collect::<Vec<_>>(),
        ["POST", "GET", "GET", "POST", "GET", "POST", "POST", "POST"]
    );
    assert_eq!(requests[1].url, format!("{origin}/hint"));
    assert_eq!(
        requests[2].url,
        format!("{origin}/.well-known/oauth-authorization-server/issuer")
    );
    assert_eq!(requests[3].url, format!("{origin}/register"));
    let registration: Value = serde_json::from_slice(&requests[3].body).unwrap();
    assert_eq!(registration["token_endpoint_auth_method"], "none");
    assert_eq!(
        registration["redirect_uris"],
        json!([query["redirect_uri"]])
    );
    assert_eq!(registration["scope"], "read write");
    assert!(requests.iter().enumerate().all(|(index, request)| {
        // This GET represents the person's browser, not the vault.
        let agent = request
            .headers
            .iter()
            .find(|(name, _)| name == "user-agent");
        agent.map(|(_, value)| value.as_str()) == (index != 4).then_some("CortexKit")
    }));
    let exchange = params(&requests[5].body);
    let verifier_hash =
        URL_SAFE_NO_PAD.encode(Sha256::digest(exchange["code_verifier"].as_bytes()));
    assert!(verifier_hash == query["code_challenge"]);
    for request in &requests[5..] {
        let body = params(&request.body);
        assert_eq!(request.url, format!("{origin}/token"));
        assert_eq!(body["resource"], resource);
        assert_eq!(body["client_id"], "public-mcp");
        assert_eq!(request.headers, [("user-agent".into(), "CortexKit".into())]);
        assert!(!body.contains_key("client_secret"));
    }
    assert_eq!(params(&requests[6].body)["grant_type"], "refresh_token");
}

#[tokio::test]
async fn generic_mcp_desktop_refuses_a_different_resource_for_the_same_id_before_discovery() {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(FixtureTransport::new(Vec::new()))),
        ..Default::default()
    });
    bind_desktop(&rig).await;
    let id = "oauth:mcp:server.example.test";
    let mut record = VaultRecord::new_oauth(
        "test",
        "mcp",
        credentials_core::oauth::OAuthCredential {
            access_token: "inert-access".to_owned().into(),
            refresh_token: "inert-refresh".to_owned().into(),
            expires_at_ms: None,
            token_url: "https://server.example.test/token".into(),
            client_id: Some("public-client".into()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        b"inert-access".to_vec(),
    );
    record.resource = Some("https://server.example.test/first/mcp".into());
    rig.store.create(id, &record).unwrap();
    for replace in [false, true] {
        let reply = call(&rig, "login.start", json!({"provider":"mcp", "resource":"https://server.example.test/other/mcp", "replace":replace})).await;
        assert_eq!(reply["error"]["code"], "id_in_use");
        assert_eq!(reply["error"]["class"], "permanent");
    }
    let reply = call(
        &rig,
        "login.start",
        json!({"provider":"mcp", "resource":record.resource, "replace":false}),
    )
    .await;
    assert_eq!(reply["error"]["code"], "exists");
    for params in [
        json!({"provider":"mcp", "replace":false}),
        json!({"provider":"notion", "resource":"https://server.example.test/mcp", "replace":false}),
        json!({"provider":"mcp", "resource":"https://server.example.test/mcp", "connect_ref":"test", "replace":false}),
    ] {
        let reply = call(&rig, "login.start", params).await;
        assert_eq!(reply["error"]["code"], "invalid_params");
    }
}

fn check_sign_in_requests(
    requests: &[RecordedRequest],
    authorize: &reqwest::Url,
    issuer: &str,
    scope: &str,
    client_id: &str,
) {
    let authorize_params: BTreeMap<_, _> = authorize.query_pairs().into_owned().collect();
    let (_, authorize_path) = authorize.as_str().split_once(issuer).unwrap();
    assert!(authorize_path.starts_with("/discovered-authorization?"));
    let [metadata, register, exchange] = requests else {
        panic!("expected three OAuth requests")
    };
    assert_eq!(metadata.method, "GET");
    assert_eq!(
        metadata.url,
        format!("{issuer}/.well-known/oauth-authorization-server")
    );
    assert_eq!(register.method, "POST");
    assert_eq!(register.url, format!("{issuer}/discovered-registration"));
    assert_eq!(register.content_type, "application/json");
    let registration: Value = serde_json::from_slice(&register.body).unwrap();
    assert_eq!(
        registration["redirect_uris"],
        json!([authorize_params["redirect_uri"]])
    );
    assert_eq!(registration["token_endpoint_auth_method"], "none");
    assert_eq!(
        registration["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(registration["scope"], scope);
    assert!(registration.get("client_secret").is_none());

    assert_eq!(exchange.method, "POST");
    assert_eq!(exchange.url, format!("{issuer}/discovered-token"));
    assert_eq!(exchange.content_type, "application/x-www-form-urlencoded");
    let form = params(&exchange.body);
    assert_eq!(form["code"], "mcp-test-code");
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(authorize_params["response_type"], "code");
    assert_eq!(form["redirect_uri"], authorize_params["redirect_uri"]);
    assert_eq!(form["client_id"], client_id);
    assert_eq!(form["client_id"], authorize_params["client_id"]);
    assert_eq!(form["resource"], format!("{issuer}/mcp"));
    assert_eq!(form["resource"], authorize_params["resource"]);
    assert_eq!(authorize_params["scope"], scope);
    assert_eq!(authorize_params["code_challenge_method"], "S256");
    assert!(!authorize_params.contains_key("code_verifier"));
    assert!(!form.contains_key("client_secret"));
    assert!(
        authorize_params["code_challenge"]
            == URL_SAFE_NO_PAD.encode(Sha256::digest(form["code_verifier"].as_bytes()))
    );
}

#[tokio::test]
async fn hosted_mcp_desktop_loopback_registers_each_sign_in_and_refresh_uses_replacement_client() {
    let notion = "https://mcp.notion.com";
    let linear = "https://mcp.linear.app";
    let responses = sign_in_replies(notion, "public-notion", "inert-notion-refresh")
        .into_iter()
        .chain(sign_in_replies(linear, "public-linear-first", "inert-linear-first"))
        .chain(sign_in_replies(linear, "public-linear-replacement", "inert-linear-replacement"))
        .chain([provider_reply(200, json!({"access_token":"mcp-inert-rotation", "refresh_token":"inert-rotated-linear", "expires_in":3600}))])
        .collect();
    let (http, server) = StandIn::start(responses).await;
    let (clock, _) = Clock::new();
    let rig = rig(TestHooks {
        clock: Some(clock.clone()),
        transport: Some(http.clone()),
        ..Default::default()
    });
    bind_desktop(&rig).await;

    let notion_url = sign_in(
        &rig,
        json!({"provider":"notion","replace":false}),
        "oauth:notion",
    )
    .await;
    let linear_id = "oauth:linear:work";
    let first = sign_in(
        &rig,
        json!({"provider":"linear","id":linear_id,"replace":false}),
        linear_id,
    )
    .await;
    let original = rig.store.get(linear_id).unwrap().oauth.unwrap();
    assert_eq!(original.client_id.as_deref(), Some("public-linear-first"));
    let replacement = sign_in(&rig, json!({"id":linear_id,"replace":true}), linear_id).await;
    let record = rig.store.get(linear_id).unwrap();
    assert_eq!(record.kind, CredentialKind::Oauth);
    assert_eq!(record.refresh_adapter.as_deref(), Some("hosted-mcp"));
    assert_eq!(record.record_version, 2);
    let oauth = record.oauth.unwrap();
    assert_eq!(
        oauth.client_id.as_deref(),
        Some("public-linear-replacement")
    );
    assert_eq!(oauth.expires_at_ms, Some(clock.now_ms() + 3_456_000));
    assert!(oauth.client_secret.is_none());
    assert_eq!(rig.store.provider_ids(linear_id).unwrap(), ["linear"]);
    assert_eq!(rig.store.provider_ids("oauth:notion").unwrap(), ["notion"]);

    let listed = call(&rig, "connectors.list", json!({})).await;
    // Login records are listed with their catalog names and grant categories.
    for (id, name) in [("oauth:notion", "Notion"), (linear_id, "Linear")] {
        let row = listed["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap();
        assert_eq!(row["name"], name);
        assert_eq!(row["category"], "connector");
        assert!(row["groups"]
            .as_array()
            .unwrap()
            .contains(&json!("connector")));
    }

    let engine = RefreshEngine::new(
        rig.store.clone(),
        registered_refresh_adapters(Default::default()),
        http.clone(),
    );
    let refreshed = engine
        .get_with_refresh_status(linear_id, None, true)
        .await
        .unwrap();
    assert_eq!(refreshed.record.record_version, 3);
    let requests = wait_for_event("MCP stand-in completing the requests", server)
        .await
        .unwrap();
    assert_eq!(requests.len(), 10);
    check_sign_in_requests(
        &requests[..3],
        &notion_url,
        notion,
        "default",
        "public-notion",
    );
    check_sign_in_requests(
        &requests[3..6],
        &first,
        linear,
        "read write",
        "public-linear-first",
    );
    check_sign_in_requests(
        &requests[6..9],
        &replacement,
        linear,
        "read write",
        "public-linear-replacement",
    );
    let refresh = params(&requests[9].body);
    assert_eq!(requests[9].url, "https://mcp.linear.app/discovered-token");
    assert_eq!(refresh["grant_type"], "refresh_token");
    assert_eq!(refresh["client_id"], "public-linear-replacement");
    assert!(refresh["refresh_token"] == "inert-linear-replacement");
    assert!(!refresh.contains_key("client_secret"));
}

struct RecordedProfile {
    profile: mcp::Profile,
    name: &'static str,
    key: &'static str,
    category: &'static str,
    metadata_url: &'static str,
    server: &'static str,
    resource: &'static str,
    scope: Option<&'static str>,
    method: &'static str,
}

macro_rules! recorded_profile {
    ($profile:ident, $name:literal, $key:literal, $category:literal, $url:literal, $scope:expr, $method:literal) => {
        RecordedProfile {
            profile: mcp::$profile,
            name: $name,
            key: $key,
            category: $category,
            metadata_url: $url,
            server: include_str!(concat!(
                "../fixtures/hosted-mcp-metadata/",
                $key,
                "-authorization.json"
            )),
            resource: include_str!(concat!(
                "../fixtures/hosted-mcp-metadata/",
                $key,
                "-resource.json"
            )),
            scope: $scope,
            method: $method,
        }
    };
}

const RECORDED: [RecordedProfile; 6] = [
    recorded_profile!(ATLASSIAN, "Atlassian", "atlassian", "documents", "https://auth.atlassian.com/.well-known/oauth-authorization-server/VCeDsk8ZHncYF1g234fKtc4lNipbBhu3", Some("offline_access"), "none"),
    recorded_profile!(CANVA, "Canva", "canva", "design", "https://mcp.canva.com/.well-known/oauth-authorization-server", None, "none"),
    recorded_profile!(STRIPE, "Stripe", "stripe", "data", "https://access.stripe.com/.well-known/oauth-authorization-server/mcp", Some("mcp"), "none"),
    recorded_profile!(VERCEL, "Vercel", "vercel", "infrastructure", "https://vercel.com/.well-known/oauth-authorization-server", Some("openid offline_access"), "none"),
    recorded_profile!(FIGMA, "Figma", "figma", "design", "https://api.figma.com/.well-known/oauth-authorization-server", Some("mcp:connect"), "client_secret_basic"),
    recorded_profile!(SUPABASE, "Supabase", "supabase", "data", "https://api.supabase.com/.well-known/oauth-authorization-server", None, "client_secret_basic"),
];

const RECORDED_CLIENT_ID: &str = "fixture:client";
const RECORDED_CLIENT_SECRET: &str = "inert fixture:secret";

impl RecordedProfile {
    fn metadata_reply(&self) -> HttpResponse {
        HttpResponse {
            status: 200,
            body: self.server.as_bytes().to_vec(),
        }
    }

    fn register_reply(&self) -> HttpResponse {
        // Even a public registration can return unsolicited secret material.
        provider_reply(
            201,
            json!({
                "client_id": RECORDED_CLIENT_ID,
                "client_secret": RECORDED_CLIENT_SECRET,
                "token_endpoint_auth_method": self.method,
            }),
        )
    }

    fn check_token_auth(&self, req: &RecordedRequest, form: &BTreeMap<String, String>) {
        let header = req.headers.iter().find(|(name, _)| name == "authorization");
        assert!(!form.contains_key("client_secret"));
        if self.method == "none" {
            assert!(header.is_none(), "public profile must not use Basic auth");
            assert_eq!(form["client_id"], RECORDED_CLIENT_ID);
        } else {
            assert!(
                !form.contains_key("client_id"),
                "Basic auth is the only client authentication"
            );
            let basic = header.unwrap().1.strip_prefix("Basic ").unwrap();
            assert!(STANDARD.decode(basic).unwrap() == b"fixture%3Aclient:inert+fixture%3Asecret");
        }
    }
}

#[tokio::test]
async fn hosted_mcp_new_profiles_reject_off_host_metadata_before_registration() {
    for fixture in &RECORDED {
        for field in [
            "authorization_endpoint",
            "token_endpoint",
            "registration_endpoint",
        ] {
            let metadata: Value = serde_json::from_str(fixture.server).unwrap();
            let url = reqwest::Url::parse(metadata[field].as_str().unwrap()).unwrap();
            let mut off_host = url.clone();
            off_host.set_host(Some("mcp.linear.app")).unwrap();
            let mut wrong_path = url;
            wrong_path.set_path("/unexpected-mcp-endpoint");
            for unpinned in [off_host, wrong_path] {
                let mut reply = metadata.clone();
                reply[field] = json!(unpinned.as_str());
                let http = FixtureTransport::new(vec![
                    Ok(provider_reply(200, reply)),
                    Ok(fixture.register_reply()),
                ]);
                let result = mcp::register(
                    fixture.profile,
                    "http://127.0.0.1:54545/callback".into(),
                    &http,
                )
                .await;
                assert!(
                    matches!(result, Err(credentials_core::oauth_login::LoginError::Decode(ref message)) if message == "unapproved MCP authorization endpoint"),
                    "{} accepted unpinned {field}",
                    fixture.key
                );
                assert_eq!(http.requests().len(), 1, "refuse before registration");
            }
        }
    }
}

#[tokio::test]
async fn hosted_mcp_confidential_profiles_refuse_a_missing_secret_before_browser() {
    for fixture in RECORDED.iter().filter(|fixture| fixture.method != "none") {
        let http = Arc::new(FixtureTransport::new(vec![
            Ok(fixture.metadata_reply()),
            Ok(provider_reply(
                201,
                json!({
                    "client_id": RECORDED_CLIENT_ID,
                    "token_endpoint_auth_method": fixture.method,
                }),
            )),
        ]));
        let rig = rig(TestHooks {
            transport: Some(http.clone()),
            ..Default::default()
        });
        bind_desktop(&rig).await;
        let result = call(
            &rig,
            "login.start",
            json!({"provider":fixture.key,"replace":false}),
        )
        .await;
        error(&result, "login_start_failed", "transient");
        assert!(result.get("url").is_none());
        assert_no_session(&rig);
        assert!(rig.store.get(fixture.profile.default_id).is_err());
        assert_eq!(http.requests().len(), 2);
    }
}

#[tokio::test]
async fn hosted_mcp_new_profiles_use_recorded_metadata_for_sign_in_and_refresh() {
    for fixture in &RECORDED {
        let id = format!("oauth:{}:work", fixture.key);
        let resource: Value = serde_json::from_str(fixture.resource).unwrap();
        let metadata: Value = serde_json::from_str(fixture.server).unwrap();
        let mcp_url = resource["resource"].as_str().unwrap();
        let resource_host = reqwest::Url::parse(mcp_url)
            .unwrap()
            .host_str()
            .unwrap()
            .to_owned();
        assert_eq!(fixture.profile.issuer, metadata["issuer"]);
        assert_eq!(
            resource["authorization_servers"],
            json!([fixture.profile.issuer])
        );
        let (http, server) = StandIn::start(vec![
            fixture.metadata_reply(),
            fixture.register_reply(),
            provider_reply(200, json!({"access_token":"inert-access","refresh_token":"inert-initial-refresh","expires_in":3600})),
            provider_reply(200, json!({"access_token":"inert-rotated-access","refresh_token":"inert-rotated-refresh","expires_in":3600})),
        ]).await;
        let rig = rig(TestHooks {
            transport: Some(http.clone()),
            ..Default::default()
        });
        bind_desktop(&rig).await;
        let start = call(
            &rig,
            "login.start",
            json!({"provider":fixture.key, "id":id, "replace":false}),
        )
        .await;
        // The recorded metadata says which of these servers name themselves.
        let iss = (metadata["authorization_response_iss_parameter_supported"] == true)
            .then_some(fixture.profile.issuer);
        let authorize = finish_sign_in_from(&rig, start, &id, iss).await;
        let record = rig.store.get(&id).unwrap();
        let oauth = record.oauth.as_ref().unwrap();
        let secret = (fixture.method != "none").then_some(RECORDED_CLIENT_SECRET);
        assert_eq!(oauth.client_id.as_deref(), Some(RECORDED_CLIENT_ID));
        assert_eq!(oauth.token_url, metadata["token_endpoint"]);
        let stored_secret = oauth
            .client_secret
            .as_ref()
            .map(|secret| secret.expose().as_str());
        assert!(stored_secret == secret);
        assert!(!format!("{record:?} {oauth:?}").contains(RECORDED_CLIENT_SECRET));
        assert_eq!(rig.store.provider_ids(&id).unwrap(), [fixture.key]);
        assert_eq!(
            credentials_core::catalog::connector_metadata(&id),
            (Some(fixture.name), Some(fixture.category))
        );
        assert_eq!(
            credentials_core::catalog::login_hosts(&id, "hosted-mcp"),
            Some([resource_host.as_str()].as_slice())
        );
        let listed = call(&rig, "connectors.list", json!({})).await;
        let rows = listed["rows"].as_array().unwrap();
        let row = rows.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(row["name"], fixture.name);
        assert_eq!(row["category"], "connector");
        assert!(row["groups"]
            .as_array()
            .unwrap()
            .contains(&json!("connector")));

        let engine = RefreshEngine::new(
            rig.store.clone(),
            registered_refresh_adapters(Default::default()),
            http,
        );
        let refreshed = engine
            .get_with_refresh_status(&id, None, true)
            .await
            .unwrap();
        let rotated = refreshed.record.oauth.unwrap();
        assert!(rotated.refresh_token.expose() == "inert-rotated-refresh");
        let rotated_secret = rotated
            .client_secret
            .as_ref()
            .map(|secret| secret.expose().as_str());
        assert!(rotated_secret == secret);

        let requests = wait_for_event("MCP stand-in completing the requests", server)
            .await
            .unwrap();
        let [discovery, register, exchange, refresh] = requests.as_slice() else {
            panic!("expected one request per OAuth step");
        };
        assert_eq!(discovery.method, "GET");
        assert_eq!(discovery.url, fixture.metadata_url);
        assert_eq!(register.method, "POST");
        assert_eq!(register.url, metadata["registration_endpoint"]);
        assert_eq!(register.content_type, "application/json");
        let auth_params: BTreeMap<_, _> = authorize.query_pairs().into_owned().collect();
        assert_eq!(
            authorize.as_str().split_once('?').unwrap().0,
            metadata["authorization_endpoint"]
        );
        assert_eq!(auth_params["resource"], mcp_url);
        assert_eq!(auth_params["response_type"], "code");
        assert_eq!(auth_params["client_id"], RECORDED_CLIENT_ID);
        assert_eq!(auth_params.get("scope").map(String::as_str), fixture.scope);
        assert_eq!(auth_params["code_challenge_method"], "S256");
        assert!(!authorize.as_str().contains("client_secret"));
        let body: Value = serde_json::from_slice(&register.body).unwrap();
        assert_eq!(body["redirect_uris"], json!([auth_params["redirect_uri"]]));
        assert_eq!(body["token_endpoint_auth_method"], fixture.method);
        assert_eq!(
            body["grant_types"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(body.get("scope").and_then(Value::as_str), fixture.scope);
        assert!(body.get("client_secret").is_none());
        for req in [exchange, refresh] {
            assert_eq!(req.url, metadata["token_endpoint"]);
            assert_eq!(req.method, "POST");
            assert_eq!(req.content_type, "application/x-www-form-urlencoded");
            let form = params(&req.body);
            assert_eq!(form["resource"], mcp_url);
            fixture.check_token_auth(req, &form);
        }
        let exchanged = params(&exchange.body);
        assert_eq!(exchanged["grant_type"], "authorization_code");
        assert_eq!(exchanged["redirect_uri"], auth_params["redirect_uri"]);
        assert!(exchanged["code"] == "mcp-test-code");
        assert!(
            URL_SAFE_NO_PAD.encode(Sha256::digest(exchanged["code_verifier"].as_bytes()))
                == auth_params["code_challenge"]
        );
        let refreshed = params(&refresh.body);
        assert_eq!(refreshed["grant_type"], "refresh_token");
        assert!(refreshed["refresh_token"] == "inert-initial-refresh");
    }
}
