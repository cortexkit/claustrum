use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{engine::RefreshEngine, refresh_adapters::registered_refresh_adapters};
use credentials_core::{http::ReqwestTransport, refresh_adapters::fixture::RecordedRequest};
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
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for reply in replies {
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
                    url: format!("https://{target}"),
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
                        _ => (),
                    }
                }
                request.body.resize(length, 0);
                reader.read_exact(&mut request.body).await.unwrap();
                requests.push(request);
                let head = format!("HTTP/1.1 {} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.status, reply.body.len());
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

fn provider_reply(status: u16, body: Value) -> HttpResponse {
    HttpResponse {
        status,
        body: body.to_string().into_bytes(),
    }
}

fn sign_in_replies(issuer: &str, client_id: &str, refresh: &str) -> [HttpResponse; 3] {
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
    assert_eq!(start["mode"], "loopback");
    let authorize = reqwest::Url::parse(start["url"].as_str().unwrap()).unwrap();
    let session = id(&start);
    let port = browser_port(rig, session);
    let mut watch = watch_waiting(rig, session, 41).await;
    let reply = browser_callback(
        port,
        "/callback",
        &format!("code=mcp-test-code&state={}", browser_state(&start)),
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
