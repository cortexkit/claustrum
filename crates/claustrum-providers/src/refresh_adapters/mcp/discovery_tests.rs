use super::*;
use crate::refresh_adapters::{BoundedHttpResponse, HttpResponse, RefreshError};
use serde_json::{json, Value};
use std::{collections::VecDeque, sync::Mutex};

const MCP: &str = "https://server.example.test/team/mcp";
const ISSUER: &str = "https://identity.example.test/team";
const PRM_PATH: &str = "https://server.example.test/.well-known/oauth-protected-resource/team/mcp";
const PRM_ROOT: &str = "https://server.example.test/.well-known/oauth-protected-resource";
const AS_PATH: &str = "https://identity.example.test/.well-known/oauth-authorization-server/team";
const AS_ROOT: &str = "https://identity.example.test/.well-known/oauth-authorization-server";
const AS_ORIGIN: &str = "https://server.example.test/.well-known/oauth-authorization-server";

struct Replay(Mutex<VecDeque<Expected>>);

type Expected = (
    &'static str,
    bool,
    Result<OAuthDiscoveryResponse, RefreshError>,
);
type Discovery = (AuthorizationEndpoints, ClientSelection);

impl Replay {
    fn new(responses: Vec<Expected>) -> Self {
        Self(Mutex::new(responses.into()))
    }

    async fn run(self, resource: &str) -> Result<Discovery, DiscoveryError> {
        let result = discover(&Resource::parse(resource.into()).unwrap(), &self).await;
        assert!(self.0.into_inner().unwrap().is_empty());
        result
    }
}

#[async_trait::async_trait]
impl HttpTransport for Replay {
    async fn post(
        &self,
        _: &str,
        _: &[(&str, &str)],
        _: &str,
        _: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        panic!("discovery must not register or exchange tokens")
    }

    async fn oauth_discovery(
        &self,
        url: &str,
        probe: bool,
    ) -> Result<OAuthDiscoveryResponse, RefreshError> {
        let (expected, expected_probe, response) = self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected discovery request");
        assert_eq!((url, probe), (expected, expected_probe));
        response
    }
}

fn reply(status: u16, body: &[u8]) -> OAuthDiscoveryResponse {
    OAuthDiscoveryResponse {
        response: BoundedHttpResponse::from_response(
            HttpResponse {
                status,
                body: body.to_vec(),
            },
            crate::http::MAX_RESPONSE_BODY_BYTES,
        ),
        authenticate: Vec::new(),
        location: Vec::new(),
    }
}

fn metadata(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": "https://identity.example.test/authorize?tenant=example",
        "registration_endpoint": "https://identity.example.test/register",
        "token_endpoint": "https://identity.example.test/token",
        "code_challenge_methods_supported": ["S256"],
    })
}

fn protected(resource: &str) -> OAuthDiscoveryResponse {
    reply(200, json!({"resource":resource,"authorization_servers":[ISSUER,"https://unused.example.test"],"scopes_supported":["one","two"]}).to_string().as_bytes())
}

fn json_reply(value: Value) -> OAuthDiscoveryResponse {
    reply(200, value.to_string().as_bytes())
}

async fn discover_metadata(value: Value) -> Result<Discovery, DiscoveryError> {
    Replay::new(vec![
        (MCP, true, Ok(reply(401, b""))),
        (PRM_PATH, false, Ok(protected(MCP))),
        (AS_PATH, false, Ok(json_reply(value))),
    ])
    .run(MCP)
    .await
}

fn compatibility_cases() -> Value {
    serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/generic-mcp-discovery/compatibility-cases.json"
    )))
    .unwrap()
}

#[test]
fn mcp_address_refuses_non_web_schemes() {
    assert!(matches!(
        Resource::parse("ftp://localhost/mcp".into()),
        Err(DiscoveryError::AddressRefused)
    ));
}

#[test]
fn mcp_address_refuses_plain_http_off_loopback() {
    assert!(Resource::parse("https://10.0.0.1/mcp".into()).is_ok());
    for url in [
        "http://10.0.0.1/mcp",
        "http://remote.example.test/mcp",
        "http://127.0.0.2/mcp",
    ] {
        assert!(matches!(
            Resource::parse(url.into()),
            Err(DiscoveryError::AddressRefused)
        ));
    }
    for url in [
        "http://localhost/mcp",
        "http://127.0.0.1/mcp",
        "http://[::1]/mcp",
    ] {
        assert!(Resource::parse(url.into()).is_ok());
    }
    let loopback = Resource::parse("http://localhost/mcp".into()).unwrap();
    assert_eq!(
        loopback.endpoint("http://remote.example.test/token"),
        Err(DiscoveryError::AddressRefused)
    );
}

#[test]
fn mcp_address_refuses_http_endpoint_for_non_loopback_resource() {
    let remote = Resource::parse(MCP.into()).unwrap();
    assert_eq!(
        remote.endpoint("http://localhost/token"),
        Err(DiscoveryError::AddressRefused)
    );
    assert!(Resource::parse("https://localhost/mcp".into())
        .unwrap()
        .endpoint("http://localhost/token")
        .is_ok());
}

#[test]
fn mcp_address_refuses_userinfo() {
    for raw in [
        "https://name:password@localhost/mcp",
        "https://name@localhost/mcp",
        "https://@localhost/mcp",
    ] {
        assert!(matches!(
            Resource::parse(raw.into()),
            Err(DiscoveryError::AddressRefused)
        ));
    }
}

#[test]
fn mcp_address_refuses_fragments() {
    for raw in ["https://localhost/mcp#fragment", "https://localhost/mcp#"] {
        assert!(matches!(
            Resource::parse(raw.into()),
            Err(DiscoveryError::AddressRefused)
        ));
    }
}

#[tokio::test]
async fn mcp_discovery_rejects_mismatched_resource() {
    let replay = Replay::new(vec![
        (MCP, true, Ok(reply(401, b""))),
        (
            PRM_PATH,
            false,
            Ok(protected("https://server.example.test/elsewhere")),
        ),
    ]);
    assert_eq!(
        replay.run(MCP).await.err(),
        Some(DiscoveryError::InvalidMetadata)
    );
}

#[tokio::test]
async fn mcp_discovery_rejects_mismatched_issuer() {
    assert_eq!(
        discover_metadata(metadata("https://identity.example.test"))
            .await
            .err(),
        Some(DiscoveryError::InvalidMetadata)
    );
}

#[tokio::test]
async fn mcp_discovery_keeps_the_metadata_issuer_with_only_one_slash_of_tolerance() {
    let cases = compatibility_cases();
    let case = &cases["profound"];
    let issuer = case["issuer"].as_str().unwrap();
    for (returned, accepted) in [
        (issuer, true),
        ("https://auth.tryprofound.com//", true),
        ("https://auth.tryprofound.com///", false),
        ("https://auth.tryprofound.com:443/", false),
        ("https://AUTH.tryprofound.com/", false),
        ("https://auth.tryprofound.com/?p=1", false),
    ] {
        let mut document = metadata(returned);
        document["authorization_response_iss_parameter_supported"] = json!(true);
        let result = Replay::new(vec![
            (MCP, true, Ok(reply(401, b""))),
            (
                PRM_PATH,
                false,
                Ok(json_reply(case["protected_resource"].clone())),
            ),
            (
                "https://auth.tryprofound.com/.well-known/oauth-authorization-server",
                false,
                Ok(json_reply(document)),
            ),
        ])
        .run(MCP)
        .await;
        if accepted {
            assert_eq!(result.unwrap().0.issuer.url, returned);
        } else {
            assert_eq!(
                result.err(),
                Some(DiscoveryError::InvalidMetadata),
                "{returned}"
            );
        }
    }
    assert!(same_issuer(
        "https://host.test/p?tenant=1",
        "https://host.test/p/?tenant=1"
    ));
    assert!(!same_issuer(
        "https://host.test/p?tenant=1",
        "https://host.test/p?tenant=1/"
    ));
}

#[tokio::test]
async fn mcp_discovery_refuses_when_no_client_is_advertised() {
    let mut doc = metadata(ISSUER);
    doc.as_object_mut().unwrap().remove("registration_endpoint");
    assert_eq!(
        discover_metadata(doc).await.err(),
        Some(DiscoveryError::RegistrationUnsupported)
    );
}

#[tokio::test]
async fn mcp_discovery_prefers_document_and_uses_dcr_only_when_not_supported() {
    let mut doc = metadata(ISSUER);
    doc["client_id_metadata_document_supported"] = json!(false);
    let (_, client) = discover_metadata(doc.clone()).await.unwrap();
    let registration = DynamicRegistration {
        url: doc["registration_endpoint"].as_str().unwrap().into(),
        auth: Some(ClientAuth::Public),
    };
    assert_eq!(
        client,
        ClientSelection::Dynamic(DynamicRegistration {
            url: registration.url.clone(),
            auth: registration.auth
        })
    );

    doc["client_id_metadata_document_supported"] = json!(true);
    let (_, client) = discover_metadata(doc.clone()).await.unwrap();
    assert_eq!(
        client,
        ClientSelection::Document {
            register: Some(registration)
        },
        "document wins when both are offered"
    );
    // A registration address that the vault wouldn't call is no way to register.
    let offered = doc["registration_endpoint"].clone();
    doc["registration_endpoint"] = json!("http://plain.example.test/register");
    let (_, client) = discover_metadata(doc.clone()).await.unwrap();
    assert_eq!(client, ClientSelection::Document { register: None });
    doc["registration_endpoint"] = offered;

    doc.as_object_mut().unwrap().remove("registration_endpoint");
    let (_, client) = discover_metadata(doc).await.unwrap();
    assert_eq!(
        client,
        ClientSelection::Document { register: None },
        "DCR need not be offered"
    );
}

#[tokio::test]
async fn mcp_discovery_requires_s256() {
    let mut doc = metadata(ISSUER);
    doc["code_challenge_methods_supported"] = json!(["plain"]);
    assert_eq!(
        discover_metadata(doc.clone()).await.err(),
        Some(DiscoveryError::PkceUnsupported)
    );
    doc.as_object_mut()
        .unwrap()
        .remove("code_challenge_methods_supported");
    assert_eq!(
        discover_metadata(doc).await.err(),
        Some(DiscoveryError::PkceUnsupported)
    );
}

#[tokio::test]
async fn mcp_discovery_checks_every_endpoint() {
    for name in [
        "authorization_endpoint",
        "token_endpoint",
        "registration_endpoint",
    ] {
        let mut doc = metadata(ISSUER);
        doc[name] = json!("http://localhost/wrong");
        assert_eq!(
            discover_metadata(doc).await.err(),
            Some(DiscoveryError::AddressRefused),
            "{name}"
        );
    }
    let mut doc = metadata(ISSUER);
    doc["authorization_endpoint"] =
        json!("https://identity.example.test/authorize?%72esource=alternate");
    assert_eq!(
        discover_metadata(doc).await.err(),
        Some(DiscoveryError::InvalidMetadata)
    );
}

#[tokio::test]
async fn mcp_discovery_refuses_a_cross_host_redirect() {
    let mut redirect = reply(307, b"");
    redirect.location = vec![b"//identity.example.test/redirect".to_vec()];
    let replay = Replay::new(vec![(MCP, true, Ok(redirect))]);
    assert_eq!(
        replay.run(MCP).await.err(),
        Some(DiscoveryError::AddressRefused)
    );
}

#[tokio::test]
async fn mcp_discovery_redirect_limit_accepts_10_and_refuses_11() {
    for limit in [10, 11] {
        let mut requests = Vec::new();
        for _ in 0..limit {
            let mut redirect = reply(307, b"");
            redirect.location = vec![b"/team/mcp".to_vec()];
            requests.push((MCP, true, Ok(redirect)));
        }
        if limit == 10 {
            requests.extend([
                (MCP, true, Ok(reply(401, b""))),
                (PRM_PATH, false, Ok(protected(MCP))),
                (AS_PATH, false, Ok(json_reply(metadata(ISSUER)))),
            ]);
            assert!(Replay::new(requests).run(MCP).await.is_ok());
        } else {
            assert_eq!(
                Replay::new(requests).run(MCP).await.err(),
                Some(DiscoveryError::InvalidMetadata)
            );
        }
    }
}

#[tokio::test]
async fn mcp_discovery_checks_path_then_root_and_uses_resource_scopes() {
    let result = Replay::new(vec![
        (MCP, true, Ok(reply(401, b""))),
        (PRM_PATH, false, Ok(reply(404, b""))),
        (PRM_ROOT, false, Ok(protected(MCP))),
        (AS_PATH, false, Ok(reply(404, b""))),
        (AS_ROOT, false, Ok(json_reply(metadata(ISSUER)))),
    ])
    .run(MCP)
    .await
    .unwrap();
    assert_eq!(result.0.scope.as_deref(), Some("one two"));
}

#[tokio::test]
async fn mcp_discovery_uses_origin_without_a_resource_document() {
    let result = Replay::new(vec![
        (MCP, true, Ok(reply(401, b""))),
        (PRM_PATH, false, Ok(reply(404, b""))),
        (PRM_ROOT, false, Ok(reply(404, b""))),
        (
            AS_ORIGIN,
            false,
            Ok(json_reply(metadata("https://server.example.test"))),
        ),
    ])
    .run(MCP)
    .await
    .unwrap();
    assert!(result.0.scope.is_none());
}

#[tokio::test]
async fn mcp_discovery_tries_openid_only_after_rfc8414_and_in_path_order() {
    const OIDC_PREFIX: &str = "https://identity.example.test/.well-known/openid-configuration/team";
    const OIDC_SUFFIX: &str = "https://identity.example.test/team/.well-known/openid-configuration";
    let start = || {
        vec![
            (MCP, true, Ok(reply(401, b""))),
            (PRM_PATH, false, Ok(protected(MCP))),
            (AS_PATH, false, Ok(reply(404, b""))),
        ]
    };
    for (response, expected) in [
        (reply(404, b""), None),
        (reply(200, b"{}"), Some(DiscoveryError::InvalidMetadata)),
    ] {
        let mut requests = start();
        requests.push((AS_ROOT, false, Ok(response)));
        if expected.is_none() {
            requests.extend([
                (OIDC_PREFIX, false, Ok(reply(404, b""))),
                (OIDC_SUFFIX, false, Ok(json_reply(metadata(ISSUER)))),
            ]);
        }
        assert_eq!(Replay::new(requests).run(MCP).await.err(), expected);
    }
    let mut requests = start();
    let mut oidc = metadata(ISSUER);
    oidc["code_challenge_methods_supported"] = json!(["plain"]);
    requests.extend([
        (AS_ROOT, false, Ok(reply(404, b""))),
        (OIDC_PREFIX, false, Ok(json_reply(oidc))),
    ]);
    assert_eq!(
        Replay::new(requests).run(MCP).await.err(),
        Some(DiscoveryError::PkceUnsupported)
    );

    let result = Replay::new(vec![
        (MCP, true, Ok(reply(401, b""))),
        (PRM_PATH, false, Ok(claims(MCP, "https://aa-mcp.adobe.io"))),
        (
            "https://aa-mcp.adobe.io/.well-known/oauth-authorization-server",
            false,
            Ok(reply(404, b"")),
        ),
        (
            "https://aa-mcp.adobe.io/.well-known/openid-configuration",
            false,
            Ok(json_reply(compatibility_cases()["adobe"].clone())),
        ),
    ])
    .run(MCP)
    .await
    .unwrap();
    assert_eq!(result.0.issuer.url, "https://aa-mcp.adobe.io");
}

#[tokio::test]
async fn mcp_discovery_ignores_unusable_hints_but_not_bad_documents_at_valid_hints() {
    const HINT: &str = "https://server.example.test/hint.json";
    let cases = compatibility_cases();
    for (authenticate, hint) in [
        (cases["you"]["challenge"].as_str().unwrap(), None),
        (cases["confidence"]["challenge"].as_str().unwrap(), None),
        (
            "Bearer resource_metadata=\"https://server.example.test/hint.json\", scope=read write",
            Some((HINT, false, Ok(protected(MCP)))),
        ),
    ] {
        let mut probe = reply(401, b"");
        probe.authenticate = vec![authenticate.as_bytes().to_vec()];
        let mut requests = vec![
            (MCP, true, Ok(probe)),
            hint.unwrap_or((PRM_PATH, false, Ok(protected(MCP)))),
        ];
        requests.push((AS_PATH, false, Ok(json_reply(metadata(ISSUER)))));
        let (endpoints, _) = Replay::new(requests).run(MCP).await.unwrap();
        assert_eq!(endpoints.scope.as_deref(), Some("one two"));
    }
    let result = Replay::new(vec![
        (MCP, true, Ok(challenge_naming(HINT))),
        (HINT, false, Ok(protected("https://other.example.test/mcp"))),
    ])
    .run(MCP)
    .await;
    assert_eq!(result.err(), Some(DiscoveryError::InvalidMetadata));
}

#[tokio::test]
async fn mcp_discovery_distinguishes_network_5xx_and_malformed_documents() {
    for (response, expected) in [
        (
            Err(RefreshError::Transport("test transport failure".into())),
            DiscoveryError::Unavailable,
        ),
        (Ok(reply(503, b"")), DiscoveryError::Unavailable),
        (Ok(reply(200, b"not JSON")), DiscoveryError::InvalidMetadata),
    ] {
        let replay = Replay::new(vec![
            (MCP, true, Ok(reply(401, b""))),
            (PRM_PATH, false, response),
        ]);
        assert_eq!(replay.run(MCP).await.err(), Some(expected));
    }
}

#[tokio::test]
async fn mcp_discovery_replays_recorded_public_challenges_and_metadata() {
    macro_rules! fixtures {
        ($name:literal, $host:literal, $scope:literal) => {{
            let mut probe = reply(401, b"");
            probe.authenticate.push(
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/generic-mcp-discovery/",
                    $name,
                    "-challenge.txt"
                ))
                .to_vec(),
            );
            let (endpoints, client) = Replay::new(vec![
                (concat!("https://", $host, "/mcp"), true, Ok(probe)),
                (
                    concat!(
                        "https://",
                        $host,
                        "/.well-known/oauth-protected-resource/mcp"
                    ),
                    false,
                    Ok(reply(
                        200,
                        include_bytes!(concat!(
                            env!("CARGO_MANIFEST_DIR"),
                            "/tests/fixtures/generic-mcp-discovery/",
                            $name,
                            "-resource.json"
                        )),
                    )),
                ),
                (
                    concat!("https://", $host, "/.well-known/oauth-authorization-server"),
                    false,
                    Ok(reply(
                        200,
                        include_bytes!(concat!(
                            env!("CARGO_MANIFEST_DIR"),
                            "/tests/fixtures/generic-mcp-discovery/",
                            $name,
                            "-issuer.json"
                        )),
                    )),
                ),
            ])
            .run(concat!("https://", $host, "/mcp"))
            .await
            .unwrap();
            assert!(matches!(client, ClientSelection::Document { .. }));
            assert_eq!(
                endpoints.authorize,
                concat!("https://", $host, "/authorize")
            );
            assert_eq!(endpoints.token, concat!("https://", $host, "/token"));
            assert_eq!(endpoints.scope.as_deref(), Some($scope));
        }};
    }
    fixtures!("notion", "mcp.notion.com", "default");
    fixtures!("linear", "mcp.linear.app", "read write");
}

#[test]
fn a_site_is_one_customers_name_not_a_shared_ending() {
    let same = |a: &str, b: &str| {
        let url = |host: &str| Url::parse(&format!("https://{host}/")).unwrap();
        let result = same_site(&url(a), &url(b));
        assert_eq!(same_site(&url(b), &url(a)), result, "{a} {b}");
        result
    };
    for (a, b) in [
        ("mcp.example.test", "mcp.example.test"),
        ("mcp.example.test", "app.example.test"),
        ("example.test", "a.b.example.test"),
        ("mcp.shop.co.uk", "login.shop.co.uk"),
        ("one.github.io", "api.one.github.io"),
        ("127.0.0.1", "127.0.0.1"),
        ("localhost", "localhost"),
    ] {
        assert!(same(a, b), "{a} and {b} belong together");
    }
    for (a, b) in [
        ("evil.test", "honest.test"),
        // Two companies under a country's shared ending.
        ("evil.co.uk", "honest.co.uk"),
        // Two customers of one hosting service, which the list names like a country ending.
        ("evil.github.io", "honest.github.io"),
        ("evil.github.io", "github.io"),
        ("evil-honest.test", "honest.test"),
        ("127.0.0.1", "10.0.0.1"),
        ("127.0.0.1", "localhost"),
    ] {
        assert!(!same(a, b), "{a} and {b} are different services");
    }
}

#[tokio::test]
async fn mcp_discovery_refuses_a_sign_in_page_or_token_address_of_another_service() {
    for name in ["authorization_endpoint", "token_endpoint"] {
        let mut doc = metadata(ISSUER);
        doc[name] = json!("https://honest.test/oauth");
        let refused = discover_metadata(doc.clone()).await.err().unwrap();
        assert_eq!(refused, DiscoveryError::OtherService, "{name}");
        assert_eq!(refused.code(), "discovery_failed");
        assert_eq!(
            refused.to_string(),
            "The sign-in page belongs to another service than the server you entered. Nothing was sent."
        );
        doc["authorization_response_iss_parameter_supported"] = json!(false);
        assert_eq!(
            discover_metadata(doc.clone()).await.err(),
            Some(DiscoveryError::OtherService)
        );
        // Such a server is checked at the callback instead.
        doc["authorization_response_iss_parameter_supported"] = json!(true);
        let (endpoints, _) = discover_metadata(doc).await.unwrap();
        assert!(endpoints.issuer.always_named);
        assert_eq!(endpoints.issuer.url, ISSUER);
    }
}

#[tokio::test]
async fn mcp_discovery_requires_all_three_delegated_endpoints_at_the_same_origin() {
    let doc = compatibility_cases()["delegated"].clone();
    let (_, client) = discover_metadata(doc.clone()).await.unwrap();
    assert_eq!(
        client,
        ClientSelection::Dynamic(DynamicRegistration {
            url: "https://honest.test/register".into(),
            auth: Some(ClientAuth::Public),
        })
    );

    for (field, wrong) in [
        ("token_endpoint", "https://identity.example.test/token"),
        ("token_endpoint", "https://honest.test:8443/token"),
        (
            "registration_endpoint",
            "https://identity.example.test/register",
        ),
        ("registration_endpoint", "https://api.honest.test/register"),
    ] {
        let mut bad = doc.clone();
        bad[field] = json!(wrong);
        assert_eq!(
            discover_metadata(bad).await.err(),
            Some(DiscoveryError::OtherService),
            "{field}: {wrong}"
        );
    }
    let mut document_only = doc;
    document_only
        .as_object_mut()
        .unwrap()
        .remove("registration_endpoint");
    assert_eq!(
        discover_metadata(document_only).await.err(),
        Some(DiscoveryError::OtherService)
    );
}

/// Read the metadata that real servers published, and connect to each of them.
#[tokio::test]
async fn mcp_discovery_accepts_the_recorded_metadata_of_well_known_servers() {
    macro_rules! recorded {
        ($($name:literal),*) => {
            [$(($name, include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/generic-mcp-discovery/", $name, "-issuer.json"
            )).as_slice())),*]
        };
    }
    async fn connect(metadata: &[u8]) -> Result<Discovery, DiscoveryError> {
        let issuer = serde_json::from_slice::<Value>(metadata).unwrap()["issuer"].clone();
        let url = Url::parse(issuer.as_str().unwrap()).unwrap();
        let path = url.path().trim_end_matches('/');
        let metadata_url = format!(
            "{}{AUTHORIZATION_SERVER}{path}",
            url.origin().ascii_serialization()
        );
        Replay::new(vec![
            (MCP, true, Ok(reply(401, b""))),
            (
                PRM_PATH,
                false,
                Ok(json_reply(
                    json!({"resource": MCP, "authorization_servers": [issuer]}),
                )),
            ),
            (metadata_url.leak(), false, Ok(reply(200, metadata))),
        ])
        .run(MCP)
        .await
    }
    for (name, metadata) in recorded![
        "cloudflare",
        "datadog",
        "dropbox",
        "incident-io",
        "linear",
        "notion",
        "pagerduty",
        "ramp",
        "semrush",
        "sentry"
    ] {
        let (endpoints, _) = connect(metadata)
            .await
            .unwrap_or_else(|error| panic!("{name} was refused: {error}"));
        let recorded: Value = serde_json::from_slice(metadata).unwrap();
        assert_eq!(recorded["token_endpoint"], endpoints.token, "{name}");
    }

    for name in ["adobe", "fathom"] {
        let doc = compatibility_cases()[name].clone();
        let bytes = doc.to_string();
        let (endpoints, _) = connect(bytes.as_bytes()).await.unwrap();
        assert_eq!(doc["authorization_endpoint"], endpoints.authorize);
        assert_eq!(doc["token_endpoint"], endpoints.token);

        let mut imitation = doc;
        imitation["issuer"] = json!("https://evil.test");
        assert_eq!(
            connect(imitation.to_string().as_bytes()).await.err(),
            Some(DiscoveryError::OtherService)
        );
    }

    // The other host that Dropbox may use belongs to Dropbox's own address alone.
    let mut imitation: Value = serde_json::from_slice(recorded!["dropbox"][0].1).unwrap();
    imitation["issuer"] = json!("https://evil.test");
    imitation["authorization_endpoint"] = json!("https://evil.test/authorize");
    assert_eq!(
        connect(imitation.to_string().as_bytes()).await.err(),
        Some(DiscoveryError::OtherService)
    );
}

fn claims(resource: &str, issuer: &str) -> OAuthDiscoveryResponse {
    json_reply(json!({"resource": resource, "authorization_servers": [issuer]}))
}

fn challenge_naming(metadata: &str) -> OAuthDiscoveryResponse {
    let mut probe = reply(401, b"");
    probe
        .authenticate
        .push(format!("Bearer resource_metadata=\"{metadata}\"").into_bytes());
    probe
}

fn service_name(
    result: Result<Discovery, DiscoveryError>,
) -> Result<Option<String>, DiscoveryError> {
    result.map(|(endpoints, _)| endpoints.service_resource)
}

/// Airtable's challenge names the document at its origin, and Stripe has no other one.
#[tokio::test]
async fn mcp_discovery_accepts_the_origin_as_the_name_of_airtable_and_stripe() {
    const AIRTABLE: &str = "https://mcp.airtable.com/.well-known/oauth-protected-resource";
    let result = Replay::new(vec![
        (
            "https://mcp.airtable.com/mcp",
            true,
            Ok(challenge_naming(AIRTABLE)),
        ),
        (
            AIRTABLE,
            false,
            Ok(claims("https://mcp.airtable.com", ISSUER)),
        ),
        (AS_PATH, false, Ok(json_reply(metadata(ISSUER)))),
    ])
    .run("https://mcp.airtable.com/mcp")
    .await;
    assert_eq!(
        service_name(result),
        Ok(Some("https://mcp.airtable.com".into()))
    );

    let result = Replay::new(vec![
        ("https://mcp.stripe.com/", true, Ok(reply(401, b""))),
        (
            "https://mcp.stripe.com/.well-known/oauth-protected-resource",
            false,
            Ok(claims("https://mcp.stripe.com", ISSUER)),
        ),
        (AS_PATH, false, Ok(json_reply(metadata(ISSUER)))),
    ])
    .run("https://mcp.stripe.com/")
    .await;
    assert_eq!(
        service_name(result),
        Ok(Some("https://mcp.stripe.com".into()))
    );
}

#[test]
fn a_server_name_is_the_same_address_a_covering_address_or_refused() {
    let claim = |address: &str, name: &str| Resource::parse(address.into()).unwrap().claim(name);
    for (address, name) in [
        ("https://host.test", "https://host.test/"),
        ("https://host.test/", "https://host.test"),
        ("https://host.test/mcp", "https://host.test/mcp/"),
        ("https://host.test/mcp/", "https://host.test/mcp"),
        ("https://host.test/mcp", "HTTPS://HOST.test:443/mcp"),
        ("https://host.test/mcp?a=1", "https://host.test/mcp/?a=1"),
        ("http://localhost:81/mcp", "http://localhost:81/mcp/"),
    ] {
        assert_eq!(
            claim(address, name),
            Ok(Claim::SameAddress),
            "{address} {name}"
        );
    }
    for (address, name) in [
        ("https://host.test/mcp", "https://host.test"),
        ("https://host.test/a/b?c=1", "https://host.test/"),
        ("https://host.test/?tenant=1", "https://host.test"),
        ("https://host.test/a/b", "https://host.test/a"),
        ("https://host.test/a/b", "https://host.test/a/"),
        ("https://host.test/mcp?a=1", "https://host.test/mcp"),
    ] {
        assert_eq!(
            claim(address, name),
            Ok(Claim::CoversAddress),
            "{address} {name}"
        );
    }
    for (address, name) in [
        ("https://host.test/mcp", "https://other.test/mcp"),
        ("https://host.test/mcp", "https://other.test"),
        ("https://host.test/mcp", "https://sub.host.test"),
        ("https://host.test/mcp", "https://host.test:8443/mcp"),
        ("https://host.test/mcp", "https://host.test:8443"),
        ("https://host.test/mcp", "http://host.test/mcp"),
        ("https://localhost/mcp", "http://localhost/mcp"),
        ("https://localhost/mcp", "http://localhost"),
        ("https://host.test/mcp", "https://host.test/mcp-other"),
        ("https://host.test/mcp", "https://host.test/mc"),
        ("https://host.test/a", "https://host.test/a/b"),
        ("https://host.test", "https://host.test/mcp"),
        ("https://host.test/mcp", "https://host.test/mcp//"),
        ("https://host.test/mcp?a=1", "https://host.test/mcp?a=2"),
        ("https://host.test/mcp?a=1", "https://host.test/mcp/"),
        ("https://host.test/mcp", "https://host.test/mcp?a=1"),
        ("https://host.test/mcp", "https://host.test/?a=1"),
        ("https://host.test/mcp", "https://name@host.test/mcp"),
        ("https://host.test/mcp", "https://host.test/mcp#part"),
        ("https://host.test/mcp", "host.test/mcp"),
        ("https://host.test/mcp", ""),
    ] {
        assert_eq!(
            claim(address, name),
            Err(DiscoveryError::InvalidMetadata),
            "{address} {name}"
        );
    }
}

/// Any tenant of a shared host can publish a document under its own path. Such a
/// document can't claim the whole host unless the host itself says the same.
#[tokio::test]
async fn mcp_discovery_refuses_the_whole_server_from_a_place_a_tenant_controls() {
    const TENANT: &str = "https://server.example.test/tenant-a/prm.json";
    const ORIGIN: &str = "https://server.example.test";
    let run = |own: Vec<Expected>| async move {
        let mut requests = vec![
            (MCP, true, Ok(challenge_naming(TENANT))),
            (TENANT, false, Ok(claims(ORIGIN, ISSUER))),
        ];
        requests.extend(own);
        service_name(Replay::new(requests).run(MCP).await)
    };
    let mut moved = reply(302, b"");
    moved.location = vec![b"/tenant-a/prm.json".to_vec()];
    for own in [
        vec![(PRM_ROOT, false, Ok(reply(404, b"")))],
        vec![(PRM_ROOT, false, Ok(claims(MCP, ISSUER)))],
        vec![(
            PRM_ROOT,
            false,
            Ok(claims("https://other.example.test", ISSUER)),
        )],
        vec![(PRM_ROOT, false, Ok(claims(ORIGIN, "https://evil.test")))],
        // The origin's address only leads back to the tenant's document.
        vec![
            (PRM_ROOT, false, Ok(moved)),
            (TENANT, false, Ok(claims(ORIGIN, ISSUER))),
        ],
    ] {
        assert_eq!(run(own).await, Err(DiscoveryError::InvalidMetadata));
    }
    assert_eq!(
        run(vec![(PRM_ROOT, false, Ok(reply(503, b"")))]).await,
        Err(DiscoveryError::Unavailable)
    );

    // The origin says the same. Its own document is used, with its own spelling.
    assert_eq!(
        run(vec![
            (
                PRM_ROOT,
                false,
                Ok(claims("https://server.example.test/", ISSUER))
            ),
            (AS_PATH, false, Ok(json_reply(metadata(ISSUER)))),
        ])
        .await,
        Ok(Some("https://server.example.test/".into()))
    );

    // Where the document really came from counts, not the address in the challenge.
    let mut moved = reply(302, b"");
    moved.location = vec![b"/.well-known/oauth-protected-resource".to_vec()];
    let result = Replay::new(vec![
        (MCP, true, Ok(challenge_naming(TENANT))),
        (TENANT, false, Ok(moved)),
        (PRM_ROOT, false, Ok(claims(ORIGIN, ISSUER))),
        (AS_PATH, false, Ok(json_reply(metadata(ISSUER)))),
    ])
    .run(MCP)
    .await;
    assert_eq!(service_name(result), Ok(Some(ORIGIN.into())));

    // The same path on another host is not this server's place.
    let result = Replay::new(vec![
        (
            MCP,
            true,
            Ok(challenge_naming(
                "https://evil.test/.well-known/oauth-protected-resource",
            )),
        ),
        (
            "https://evil.test/.well-known/oauth-protected-resource",
            false,
            Ok(claims(ORIGIN, ISSUER)),
        ),
        (PRM_ROOT, false, Ok(reply(404, b""))),
    ])
    .run(MCP)
    .await;
    assert_eq!(service_name(result), Err(DiscoveryError::InvalidMetadata));
}

#[tokio::test]
async fn mcp_discovery_requires_origin_confirmation_of_the_same_covering_name() {
    let cases = compatibility_cases();
    for service in ["aws", "raindrop", "confidence"] {
        let case = &cases[service];
        let address: &'static str = case["address"].as_str().unwrap().to_owned().leak();
        let resource = Resource::parse(address.into()).unwrap();
        let root: &'static str = resource.origin_document().to_string().leak();
        let path: &'static str = format!("{root}{}", resource.url.path()).leak();
        let name = case["protected_resource"]["resource"].as_str().unwrap();
        let probe = || {
            let mut probe = reply(401, b"");
            if let Some(challenge) = case["challenge"].as_str() {
                probe.authenticate.push(challenge.as_bytes().to_vec());
            }
            probe
        };
        let first = || {
            vec![
                (address, true, Ok(probe())),
                (
                    path,
                    false,
                    Ok(json_reply(case["protected_resource"].clone())),
                ),
            ]
        };
        let mut requests = first();
        requests.extend([
            (
                root,
                false,
                Ok(claims(name, "https://identity.example.test/team/")),
            ),
            (AS_PATH, false, Ok(json_reply(metadata(ISSUER)))),
        ]);
        assert_eq!(
            service_name(Replay::new(requests).run(address).await),
            Ok(Some(name.into())),
            "{service}"
        );

        for body in [
            reply(404, b""),
            claims(resource.url.origin().ascii_serialization().as_str(), ISSUER),
            claims(name, "https://identity.example.test/team//"),
        ] {
            let mut requests = first();
            requests.push((root, false, Ok(body)));
            assert_eq!(
                service_name(Replay::new(requests).run(address).await),
                Err(DiscoveryError::InvalidMetadata),
                "{service}"
            );
        }
    }
}

#[tokio::test]
async fn mcp_discovery_records_no_name_when_it_is_the_entered_address() {
    let (endpoints, _) = discover_metadata(metadata(ISSUER)).await.unwrap();
    assert_eq!(endpoints.service_resource, None);
}
