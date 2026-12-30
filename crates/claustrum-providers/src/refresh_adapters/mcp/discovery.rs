use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{de::DeserializeOwned, Deserialize};
use url::{Host, Url};

use super::super::{HttpTransport, OAuthDiscoveryResponse};
use super::ClientAuth;

#[cfg(test)]
#[path = "discovery_tests.rs"]
mod tests;

// THRESHOLD: bound the work of one discovery request even if redirects never repeat.
const MAX_DISCOVERY_REDIRECTS: usize = 10;
const PROTECTED_RESOURCE: &str = "/.well-known/oauth-protected-resource";
const AUTHORIZATION_SERVER: &str = "/.well-known/oauth-authorization-server";
const OPENID_CONFIGURATION: &str = "/.well-known/openid-configuration";
/// Issuers with endpoints on another site of their own: `(issuer, sign-in host, token host)`.
/// Only the server at an issuer's own address can publish metadata naming that issuer,
/// so another server can't use one of these rows.
const ENDPOINTS_ON_ANOTHER_SITE: &[(&str, Option<&str>, Option<&str>)] = &[
    ("https://www.dropbox.com", None, Some("api.dropboxapi.com")),
    (
        "https://aa-mcp.adobe.io",
        Some("ims-na1.adobelogin.com"),
        Some("ims-na1.adobelogin.com"),
    ),
    ("https://api.fathom.ai", Some("fathom.video"), None),
];

/// Discovery failures carry only fixed messages, not request URLs or provider replies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryError {
    AddressRefused,
    RegistrationUnsupported,
    PkceUnsupported,
    InvalidMetadata,
    /// The sign-in page or the token address belongs to another service than the issuer.
    OtherService,
    Unavailable,
}

impl DiscoveryError {
    pub fn code(self) -> &'static str {
        match self {
            Self::AddressRefused => "address_refused",
            Self::RegistrationUnsupported => "registration_unsupported",
            Self::PkceUnsupported => "pkce_unsupported",
            Self::InvalidMetadata | Self::OtherService | Self::Unavailable => "discovery_failed",
        }
    }
}

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AddressRefused => "MCP server or discovery address is not allowed",
            Self::RegistrationUnsupported => {
                "MCP authorization server does not advertise a client document or dynamic registration"
            }
            Self::PkceUnsupported => "MCP authorization server does not advertise PKCE S256",
            Self::InvalidMetadata => "MCP discovery returned invalid or mismatched metadata",
            Self::OtherService => crate::oauth_login::OTHER_SERVICE_MESSAGE,
            Self::Unavailable => "MCP discovery request failed; try again",
        })
    }
}

impl std::error::Error for DiscoveryError {}

/// The URL's original spelling is the OAuth audience, not its URL-parser serialization.
#[derive(Clone)]
pub struct Resource {
    exact: String,
    url: Url,
}

impl Resource {
    pub fn parse(exact: String) -> Result<Self, DiscoveryError> {
        let url = parse_absolute(&exact)?;
        check_address(&url, is_loopback(&url))?;
        Ok(Self { exact, url })
    }

    pub fn as_str(&self) -> &str {
        &self.exact
    }

    pub fn host(&self) -> &str {
        self.url.host_str().expect("validated MCP URL has a host")
    }

    pub(super) fn endpoint(&self, raw: &str) -> Result<Url, DiscoveryError> {
        let url = parse_absolute(raw)?;
        check_address(&url, is_loopback(&self.url))?;
        Ok(url)
    }

    /// How a server's own name relates to the address the person gave.
    fn claim(&self, name: &str) -> Result<Claim, DiscoveryError> {
        let named = self
            .endpoint(name)
            .map_err(|_| DiscoveryError::InvalidMetadata)?;
        if named.origin() != self.url.origin() {
            return Err(DiscoveryError::InvalidMetadata);
        }
        if path_without_end_slash(&named) == path_without_end_slash(&self.url)
            && named.query() == self.url.query()
        {
            Ok(Claim::SameAddress)
        } else if named.query().is_none()
            && (named.path() == self.url.path()
                || self
                    .url
                    .path()
                    .strip_prefix(named.path())
                    .is_some_and(|rest| named.path().ends_with('/') || rest.starts_with('/')))
        {
            Ok(Claim::CoversAddress)
        } else {
            Err(DiscoveryError::InvalidMetadata)
        }
    }

    /// The one place that speaks for the whole server.
    fn origin_document(&self) -> Url {
        let mut url = self.url.clone();
        url.set_path(PROTECTED_RESOURCE);
        url.set_query(None);
        url
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Claim {
    /// The same address, apart from one slash at the end of the path.
    SameAddress,
    /// An enclosing path or the same path without the address's query.
    CoversAddress,
}

fn path_without_end_slash(url: &Url) -> &str {
    let path = url.path();
    path.strip_suffix('/').unwrap_or(path)
}

/// Compare issuer spellings without URL normalization, allowing only one extra slash
/// just before the query, if any. The callback doesn't use this tolerance.
fn same_issuer(a: &str, b: &str) -> bool {
    fn parts(issuer: &str) -> (&str, Option<&str>) {
        issuer
            .split_once('?')
            .map_or((issuer, None), |(path, query)| (path, Some(query)))
    }
    let (a, a_query) = parts(a);
    let (b, b_query) = parts(b);
    a_query == b_query
        && (a == b || a.strip_suffix('/') == Some(b) || b.strip_suffix('/') == Some(a))
}

fn parse_absolute(raw: &str) -> Result<Url, DiscoveryError> {
    let (_, after_scheme) = raw
        .split_once("://")
        .ok_or(DiscoveryError::AddressRefused)?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    // URL parsing discards an empty userinfo marker, such as `https://@host`.
    if authority.is_empty()
        || authority.contains('@')
        || raw.contains('\\')
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(DiscoveryError::AddressRefused);
    }
    Url::parse(raw).map_err(|_| DiscoveryError::AddressRefused)
}

fn check_address(url: &Url, loopback_resource: bool) -> Result<(), DiscoveryError> {
    if url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https"
            || (url.scheme() == "http" && loopback_resource && is_loopback(url)))
    {
        Ok(())
    } else {
        Err(DiscoveryError::AddressRefused)
    }
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain == "localhost",
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        None => false,
    }
}

#[derive(Deserialize)]
struct ProtectedResource {
    resource: String,
    authorization_servers: Vec<String>,
    #[serde(default)]
    scopes_supported: Vec<String>,
}

#[derive(Deserialize)]
struct AuthorizationServer {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: Option<String>,
    #[serde(default)]
    client_id_metadata_document_supported: bool,
    code_challenge_methods_supported: Option<Vec<String>>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

#[derive(Clone)]
pub(super) struct AuthorizationEndpoints {
    pub issuer: Issuer,
    pub authorize: String,
    pub token: String,
    pub scope: Option<String>,
    /// The name the server gives itself, if it isn't the address the person gave.
    pub service_resource: Option<String>,
}

/// Who a sign-in was started with. The callback is checked against it before the code
/// is sent anywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Issuer {
    pub url: String,
    /// The server says it names itself as `iss` in every callback (RFC 9207), so a
    /// callback without it came from another server.
    pub always_named: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ClientSelection {
    /// The published client document. `register` is the server's registration address,
    /// if it offers that way, too.
    Document {
        register: Option<DynamicRegistration>,
    },
    Dynamic(DynamicRegistration),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct DynamicRegistration {
    pub url: String,
    pub auth: Option<ClientAuth>,
}

pub(super) async fn discover(
    resource: &Resource,
    http: &dyn HttpTransport,
) -> Result<(AuthorizationEndpoints, ClientSelection), DiscoveryError> {
    let (probe, _) = fetch(http, resource, resource.url.clone(), true).await?;
    let challenge = match probe.response.status {
        401 => bearer_challenge(&probe.authenticate),
        500..=599 => return Err(DiscoveryError::Unavailable),
        _ => Challenge::default(),
    };

    let hinted = challenge
        .metadata
        .as_deref()
        .and_then(|url| resource.endpoint(url).ok());
    let protected: Option<(ProtectedResource, Url)> = well_known(
        http,
        resource,
        &resource.url,
        PROTECTED_RESOURCE,
        resource.url.path(),
        hinted,
    )
    .await?;
    let (issuer, scope, service_resource, fallback) = if let Some((protected, from)) = protected {
        let protected = match resource.claim(&protected.resource)? {
            Claim::SameAddress => protected,
            Claim::CoversAddress => confirm_whole_server(http, resource, protected, from).await?,
        };
        let service_resource = (protected.resource != resource.exact).then_some(protected.resource);
        let issuer = protected
            .authorization_servers
            .into_iter()
            .next()
            .ok_or(DiscoveryError::InvalidMetadata)?;
        let scope = challenge.scope.or_else(|| {
            (!protected.scopes_supported.is_empty()).then(|| protected.scopes_supported.join(" "))
        });
        (issuer, scope, service_resource, false)
    } else {
        (
            resource.url.origin().ascii_serialization(),
            challenge.scope,
            None,
            true,
        )
    };
    let issuer_url = resource.endpoint(&issuer)?;
    let path = if fallback {
        ""
    } else {
        issuer_url.path().trim_end_matches('/')
    };
    let oauth = well_known(
        http,
        resource,
        &issuer_url,
        AUTHORIZATION_SERVER,
        path,
        None,
    )
    .await?;
    let (metadata, _): (AuthorizationServer, _) = match oauth {
        Some(found) => found,
        None => well_known(
            http,
            resource,
            &issuer_url,
            OPENID_CONFIGURATION,
            path_without_end_slash(&issuer_url),
            None,
        )
        .await?
        .ok_or(DiscoveryError::InvalidMetadata)?,
    };
    if !same_issuer(&metadata.issuer, &issuer) {
        return Err(DiscoveryError::InvalidMetadata);
    }
    let document = metadata.client_id_metadata_document_supported;
    if !document && metadata.registration_endpoint.is_none() {
        return Err(DiscoveryError::RegistrationUnsupported);
    }
    let authorize_url = resource.endpoint(&metadata.authorization_endpoint)?;
    let token_url = resource.endpoint(&metadata.token_endpoint)?;
    let register_url = match metadata
        .registration_endpoint
        .as_deref()
        .map(|url| resource.endpoint(url))
    {
        Some(Ok(url)) => Some(url),
        Some(Err(error)) if !document => return Err(error),
        _ => None,
    };
    // A hostile server can name another service's sign-in page and its own token address.
    // The person then approves at the service they trust, and the code goes to the
    // hostile server. A server that announces `iss` is checked at the callback. Otherwise
    // both endpoints must belong to the issuer or to its reviewed alternate sites. A
    // separate host can also run the entire flow, but only if it registers the client
    // itself: a client ID chosen elsewhere could name an existing trusted program.
    let iss_announced = metadata.authorization_response_iss_parameter_supported;
    let (_, alternate_authorize, alternate_token) = ENDPOINTS_ON_ANOTHER_SITE
        .iter()
        .copied()
        .find(|&(owner, _, _)| owner == metadata.issuer)
        .unwrap_or(("", None, None));
    let issuer_endpoints = (same_site(&issuer_url, &authorize_url)
        || alternate_authorize.is_some_and(|host| authorize_url.host_str() == Some(host)))
        && (same_site(&issuer_url, &token_url)
            || alternate_token.is_some_and(|host| token_url.host_str() == Some(host)));
    let needs_own_registration = !iss_announced && !issuer_endpoints;
    if needs_own_registration
        && !(authorize_url.host() != issuer_url.host()
            && authorize_url.origin() == token_url.origin()
            && register_url
                .as_ref()
                .is_some_and(|url| url.origin() == authorize_url.origin()))
    {
        return Err(DiscoveryError::OtherService);
    }
    let register = metadata
        .registration_endpoint
        .filter(|_| register_url.is_some())
        .map(|url| DynamicRegistration {
            url,
            auth: ClientAuth::preferred(metadata.token_endpoint_auth_methods_supported.as_deref()),
        });
    let client = if document && !needs_own_registration {
        ClientSelection::Document { register }
    } else {
        ClientSelection::Dynamic(register.ok_or(DiscoveryError::RegistrationUnsupported)?)
    };
    // The authorize URL may supply routing parameters, but must not supply a
    // second value for a parameter that binds this particular sign-in.
    if authorize_url.query_pairs().any(|(key, _)| {
        matches!(
            key.as_ref(),
            "client_id"
                | "response_type"
                | "redirect_uri"
                | "scope"
                | "code_challenge"
                | "code_challenge_method"
                | "state"
                | "resource"
        )
    }) {
        return Err(DiscoveryError::InvalidMetadata);
    }
    if !metadata
        .code_challenge_methods_supported
        .is_some_and(|methods| methods.iter().any(|method| method == "S256"))
    {
        return Err(DiscoveryError::PkceUnsupported);
    }
    Ok((
        AuthorizationEndpoints {
            issuer: Issuer {
                url: metadata.issuer,
                always_named: iss_announced,
            },
            authorize: metadata.authorization_endpoint,
            token: metadata.token_endpoint,
            scope,
            service_resource,
        },
        client,
    ))
}

/// Accept a document that names a broader resource only from the place that the server
/// itself controls: `/.well-known/oauth-protected-resource` at its origin.
///
/// One host may serve many tenants under different paths. A tenant can point the 401
/// challenge at a document of its own that names an enclosing path. A token issued for that name
/// would open the other tenants' data as well. So a document from anywhere else counts
/// only if the origin's own one says the same, and then the origin's one is used.
async fn confirm_whole_server(
    http: &dyn HttpTransport,
    resource: &Resource,
    claimed: ProtectedResource,
    from: Url,
) -> Result<ProtectedResource, DiscoveryError> {
    let origin_document = resource.origin_document();
    if from == origin_document {
        return Ok(claimed);
    }
    let (own, from): (ProtectedResource, _) =
        fetch_document(http, resource, origin_document.clone())
            .await?
            .ok_or(DiscoveryError::InvalidMetadata)?;
    if from == origin_document
        && resource.claim(&own.resource)? == Claim::CoversAddress
        && path_without_end_slash(&resource.endpoint(&own.resource)?)
            == path_without_end_slash(&resource.endpoint(&claimed.resource)?)
        && own
            .authorization_servers
            .first()
            .zip(claimed.authorization_servers.first())
            .is_some_and(|(own, claimed)| same_issuer(own, claimed))
    {
        Ok(own)
    } else {
        Err(DiscoveryError::InvalidMetadata)
    }
}

/// Whether two addresses belong to the same service: the same host, or two hosts under
/// one registrable name, such as `mcp.example.com` and `app.example.com`.
fn same_site(a: &Url, b: &Url) -> bool {
    match (a.host(), b.host()) {
        (Some(Host::Domain(a)), Some(Host::Domain(b))) => {
            a == b || registrable_name(a).is_some_and(|name| registrable_name(b) == Some(name))
        }
        (a, b) => a == b,
    }
}

/// The shortest ending of `host` that one customer can register: `example.co.uk` for
/// `mcp.example.co.uk`. `None` when the whole host is such a shared ending itself.
fn registrable_name(host: &str) -> Option<&str> {
    let mut starts: Vec<_> = host.match_indices('.').map(|(dot, _)| dot + 1).collect();
    starts.insert(0, 0);
    starts
        .into_iter()
        .rev()
        .map(|start| &host[start..])
        .find(|name| !is_public_suffix(name))
}

/// Whether unrelated customers can register names directly under `name`, as under
/// `co.uk` or `github.io`.
///
/// The vault carries one copy of the public suffix list, inside `aft-secret-rules`. That
/// crate has no function for this question, but its scope parser refuses the host
/// `*.<name>` exactly when `<name>` is on the list. Ask the parser instead of adding a
/// second list that could disagree. The parser also refuses a name that isn't a valid
/// host; that counts as shared, so such hosts only match themselves.
fn is_public_suffix(name: &str) -> bool {
    let rules = serde_json::json!({ "rules": [{ "host": format!("*.{name}") }] });
    secret_rules::scope::SecretScope::parse_input("agent_api_key", &rules).is_err()
}

async fn well_known<T: DeserializeOwned>(
    http: &dyn HttpTransport,
    resource: &Resource,
    origin: &Url,
    name: &str,
    path: &str,
    hinted: Option<Url>,
) -> Result<Option<(T, Url)>, DiscoveryError> {
    let mut urls = Vec::new();
    urls.extend(hinted);
    let mut root = origin.clone();
    root.set_query(None);
    root.set_path(name);
    if !path.is_empty() && path != "/" {
        let mut path_aware = root.clone();
        path_aware.set_path(&format!("{name}{path}"));
        if !urls.contains(&path_aware) {
            urls.push(path_aware);
        }
        if name == OPENID_CONFIGURATION {
            root.set_path(&format!("{path}{name}"));
        }
    }
    if !urls.contains(&root) {
        urls.push(root);
    }
    for url in urls {
        if let Some(found) = fetch_document(http, resource, url).await? {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// Fetch one document, and say which address it came from after redirects. `None` if
/// there is none at `url`.
async fn fetch_document<T: DeserializeOwned>(
    http: &dyn HttpTransport,
    resource: &Resource,
    url: Url,
) -> Result<Option<(T, Url)>, DiscoveryError> {
    let (reply, from) = fetch(http, resource, url, false).await?;
    match reply.response.status {
        200 => {
            let body = reply.response.body.ok_or(DiscoveryError::InvalidMetadata)?;
            serde_json::from_slice(&body)
                .map(|document| Some((document, from)))
                .map_err(|_| DiscoveryError::InvalidMetadata)
        }
        404 | 410 => Ok(None),
        500..=599 => Err(DiscoveryError::Unavailable),
        _ => Err(DiscoveryError::InvalidMetadata),
    }
}

/// Follow redirects on the same host. Returns the reply and the address it came from.
async fn fetch(
    http: &dyn HttpTransport,
    resource: &Resource,
    mut url: Url,
    mut probe: bool,
) -> Result<(OAuthDiscoveryResponse, Url), DiscoveryError> {
    for redirects in 0..=MAX_DISCOVERY_REDIRECTS {
        let reply = http
            .oauth_discovery(url.as_str(), probe)
            .await
            .map_err(|_| DiscoveryError::Unavailable)?;
        if !matches!(reply.response.status, 301 | 302 | 303 | 307 | 308) {
            return Ok((reply, url));
        }
        let [location] = reply.location.as_slice() else {
            return Err(DiscoveryError::InvalidMetadata);
        };
        let location = std::str::from_utf8(location).map_err(|_| DiscoveryError::AddressRefused)?;
        let next = if let Some(authority) = location.strip_prefix("//") {
            resource.endpoint(&format!("{}://{authority}", url.scheme()))?
        } else if location.contains("://") {
            resource.endpoint(location)?
        } else {
            if location.contains('\\')
                || location
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err(DiscoveryError::AddressRefused);
            }
            let next = url
                .join(location)
                .map_err(|_| DiscoveryError::AddressRefused)?;
            check_address(&next, is_loopback(&resource.url))?;
            next
        };
        if next.host() != url.host() {
            return Err(DiscoveryError::AddressRefused);
        }
        if redirects == MAX_DISCOVERY_REDIRECTS {
            return Err(DiscoveryError::InvalidMetadata);
        }
        // HTTP permits converting the unauthenticated POST to GET on these redirects.
        probe &= matches!(reply.response.status, 307 | 308);
        url = next;
    }
    unreachable!("discovery loop returns at the redirect limit")
}

#[derive(Default)]
struct Challenge {
    metadata: Option<String>,
    scope: Option<String>,
}

fn bearer_challenge(headers: &[Vec<u8>]) -> Challenge {
    let mut scoped = Challenge::default();
    for header in headers {
        let Some(fields) = std::str::from_utf8(header).ok().and_then(split_challenge) else {
            continue;
        };
        let mut bearer = false;
        let mut challenge = Challenge::default();
        let mut saw_metadata = false;
        let mut saw_scope = false;
        for field in fields {
            let field = field.trim();
            let first_end = field
                .find(|c: char| c == '=' || c.is_ascii_whitespace())
                .unwrap_or(field.len());
            let (first, rest) = field.split_at(first_end);
            let rest = rest.trim_start();
            let param = if !rest.starts_with('=') {
                if challenge.metadata.is_some() {
                    return challenge;
                }
                if scoped.scope.is_none() {
                    scoped.scope = challenge.scope.take();
                }
                challenge.scope = None;
                bearer = first.eq_ignore_ascii_case("bearer");
                saw_metadata = false;
                saw_scope = false;
                rest
            } else {
                field
            };
            if !bearer {
                continue;
            }
            if let Some((name, value)) = param.split_once('=') {
                if name.trim().eq_ignore_ascii_case("resource_metadata") {
                    challenge.metadata = (!saw_metadata)
                        .then(|| challenge_value(value.trim()))
                        .flatten();
                    saw_metadata = true;
                } else if name.trim().eq_ignore_ascii_case("scope") {
                    challenge.scope = (!saw_scope)
                        .then(|| challenge_value(value.trim()))
                        .flatten()
                        .filter(|value| {
                            crate::granted_scopes::parse_grant(value)
                                .is_some_and(|names| !names.is_empty())
                        });
                    saw_scope = true;
                }
            }
        }
        if challenge.metadata.is_some() {
            return challenge;
        }
        if scoped.scope.is_none() {
            scoped.scope = challenge.scope;
        }
    }
    scoped
}

fn split_challenge(value: &str) -> Option<Vec<&str>> {
    let mut quoted = false;
    let mut escaped = false;
    let mut fields = Vec::new();
    let mut start = 0;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '"' {
            quoted = !quoted;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if !quoted && ch == ',' {
            fields.push(&value[start..index]);
            start = index + 1;
        }
    }
    if quoted {
        return None;
    }
    fields.push(&value[start..]);
    Some(fields)
}

fn challenge_value(value: &str) -> Option<String> {
    if let Some(quoted) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        let mut decoded = String::new();
        let mut chars = quoted.chars();
        while let Some(ch) = chars.next() {
            decoded.push(match ch {
                '\\' => chars.next()?,
                '"' => return None,
                _ => ch,
            });
        }
        Some(decoded)
    } else if !value.is_empty() && !value.chars().any(|c| c == '"' || c.is_whitespace()) {
        Some(value.to_owned())
    } else {
        None
    }
}
