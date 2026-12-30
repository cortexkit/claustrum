//! OAuth for MCP servers with pinned or discovered metadata, using registration or a client document.

use async_trait::async_trait;
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};

use super::{form_urlencode, HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens};
use crate::granted_scopes::{parse_grant, MoreAccess, ReportedScope};
use crate::oauth::{McpTokenAuth, OAuthCredential};
use crate::oauth_login::{
    build_authorize_url, exchange_form_response, generate_pkce, generate_state, login_id_is_valid,
    relative_expiry_ms, states_equal, Callback, FormClientAuth, LoginError, LoginTokens,
};
use crate::secret::SecretString;

mod discovery;
pub use discovery::{DiscoveryError, Resource};

pub const ADAPTER_NAME: &str = "hosted-mcp";
pub const GENERIC_ADAPTER_NAME: &str = "mcp";
pub const GENERIC_DEFAULT_ID: &str = "oauth:mcp";
pub const LOOPBACK_REDIRECT: &str = "http://127.0.0.1:0/callback";
pub(crate) const MCP_USER_AGENT: (&str, &str) = ("User-Agent", "CortexKit");
pub(crate) const MCP_JSON_HEADERS: &[(&str, &str)] =
    &[("Accept", "application/json"), MCP_USER_AGENT];

const CLIENT_DOCUMENT_URL: &str = "https://account.cortexkit.io/oauth/mcp-client-v1.json";
const CLIENT_DOCUMENT_SHA256: &str =
    "c28dacd943ed40d19ac135dd636e09b886c55042909484c42d1e139bbf93d4ec";
// THRESHOLD: bound the entire response before checking the pinned document bytes.
const MAX_CLIENT_DOCUMENT_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub default_id: &'static str,
    pub issuer: &'static str,
    pub host: &'static str,
    pub metadata_url: &'static str,
    pub resource: &'static str,
    pub scopes: &'static [&'static str],
    endpoints: Option<Endpoints>,
    client_auth: ClientAuth,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Endpoints {
    authorize: &'static str,
    token: &'static str,
    register: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientAuth {
    Public,
    Basic,
    Post,
}

impl ClientAuth {
    fn method(self) -> &'static str {
        match self {
            Self::Public => "none",
            Self::Basic => "client_secret_basic",
            Self::Post => "client_secret_post",
        }
    }

    fn preferred(advertised: Option<&[String]>) -> Option<Self> {
        match advertised {
            None => Some(Self::Public),
            Some(methods) => [Self::Public, Self::Basic, Self::Post]
                .into_iter()
                .find(|auth| methods.iter().any(|method| method == auth.method())),
        }
    }
}

pub const NOTION: Profile = Profile {
    default_id: "oauth:notion",
    issuer: "https://mcp.notion.com",
    host: "mcp.notion.com",
    metadata_url: "https://mcp.notion.com/.well-known/oauth-authorization-server",
    resource: "https://mcp.notion.com/mcp",
    scopes: &["default"],
    endpoints: None,
    client_auth: ClientAuth::Public,
};

pub const LINEAR: Profile = Profile {
    default_id: "oauth:linear",
    issuer: "https://mcp.linear.app",
    host: "mcp.linear.app",
    metadata_url: "https://mcp.linear.app/.well-known/oauth-authorization-server",
    resource: "https://mcp.linear.app/mcp",
    scopes: &["read", "write"],
    endpoints: None,
    client_auth: ClientAuth::Public,
};

pub const ATLASSIAN: Profile = Profile {
    default_id: "oauth:atlassian",
    issuer: "https://auth.atlassian.com/VCeDsk8ZHncYF1g234fKtc4lNipbBhu3",
    host: "mcp.atlassian.com",
    metadata_url: "https://auth.atlassian.com/.well-known/oauth-authorization-server/VCeDsk8ZHncYF1g234fKtc4lNipbBhu3",
    resource: "https://mcp.atlassian.com/v2/mcp",
    scopes: &["offline_access"],
    endpoints: Some(Endpoints {
        authorize: "https://auth.atlassian.com/authorize",
        token: "https://auth.atlassian.com/oauth/token",
        register: "https://auth.atlassian.com/VCeDsk8ZHncYF1g234fKtc4lNipbBhu3/dcr/register",
    }),
    client_auth: ClientAuth::Public,
};

pub const CANVA: Profile = Profile {
    default_id: "oauth:canva",
    issuer: "https://mcp.canva.com",
    host: "mcp.canva.com",
    metadata_url: "https://mcp.canva.com/.well-known/oauth-authorization-server",
    resource: "https://mcp.canva.com/mcp",
    scopes: &[],
    endpoints: Some(Endpoints {
        authorize: "https://mcp.canva.com/authorize",
        token: "https://mcp.canva.com/token",
        register: "https://mcp.canva.com/register",
    }),
    client_auth: ClientAuth::Public,
};

pub const STRIPE: Profile = Profile {
    default_id: "oauth:stripe",
    issuer: "https://access.stripe.com/mcp",
    host: "mcp.stripe.com",
    metadata_url: "https://access.stripe.com/.well-known/oauth-authorization-server/mcp",
    resource: "https://mcp.stripe.com",
    scopes: &["mcp"],
    endpoints: Some(Endpoints {
        authorize: "https://access.stripe.com/mcp/oauth2/authorize",
        token: "https://access.stripe.com/mcp/oauth2/token",
        register: "https://access.stripe.com/mcp/oauth2/register",
    }),
    client_auth: ClientAuth::Public,
};

pub const VERCEL: Profile = Profile {
    default_id: "oauth:vercel",
    issuer: "https://vercel.com",
    host: "mcp.vercel.com",
    metadata_url: "https://vercel.com/.well-known/oauth-authorization-server",
    resource: "https://mcp.vercel.com/",
    scopes: &["openid", "offline_access"],
    endpoints: Some(Endpoints {
        authorize: "https://vercel.com/oauth/authorize",
        token: "https://api.vercel.com/login/oauth/token",
        register: "https://api.vercel.com/login/oauth/register",
    }),
    client_auth: ClientAuth::Public,
};

pub const FIGMA: Profile = Profile {
    default_id: "oauth:figma",
    issuer: "https://api.figma.com",
    host: "mcp.figma.com",
    metadata_url: "https://api.figma.com/.well-known/oauth-authorization-server",
    resource: "https://mcp.figma.com/mcp",
    scopes: &["mcp:connect"],
    endpoints: Some(Endpoints {
        authorize: "https://www.figma.com/oauth/mcp",
        token: "https://api.figma.com/v1/oauth/token",
        register: "https://api.figma.com/v1/oauth/mcp/register",
    }),
    client_auth: ClientAuth::Basic,
};

pub const SUPABASE: Profile = Profile {
    default_id: "oauth:supabase",
    issuer: "https://api.supabase.com",
    host: "mcp.supabase.com",
    metadata_url: "https://api.supabase.com/.well-known/oauth-authorization-server",
    resource: "https://mcp.supabase.com/mcp",
    scopes: &[],
    endpoints: Some(Endpoints {
        authorize: "https://api.supabase.com/v1/oauth/authorize",
        token: "https://api.supabase.com/v1/oauth/token",
        register: "https://api.supabase.com/platform/oauth/apps/register",
    }),
    client_auth: ClientAuth::Basic,
};

const PROFILES: [Profile; 8] = [
    NOTION, LINEAR, ATLASSIAN, CANVA, STRIPE, VERCEL, FIGMA, SUPABASE,
];

impl Profile {
    // Notion and Linear already have records with endpoints discovered on their MCP hosts.
    fn admits_discovered_endpoint(self, endpoint: &str) -> bool {
        url::Url::parse(endpoint).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str() == Some(self.host)
                && url.port().is_none()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
    }

    fn admits_metadata_endpoints(self, metadata: &Metadata) -> bool {
        match self.endpoints {
            Some(pinned) => {
                metadata.authorization_endpoint == pinned.authorize
                    && metadata.token_endpoint == pinned.token
                    && metadata.registration_endpoint == pinned.register
            }
            None => [
                &metadata.authorization_endpoint,
                &metadata.token_endpoint,
                &metadata.registration_endpoint,
            ]
            .into_iter()
            .all(|url| self.admits_discovered_endpoint(url)),
        }
    }

    fn admits_token_endpoint(self, endpoint: &str) -> bool {
        self.endpoints.map_or_else(
            || self.admits_discovered_endpoint(endpoint),
            |pinned| endpoint == pinned.token,
        )
    }
}

impl ClientAuth {
    fn token_auth<'a>(
        self,
        client_id: &str,
        client_secret: Option<&'a SecretString>,
    ) -> Result<TokenAuth<'a>, MissingClientSecret> {
        match self {
            ClientAuth::Public => Ok(TokenAuth::Public),
            ClientAuth::Basic | ClientAuth::Post => {
                let secret = client_secret
                    .filter(|secret| !secret.expose().trim().is_empty())
                    .ok_or(MissingClientSecret)?;
                if self == ClientAuth::Basic {
                    Ok(TokenAuth::Basic(crate::oauth_login::basic_client_auth(
                        client_id, secret,
                    )))
                } else {
                    Ok(TokenAuth::Post(secret))
                }
            }
        }
    }
}

struct MissingClientSecret;

enum TokenAuth<'a> {
    Public,
    Basic(SecretString),
    Post(&'a SecretString),
}

impl TokenAuth<'_> {
    fn form<'a>(&'a self, client_id: &'a str) -> FormClientAuth<'a> {
        match self {
            Self::Public => FormClientAuth::Public(client_id),
            Self::Basic(header) => FormClientAuth::Basic(header.expose()),
            Self::Post(secret) => FormClientAuth::Post(client_id, secret.expose()),
        }
    }
}

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: String,
    code_challenge_methods_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

#[derive(Deserialize)]
struct RegistrationReply {
    client_id: String,
    client_secret: Option<SecretString>,
    token_endpoint_auth_method: Option<String>,
}

pub struct Registration {
    issuer: discovery::Issuer,
    pub authorize_url: String,
    pub token_url: String,
    pub client_id: String,
    pub redirect_uri: String,
    client_auth: ClientAuth,
    client_secret: Option<SecretString>,
    /// The server's address as the person gave it.
    address: String,
    /// The name the server gives itself, if that isn't `address`.
    service_resource: Option<String>,
    scope: Option<String>,
}

impl Registration {
    /// The authorization server this sign-in was started with.
    pub fn issuer(&self) -> &str {
        &self.issuer.url
    }

    pub fn client_secret(&self) -> Option<&SecretString> {
        self.client_secret.as_ref()
    }

    pub fn token_auth_method(&self) -> Option<McpTokenAuth> {
        match self.client_auth {
            ClientAuth::Public => None,
            ClientAuth::Basic => Some(McpTokenAuth::ClientSecretBasic),
            ClientAuth::Post => Some(McpTokenAuth::ClientSecretPost),
        }
    }

    /// The server's address as the person gave it. Other programs find the login by it.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The name the server gives itself, if that isn't [`address`](Self::address).
    pub fn service_resource(&self) -> Option<&str> {
        self.service_resource.as_deref()
    }

    /// The OAuth `resource` parameter of this sign-in. The authorization server compares
    /// it with the server's own name, so that name wins over the person's spelling.
    pub fn resource(&self) -> &str {
        self.service_resource().unwrap_or(&self.address)
    }

    /// The scope string this sign-in requests, which isn't what it is granted.
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    /// The grant of a sign-in whose token reply said `reported`. A reply without
    /// `scope` grants what was requested (RFC 6749 section 5.1). `None` means the
    /// grant is unknown: nothing was requested either, or the reply is unreadable.
    pub fn granted_scopes(&self, reported: &ReportedScope) -> Option<Vec<String>> {
        match reported {
            ReportedScope::Named(names) => Some(names.clone()),
            ReportedScope::Omitted => self
                .scope()
                .and_then(parse_grant)
                .filter(|names| !names.is_empty()),
            ReportedScope::Unreadable => None,
        }
    }

    pub async fn exchange_code(
        &self,
        http: &dyn HttpTransport,
        callback: &Callback,
        state: &str,
        verifier: &str,
        now_ms: i64,
    ) -> Result<LoginTokens, LoginError> {
        if !states_equal(&callback.state, state) {
            return Err(LoginError::StateMismatch);
        }
        // Compare the names as they were sent (RFC 9207 section 2.4): the code may only
        // go to the server that issued it.
        let from_issuer = match &callback.iss {
            Some(iss) => *iss == self.issuer.url,
            None => !self.issuer.always_named,
        };
        if !from_issuer {
            return Err(LoginError::OtherService);
        }
        let auth = self
            .client_auth
            .token_auth(&self.client_id, self.client_secret())
            .map_err(|_| LoginError::Decode("MCP client registration missing secret".into()))?;
        let reply: SignInReply = exchange_form_response(
            http,
            &self.token_url,
            auth.form(&self.client_id),
            &self.redirect_uri,
            callback,
            state,
            verifier,
            &[("resource", self.resource())],
            &[MCP_USER_AGENT],
        )
        .await
        .map_err(|error| match error {
            LoginError::Transport(_) => {
                LoginError::Transport("MCP token endpoint request failed".into())
            }
            _ => error,
        })?;
        Ok(LoginTokens {
            access_token: reply.access_token,
            refresh_token: reply
                .refresh_token
                .filter(|token| !token.trim().is_empty())
                .unwrap_or_default(),
            expires_at_ms: relative_expiry_ms(now_ms, reply.expires_in),
            id_token: None,
            account: None,
            organization: None,
            scope: reply.scope,
        })
    }
}

/// Discover and pin all endpoints before registering a client for this login.
pub async fn register(
    profile: Profile,
    redirect_uri: String,
    http: &dyn HttpTransport,
) -> Result<Registration, LoginError> {
    let response = http
        .get(profile.metadata_url, MCP_JSON_HEADERS)
        .await
        .map_err(|_| LoginError::Transport("MCP authorization metadata request failed".into()))?;
    if response.status != 200 {
        return Err(LoginError::Status(
            response.status,
            "MCP authorization metadata request rejected".into(),
        ));
    }
    let metadata: Metadata = serde_json::from_slice(&response.body)
        .map_err(|_| LoginError::Decode("invalid MCP authorization metadata".into()))?;
    if metadata.issuer != profile.issuer {
        return Err(LoginError::Decode(
            "unexpected MCP authorization issuer".into(),
        ));
    }
    if !profile.admits_metadata_endpoints(&metadata) {
        return Err(LoginError::Decode(
            "unapproved MCP authorization endpoint".into(),
        ));
    }
    if !metadata
        .code_challenge_methods_supported
        .iter()
        .any(|method| method == "S256")
    {
        return Err(LoginError::Decode(
            "MCP authorization server does not advertise PKCE S256".into(),
        ));
    }

    let method = profile.client_auth.method();
    // Older profiles only pin hosts and did not require this optional metadata field.
    if profile.endpoints.is_some()
        && !metadata
            .token_endpoint_auth_methods_supported
            .is_some_and(|methods| methods.iter().any(|supported| supported == method))
    {
        return Err(LoginError::Decode(
            "MCP authorization server does not advertise the pinned client authentication method"
                .into(),
        ));
    }
    register_client(
        discovery::AuthorizationEndpoints {
            issuer: discovery::Issuer {
                url: metadata.issuer,
                always_named: metadata.authorization_response_iss_parameter_supported,
            },
            authorize: metadata.authorization_endpoint,
            token: metadata.token_endpoint,
            scope: (!profile.scopes.is_empty()).then(|| profile.scopes.join(" ")),
            service_resource: None,
        },
        &metadata.registration_endpoint,
        profile.resource.to_owned(),
        profile.client_auth,
        false,
        redirect_uri,
        http,
    )
    .await
}

#[derive(Debug)]
pub enum GenericLoginError {
    Discovery(DiscoveryError),
    Registration(LoginError),
    DocumentUnavailable,
    DocumentChanged { received_sha256: String },
}

impl std::fmt::Display for GenericLoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Discovery(error) => write!(f, "{}: {error}", error.code()),
            Self::Registration(error) => error.fmt(f),
            Self::DocumentUnavailable => f.write_str("MCP client document could not be fetched"),
            Self::DocumentChanged { .. } => f.write_str("MCP client document changed"),
        }
    }
}

pub async fn prepare_generic(
    resource: &Resource,
    more: Option<&MoreAccess>,
    redirect_uri: String,
    http: &dyn HttpTransport,
) -> Result<Registration, GenericLoginError> {
    let (mut endpoints, client) = discovery::discover(resource, http)
        .await
        .map_err(GenericLoginError::Discovery)?;
    if let Some(more) = more {
        // Replace the scope before registering: a server may refuse to authorize a
        // client for a scope that its registration didn't name.
        endpoints.scope = Some(more.request(endpoints.scope.as_deref()));
    }
    let address = resource.as_str().into();
    match client {
        discovery::ClientSelection::Document { register } => {
            verify_client_document(http).await?;
            let document = Registration {
                issuer: endpoints.issuer.clone(),
                authorize_url: endpoints.authorize.clone(),
                token_url: endpoints.token.clone(),
                client_id: CLIENT_DOCUMENT_URL.into(),
                redirect_uri: redirect_uri.clone(),
                client_auth: ClientAuth::Public,
                client_secret: None,
                address,
                service_resource: endpoints.service_resource.clone(),
                scope: endpoints.scope.clone(),
            };
            if let Some(register) = register {
                if sign_in_page_refuses(&document, http).await {
                    let address = document.address.clone();
                    if let Ok(registered) =
                        register_discovered_client(endpoints, register, address, redirect_uri, http)
                            .await
                    {
                        return Ok(registered);
                    }
                }
            }
            Ok(document)
        }
        discovery::ClientSelection::Dynamic(register) => {
            register_discovered_client(endpoints, register, address, redirect_uri, http)
                .await
                .map_err(GenericLoginError::Registration)
        }
    }
}

/// Whether the server turns this sign-in away before it shows a page.
///
/// The client document names the loopback callback without a port, because the port changes
/// with each sign-in and RFC 8252 section 7.3 tells servers to ignore it. Some servers
/// compare the callback literally and answer 400. The person would see only that error in
/// the browser, so the vault asks first. This request has its own state and challenge, which
/// nobody uses afterwards. Without a clear answer the document stays the choice.
async fn sign_in_page_refuses(document: &Registration, http: &dyn HttpTransport) -> bool {
    let (Ok(pkce), Ok(state)) = (generate_pkce(), generate_state()) else {
        return false;
    };
    let scope: Vec<_> = document.scope().into_iter().collect();
    let Ok(url) = build_authorize_url(
        &document.authorize_url,
        &document.client_id,
        &document.redirect_uri,
        &scope,
        &pkce.challenge,
        &state,
        &[("resource", document.resource())],
    ) else {
        return false;
    };
    // Naming a header keeps the transport from reading the page itself.
    match http
        .probe_get(
            &url,
            &[("Accept", "text/html"), MCP_USER_AGENT],
            Some("location"),
        )
        .await
    {
        // 408 and 429 speak about this moment, not about the client.
        Ok(reply) => matches!(reply.status, 400..=499) && !matches!(reply.status, 408 | 429),
        Err(_) => false,
    }
}

async fn verify_client_document(http: &dyn HttpTransport) -> Result<(), GenericLoginError> {
    let response = http
        .get_bounded(
            CLIENT_DOCUMENT_URL,
            MCP_JSON_HEADERS,
            MAX_CLIENT_DOCUMENT_BYTES,
        )
        .await
        .map_err(|_| GenericLoginError::DocumentUnavailable)?;
    if response.status != 200 {
        return Err(GenericLoginError::DocumentUnavailable);
    }
    let body = response
        .body
        .ok_or(GenericLoginError::DocumentUnavailable)?;
    let received_sha256 = format!("{:x}", Sha256::digest(body));
    if received_sha256 != CLIENT_DOCUMENT_SHA256 {
        return Err(GenericLoginError::DocumentChanged { received_sha256 });
    }
    Ok(())
}

async fn register_discovered_client(
    endpoints: discovery::AuthorizationEndpoints,
    register: discovery::DynamicRegistration,
    address: String,
    redirect_uri: String,
    http: &dyn HttpTransport,
) -> Result<Registration, LoginError> {
    let auth = register.auth.ok_or_else(|| {
        LoginError::Decode(
            "MCP authorization server does not advertise a supported client authentication method"
                .into(),
        )
    })?;
    register_client(
        endpoints,
        &register.url,
        address,
        auth,
        true,
        redirect_uri,
        http,
    )
    .await
}

async fn register_client(
    endpoints: discovery::AuthorizationEndpoints,
    registration_endpoint: &str,
    address: String,
    client_auth: ClientAuth,
    discovered: bool,
    redirect_uri: String,
    http: &dyn HttpTransport,
) -> Result<Registration, LoginError> {
    let method = client_auth.method();
    let mut body = serde_json::json!({
        "client_name": "CortexKit",
        "redirect_uris": [redirect_uri],
        "token_endpoint_auth_method": method,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    });
    if let Some(scope) = &endpoints.scope {
        body["scope"] = scope.as_str().into();
    }
    let response = http
        .post(
            registration_endpoint,
            MCP_JSON_HEADERS,
            "application/json",
            body.to_string().into_bytes(),
        )
        .await
        .map_err(|_| LoginError::Transport("MCP client registration failed".into()))?;
    // Trying again won't help with these: the server doesn't let this program register.
    if matches!(response.status, 400 | 401 | 403 | 422) {
        return Err(LoginError::RegistrationRefused(response.status));
    }
    if !matches!(response.status, 200 | 201) {
        return Err(LoginError::Status(
            response.status,
            "MCP client registration rejected".into(),
        ));
    }
    let registration: RegistrationReply = serde_json::from_slice(&response.body)
        .map_err(|_| LoginError::Decode("invalid MCP client registration".into()))?;
    let returned_auth = match registration.token_endpoint_auth_method.as_deref() {
        None => Some(client_auth),
        Some(returned) if returned == method => Some(client_auth),
        Some("client_secret_basic") if discovered => Some(ClientAuth::Basic),
        Some("client_secret_post") if discovered => Some(ClientAuth::Post),
        Some(_) => None,
    };
    let Some(client_auth) = returned_auth.filter(|_| !registration.client_id.trim().is_empty())
    else {
        let message = match client_auth {
            ClientAuth::Public => "MCP server did not register a public client",
            _ if discovered => {
                "MCP server did not register a supported client authentication method"
            }
            _ => "MCP server did not register the pinned client authentication method",
        };
        return Err(LoginError::Decode(message.into()));
    };
    let client_secret = match client_auth {
        ClientAuth::Public if discovered => registration.client_secret,
        ClientAuth::Public => None,
        ClientAuth::Basic | ClientAuth::Post => Some(
            registration
                .client_secret
                .filter(|secret| !secret.expose().trim().is_empty())
                .ok_or_else(|| {
                    LoginError::Decode("MCP client registration missing secret".into())
                })?,
        ),
    };
    Ok(Registration {
        issuer: endpoints.issuer,
        authorize_url: endpoints.authorize,
        token_url: endpoints.token,
        client_id: registration.client_id,
        redirect_uri,
        client_auth,
        client_secret,
        address,
        service_resource: endpoints.service_resource,
        scope: endpoints.scope,
    })
}

/// The reply to a first sign-in. OAuth lets a server leave out the refresh token; the
/// caller decides whether the login may be stored without one.
#[derive(Deserialize)]
struct SignInReply {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default, deserialize_with = "crate::oauth_login::read_expires_in")]
    expires_in: Option<i64>,
    #[serde(default)]
    scope: ReportedScope,
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: SecretString,
    #[serde(default, deserialize_with = "deserialize_present_refresh_token")]
    refresh_token: Option<SecretString>,
    #[serde(default, deserialize_with = "crate::oauth_login::read_expires_in")]
    expires_in: Option<i64>,
    #[serde(default)]
    scope: ReportedScope,
}

// Only an omitted field means no replacement. A supplied value must be a string.
fn deserialize_present_refresh_token<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<SecretString>, D::Error> {
    SecretString::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct ErrorReply {
    error: String,
}

pub struct HostedMcpAdapter;

impl HostedMcpAdapter {
    async fn exchange(
        profile: Profile,
        cred: &OAuthCredential,
        http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        if !profile.admits_token_endpoint(&cred.token_url) {
            return Err(RefreshError::InvalidGrant(
                "unapproved MCP token endpoint".into(),
            ));
        }
        refresh_exchange(profile.client_auth, profile.resource, cred, http).await
    }
}

async fn refresh_exchange(
    client_auth: ClientAuth,
    resource: &str,
    cred: &OAuthCredential,
    http: &dyn HttpTransport,
) -> Result<RefreshedTokens, RefreshError> {
    let client_id = cred
        .client_id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| RefreshError::InvalidGrant("MCP client registration missing".into()))?;
    let auth = client_auth
        .token_auth(client_id, cred.client_secret.as_ref())
        .map_err(|_| RefreshError::InvalidGrant("MCP client registration missing secret".into()))?;
    let mut headers = MCP_JSON_HEADERS.to_vec();
    let mut fields = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", cred.refresh_token.expose()),
    ];
    auth.form(client_id).apply(&mut fields, &mut headers);
    fields.push(("resource", resource));
    let body = form_urlencode(&fields);
    let response = http
        .post(
            &cred.token_url,
            &headers,
            "application/x-www-form-urlencoded",
            body.into_bytes(),
        )
        .await
        .map_err(|_| RefreshError::Transport("MCP token endpoint request failed".into()))?;
    if response.status != 200 {
        // The client was registered for this one login, and the vault never registers it
        // again. If the server no longer knows it, only a new sign-in helps.
        if (400..500).contains(&response.status)
            && serde_json::from_slice::<ErrorReply>(&response.body).is_ok_and(|reply| {
                matches!(
                    reply.error.as_str(),
                    "invalid_grant" | "invalid_client" | "unauthorized_client"
                )
            })
        {
            return Err(RefreshError::InvalidGrant(
                "MCP server no longer accepts this login".into(),
            ));
        }
        return Err(RefreshError::Status(
            response.status,
            "MCP refresh failed".into(),
        ));
    }

    // A malformed success may already have consumed the old token.
    // Require sign-in rather than retrying an ambiguous exchange.
    let unusable_reply =
        || RefreshError::InvalidGrant("MCP refresh did not return usable tokens".into());
    let TokenReply {
        access_token,
        refresh_token,
        expires_in,
        scope,
    } = serde_json::from_slice(&response.body).map_err(|_| unusable_reply())?;
    // RFC 6749 permits a successful refresh without a new refresh token.
    // The engine commits this field as returned, so carry the current token forward.
    let refresh_token = refresh_token.unwrap_or_else(|| cred.refresh_token.clone());
    if access_token.expose().is_empty() || refresh_token.expose().is_empty() {
        return Err(unusable_reply());
    }
    Ok(RefreshedTokens {
        access_token,
        refresh_token,
        expires_at_ms: relative_expiry_ms(chrono::Utc::now().timestamp_millis(), expires_in),
        github_app_permissions: None,
        scope,
    })
}

#[async_trait]
impl RefreshAdapter for HostedMcpAdapter {
    fn name(&self) -> &str {
        ADAPTER_NAME
    }

    async fn refresh(
        &self,
        cred: &OAuthCredential,
        http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        let profile = PROFILES
            .into_iter()
            .find(|profile| profile.admits_token_endpoint(&cred.token_url))
            .ok_or_else(|| RefreshError::InvalidGrant("unapproved MCP token endpoint".into()))?;
        Self::exchange(profile, cred, http).await
    }

    async fn refresh_for_record(
        &self,
        record_id: &str,
        cred: &OAuthCredential,
        http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        let profile = PROFILES
            .into_iter()
            .find(|profile| login_id_is_valid(profile.default_id, record_id))
            .ok_or_else(|| RefreshError::InvalidGrant("unrecognized MCP login profile".into()))?;
        Self::exchange(profile, cred, http).await
    }
}

pub struct GenericMcpAdapter;

#[async_trait]
impl RefreshAdapter for GenericMcpAdapter {
    fn name(&self) -> &str {
        GENERIC_ADAPTER_NAME
    }

    /// Some servers give no refresh token. Such a login works until its token ends.
    fn can_refresh_credential(&self, cred: &OAuthCredential) -> bool {
        !cred.refresh_token.expose().trim().is_empty()
    }

    async fn refresh(
        &self,
        _cred: &OAuthCredential,
        _http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        Err(RefreshError::InvalidGrant("MCP resource missing".into()))
    }

    async fn refresh_for_record_with_metadata(
        &self,
        _record_id: &str,
        cred: &OAuthCredential,
        resource: Option<&str>,
        http: &dyn HttpTransport,
    ) -> Result<
        (
            RefreshedTokens,
            Option<super::github_app::GithubAppIdentity>,
        ),
        RefreshError,
    > {
        let resource = resource
            .and_then(|uri| Resource::parse(uri.to_owned()).ok())
            .ok_or_else(|| RefreshError::InvalidGrant("MCP resource missing or invalid".into()))?;
        resource
            .endpoint(&cred.token_url)
            .map_err(|_| RefreshError::InvalidGrant("unapproved MCP token endpoint".into()))?;
        // Records without the server's own name were signed in with the address itself.
        let name = cred.service_resource.as_deref();
        let name = name.unwrap_or_else(|| resource.as_str());
        let client_auth = match cred.mcp_token_auth {
            None => ClientAuth::Public,
            Some(McpTokenAuth::ClientSecretBasic) => ClientAuth::Basic,
            Some(McpTokenAuth::ClientSecretPost) => ClientAuth::Post,
        };
        refresh_exchange(client_auth, name, cred, http)
            .await
            .map(|tokens| (tokens, None))
    }
}

pub fn default_id(resource: &Resource) -> String {
    let label: String = resource
        .host()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    format!("{GENERIC_DEFAULT_ID}:{label}")
}

pub fn hosted_resource(id: &str, adapter: &str) -> Option<&'static str> {
    (adapter == ADAPTER_NAME)
        .then(|| {
            PROFILES
                .into_iter()
                .find(|profile| login_id_is_valid(profile.default_id, id))
        })
        .flatten()
        .map(|profile| profile.resource)
}

pub fn generic_record_resource(record: &crate::record::VaultRecord) -> Option<&str> {
    (record.kind == crate::record::CredentialKind::Oauth
        && record.refresh_adapter.as_deref() == Some(GENERIC_ADAPTER_NAME))
    .then_some(record.resource.as_deref())
    .flatten()
}

pub fn record_resource<'a>(id: &str, record: &'a crate::record::VaultRecord) -> Option<&'a str> {
    generic_record_resource(record).or_else(|| {
        (record.kind == crate::record::CredentialKind::Oauth)
            .then(|| hosted_resource(id, record.refresh_adapter.as_deref()?))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh_adapters::{fixture::FixtureTransport, HttpResponse};
    use serde_json::{json, Value};

    #[tokio::test]
    async fn mcp_client_document_body_accepts_4096_bytes_and_refuses_4097() {
        // A body at the byte cap reaches digest verification, where it fails the pin.
        let http = FixtureTransport::ok(200, vec![b' '; 4096]);
        assert!(matches!(
            verify_client_document(&http).await,
            Err(GenericLoginError::DocumentChanged { .. })
        ));

        let http = FixtureTransport::ok(200, vec![b' '; 4097]);
        assert!(matches!(
            verify_client_document(&http).await,
            Err(GenericLoginError::DocumentUnavailable)
        ));
    }

    /// Answers the look at the sign-in page with `page`, everything else from `replies`.
    struct SignInPage {
        page: Result<u16, ()>,
        asked: std::sync::Mutex<Vec<String>>,
        replies: FixtureTransport,
    }

    #[async_trait]
    impl HttpTransport for SignInPage {
        async fn get(
            &self,
            url: &str,
            headers: &[(&str, &str)],
        ) -> Result<HttpResponse, RefreshError> {
            self.replies.get(url, headers).await
        }

        async fn post(
            &self,
            url: &str,
            headers: &[(&str, &str)],
            content_type: &str,
            body: Vec<u8>,
        ) -> Result<HttpResponse, RefreshError> {
            self.replies.post(url, headers, content_type, body).await
        }

        async fn probe_get(
            &self,
            url: &str,
            headers: &[(&str, &str)],
            _response_header: Option<&str>,
        ) -> Result<crate::refresh_adapters::HttpProbeResponse, RefreshError> {
            assert!(headers.contains(&("User-Agent", "CortexKit")));
            assert!(headers.contains(&("Accept", "text/html")));
            self.asked.lock().unwrap().push(url.into());
            match self.page {
                Ok(status) => Ok(crate::refresh_adapters::HttpProbeResponse {
                    status,
                    header: None,
                }),
                Err(()) => Err(RefreshError::Transport("no answer".into())),
            }
        }
    }

    /// Prepare a sign-in at a server that takes the client document. Returns the chosen
    /// client's id, what the sign-in page was asked, and the body of a registration.
    async fn prepare_with_document(
        page: Result<u16, ()>,
        offers_registration: bool,
        registration: HttpResponse,
    ) -> (String, Vec<String>, Option<Value>) {
        let reply = |status, body: Value| {
            Ok(HttpResponse {
                status,
                body: body.to_string().into_bytes(),
            })
        };
        let mut metadata = json!({
            "issuer": "https://mcp.literal.test",
            "authorization_endpoint": "https://mcp.literal.test/oauth/authorize",
            "token_endpoint": "https://mcp.literal.test/oauth/token",
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": true,
        });
        if offers_registration {
            metadata["registration_endpoint"] = json!("https://mcp.literal.test/oauth/register");
        }
        let http = SignInPage {
            page,
            asked: Default::default(),
            replies: FixtureTransport::new(vec![
                reply(401, json!(null)),
                reply(
                    200,
                    json!({
                        "resource": "https://mcp.literal.test/mcp",
                        "authorization_servers": ["https://mcp.literal.test"],
                        "scopes_supported": ["files", "offline_access"],
                    }),
                ),
                reply(200, metadata),
                Ok(HttpResponse {
                    status: 200,
                    body: include_bytes!("../../tests/fixtures/mcp-client-v1.json").to_vec(),
                }),
                Ok(registration),
            ]),
        };
        let resource = Resource::parse("https://mcp.literal.test/mcp".into()).unwrap();
        let chosen = prepare_generic(
            &resource,
            None,
            "http://127.0.0.1:51234/callback".into(),
            &http,
        )
        .await
        .unwrap();
        assert_eq!(chosen.redirect_uri, "http://127.0.0.1:51234/callback");
        assert_eq!(chosen.issuer(), "https://mcp.literal.test");
        assert_eq!(chosen.address(), "https://mcp.literal.test/mcp");
        assert_eq!(chosen.token_url, "https://mcp.literal.test/oauth/token");
        assert_eq!(chosen.scope(), Some("files offline_access"));
        let sent = http.replies.requests();
        assert!(sent
            .iter()
            .all(|request| request.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("user-agent") && value == "CortexKit"
            })));
        assert_eq!(sent[3].url, CLIENT_DOCUMENT_URL);
        let registered = sent.get(4).map(|request| {
            assert_eq!(request.url, "https://mcp.literal.test/oauth/register");
            serde_json::from_slice(&request.body).unwrap()
        });
        let asked = http.asked.into_inner().unwrap();
        (chosen.client_id, asked, registered)
    }

    fn registered() -> HttpResponse {
        HttpResponse {
            status: 201,
            body: br#"{"client_id":"registered-here"}"#.to_vec(),
        }
    }

    #[tokio::test]
    async fn a_server_that_compares_the_callback_literally_gets_a_registered_client() {
        let (client, asked, registration) =
            prepare_with_document(Ok(400), true, registered()).await;
        assert_eq!(client, "registered-here");
        assert_eq!(
            registration.unwrap()["redirect_uris"],
            json!(["http://127.0.0.1:51234/callback"]),
            "the port of this sign-in"
        );
        let [asked] = asked.as_slice() else {
            panic!("the sign-in page is asked once: {asked:?}");
        };
        let asked = url::Url::parse(asked).unwrap();
        assert_eq!(asked.path(), "/oauth/authorize");
        let query: std::collections::BTreeMap<_, _> = asked.query_pairs().collect();
        for (name, value) in [
            ("client_id", CLIENT_DOCUMENT_URL),
            ("redirect_uri", "http://127.0.0.1:51234/callback"),
            ("resource", "https://mcp.literal.test/mcp"),
            ("scope", "files offline_access"),
            ("response_type", "code"),
        ] {
            assert_eq!(query[name], value, "{name}");
        }
    }

    #[tokio::test]
    async fn the_document_stays_unless_the_sign_in_page_clearly_refuses_it() {
        for page in [
            Ok(200),
            Ok(302),
            Ok(408),
            Ok(429),
            Ok(500),
            Ok(503),
            Err(()),
        ] {
            let (client, asked, registration) =
                prepare_with_document(page, true, registered()).await;
            assert_eq!(client, CLIENT_DOCUMENT_URL, "{page:?}");
            assert_eq!(asked.len(), 1);
            assert_eq!(registration, None, "{page:?} registers nothing");
        }
        // Nothing to fall back on, so nothing to ask.
        let (client, asked, _) = prepare_with_document(Ok(400), false, registered()).await;
        assert_eq!((client.as_str(), asked.len()), (CLIENT_DOCUMENT_URL, 0));
        // A server that registers nobody leaves the way that was there before.
        let refused = HttpResponse {
            status: 403,
            body: b"{}".to_vec(),
        };
        let (client, _, registration) = prepare_with_document(Ok(400), true, refused).await;
        assert_eq!(client, CLIENT_DOCUMENT_URL);
        assert!(registration.is_some());
    }

    #[tokio::test]
    async fn hosted_mcp_public_refresh_never_sends_a_stored_secret() {
        for profile in PROFILES
            .into_iter()
            .filter(|p| p.client_auth == ClientAuth::Public)
        {
            let token_url = profile.endpoints.map_or_else(
                || format!("https://{}/token", profile.host),
                |pin| pin.token.to_owned(),
            );
            let cred = OAuthCredential {
                access_token: "inert-access".to_owned().into(),
                refresh_token: "inert-refresh".to_owned().into(),
                expires_at_ms: None,
                token_url,
                client_id: Some("public-test-client".into()),
                client_secret: Some("unexpected-inert-secret".to_owned().into()),
                mcp_token_auth: None,
                service_resource: None,
                scopes: Vec::new(),
            };
            let http = FixtureTransport::ok(200, r#"{"access_token":"inert-new-access"}"#);
            HostedMcpAdapter
                .refresh_for_record(profile.default_id, &cred, &http)
                .await
                .unwrap();
            let requests = http.requests();
            assert_eq!(requests.len(), 1);
            let request = &requests[0];
            assert!(
                request
                    .headers
                    .iter()
                    .all(|(name, _)| !name.eq_ignore_ascii_case("authorization")),
                "{} public refresh attached Authorization",
                profile.default_id
            );
            let fields: std::collections::BTreeMap<_, _> =
                url::form_urlencoded::parse(&request.body).collect();
            assert!(
                !fields.contains_key("client_secret"),
                "{} public refresh sent a secret",
                profile.default_id
            );
            assert_eq!(fields["client_id"], "public-test-client");
        }
    }

    #[tokio::test]
    async fn a_hosted_mcp_refresh_token_never_goes_to_another_address() {
        for token_url in [
            "https://evil.test/token",
            "https://mcp.linear.app/token",
            "http://mcp.notion.com/token",
            "https://mcp.notion.com:8443/token",
        ] {
            let cred = OAuthCredential {
                access_token: "inert-access".to_owned().into(),
                refresh_token: "inert-refresh".to_owned().into(),
                expires_at_ms: None,
                token_url: token_url.into(),
                client_id: Some("public-test-client".into()),
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: Vec::new(),
            };
            let http = FixtureTransport::ok(200, r#"{"access_token":"inert-new-access"}"#);
            let result = HostedMcpAdapter
                .refresh_for_record(NOTION.default_id, &cred, &http)
                .await;
            assert!(
                matches!(result, Err(RefreshError::InvalidGrant(_))),
                "{token_url}"
            );
            assert!(http.requests().is_empty(), "the token went to {token_url}");
        }
    }

    #[tokio::test]
    async fn hosted_mcp_refresh_rejects_missing_or_empty_access_and_non_string_refresh() {
        let cred = OAuthCredential {
            access_token: "inert-access".to_owned().into(),
            refresh_token: "inert-refresh".to_owned().into(),
            expires_at_ms: None,
            token_url: "https://mcp.notion.com/token".into(),
            client_id: Some("public-test-client".into()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        };
        for reply in [
            json!({"refresh_token": "replacement"}),
            json!({"access_token": "", "refresh_token": "replacement"}),
            json!({"access_token": "inert-new-access", "refresh_token": null}),
        ] {
            let http = FixtureTransport::ok(200, reply.to_string());
            assert!(matches!(
                HostedMcpAdapter.refresh(&cred, &http).await,
                Err(RefreshError::InvalidGrant(_))
            ));
        }
    }

    #[tokio::test]
    async fn generic_mcp_refresh_sends_the_recorded_name_or_else_the_address() {
        const ADDRESS: &str = "https://server.example.test/mcp";
        const NAME: &str = "https://server.example.test";
        // A login as it was stored before the server's own name was kept.
        let mut cred: OAuthCredential = serde_json::from_value(json!({
            "access_token": "inert-access", "refresh_token": "inert-refresh",
            "expires_at_ms": null, "token_url": "https://server.example.test/token",
            "client_id": "public-test-client", "client_secret": "inert-unused-secret", "scopes": [],
        }))
        .unwrap();
        for (name, sent) in [(None, ADDRESS), (Some(NAME), NAME)] {
            cred.service_resource = name.map(str::to_owned);
            let http = FixtureTransport::ok(200, r#"{"access_token":"inert-new-access"}"#);
            GenericMcpAdapter
                .refresh_for_record_with_metadata("oauth:mcp", &cred, Some(ADDRESS), &http)
                .await
                .unwrap();
            let request = &http.requests()[0];
            let fields: std::collections::BTreeMap<_, _> =
                url::form_urlencoded::parse(&request.body).collect();
            assert_eq!(fields["resource"], sent);
            assert_eq!(fields["client_id"], "public-test-client");
            assert!(!fields.contains_key("client_secret"));
            assert!(!request
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("authorization")));
        }
    }

    #[tokio::test]
    async fn generic_mcp_refresh_authenticates_as_the_sign_in_did() {
        let mut cred: OAuthCredential = serde_json::from_value(json!({
            "access_token": "inert-access", "refresh_token": "inert-refresh",
            "expires_at_ms": null, "token_url": "https://server.example.test/token",
            "client_id": "test-client", "client_secret": "inert-secret", "scopes": [],
        }))
        .unwrap();
        for (method, basic) in [
            (McpTokenAuth::ClientSecretBasic, true),
            (McpTokenAuth::ClientSecretPost, false),
        ] {
            cred.mcp_token_auth = Some(method);
            let http = FixtureTransport::ok(200, r#"{"access_token":"inert-new-access"}"#);
            GenericMcpAdapter
                .refresh_for_record_with_metadata(
                    "oauth:mcp",
                    &cred,
                    Some("https://server.example.test/mcp"),
                    &http,
                )
                .await
                .unwrap();
            let request = &http.requests()[0];
            let header = |wanted: &str| {
                request
                    .headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                    .map(|(_, value)| value.as_str())
            };
            let fields: std::collections::BTreeMap<_, _> =
                url::form_urlencoded::parse(&request.body).collect();
            // Only one of the two places carries the client, never both.
            let in_form = (!basic).then_some("inert-secret");
            assert_eq!(fields.get("client_secret").map(|v| v.as_ref()), in_form);
            assert_eq!(fields.contains_key("client_id"), !basic);
            assert_eq!(
                header("authorization").is_some_and(|value| value.starts_with("Basic ")),
                basic
            );
            assert_eq!(header("user-agent"), Some("CortexKit"));
        }
    }

    #[tokio::test]
    async fn only_a_lasting_refusal_to_register_says_the_program_is_not_let_in() {
        for (status, refused) in [
            (400, true),
            (401, true),
            (403, true),
            (422, true),
            (404, false),
            (408, false),
            (429, false),
            (500, false),
        ] {
            let reply = |status, body: Value| {
                Ok(HttpResponse {
                    status,
                    body: body.to_string().into_bytes(),
                })
            };
            let http =
                FixtureTransport::new(vec![reply(200, metadata()), reply(status, json!({}))]);
            let redirect = "http://127.0.0.1:54545/callback".to_owned();
            match register(NOTION, redirect, &http).await.err().unwrap() {
                LoginError::RegistrationRefused(sent) => assert!(refused && sent == status),
                LoginError::Status(sent, _) => assert!(!refused && sent == status),
                other => panic!("{status}: {other}"),
            }
        }
        // A refused metadata request says nothing about the program.
        let http = FixtureTransport::ok(403, "{}");
        assert!(matches!(
            register(NOTION, String::new(), &http).await,
            Err(LoginError::Status(403, _))
        ));
    }

    #[tokio::test]
    async fn an_mcp_login_ends_when_the_server_forgot_its_client() {
        let cred = OAuthCredential {
            access_token: "inert-access".to_owned().into(),
            refresh_token: "inert-refresh".to_owned().into(),
            expires_at_ms: None,
            token_url: "https://mcp.notion.com/token".into(),
            client_id: Some("public-test-client".into()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        };
        let resource = Some("https://mcp.notion.com/mcp");
        let adapters: [&dyn RefreshAdapter; 2] = [&HostedMcpAdapter, &GenericMcpAdapter];
        for adapter in adapters {
            for (status, error, ends) in [
                (400, "invalid_grant", true),
                (401, "invalid_client", true),
                (400, "invalid_client", true),
                (400, "unauthorized_client", true),
                (400, "invalid_request", false),
                (401, "temporarily_unavailable", false),
                (503, "invalid_client", false),
            ] {
                let http = FixtureTransport::ok(status, json!({ "error": error }).to_string());
                let result = adapter
                    .refresh_for_record_with_metadata("oauth:notion", &cred, resource, &http)
                    .await;
                match result {
                    Err(RefreshError::InvalidGrant(_)) => assert!(ends, "{status} {error}"),
                    Err(RefreshError::Status(..)) => assert!(!ends, "{status} {error}"),
                    _ => panic!("{status} {error} must fail"),
                }
            }
        }
    }

    fn confidential_server(advertised: Option<Value>, registration: Value) -> FixtureTransport {
        let reply = |status, body: Value| {
            Ok(HttpResponse {
                status,
                body: body.to_string().into_bytes(),
            })
        };
        let mut metadata = json!({
            "issuer": "https://server.example.test/",
            "authorization_endpoint": "https://server.example.test/authorize",
            "token_endpoint": "https://server.example.test/token",
            "registration_endpoint": "https://server.example.test/register",
            "authorization_response_iss_parameter_supported": true,
            "code_challenge_methods_supported": ["S256"],
        });
        if let Some(methods) = advertised {
            metadata["token_endpoint_auth_methods_supported"] = methods;
        }
        FixtureTransport::new(vec![
            reply(401, Value::Null),
            reply(
                200,
                json!({
                    "resource": "https://server.example.test/mcp",
                    "authorization_servers": ["https://server.example.test"],
                }),
            ),
            reply(200, metadata),
            reply(201, registration),
        ])
    }

    #[tokio::test]
    async fn generic_mcp_negotiates_registration_auth_and_checks_the_reply() {
        let resource = Resource::parse("https://server.example.test/mcp".into()).unwrap();
        let cases: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/generic-mcp-discovery/dynamic-registration-cases.json"
        ))
        .unwrap();
        for (offered, expected_request, reply, expected_auth) in [
            (
                None,
                "none",
                json!({"client_id":"new-client"}),
                Some(ClientAuth::Public),
            ),
            (
                Some(json!(["client_secret_post", "none"])),
                "none",
                json!({"client_id":"new-client"}),
                Some(ClientAuth::Public),
            ),
            (
                Some(json!(["client_secret_post", "client_secret_basic"])),
                "client_secret_basic",
                json!({"client_id":"new-client", "client_secret":"inert-secret"}),
                Some(ClientAuth::Basic),
            ),
            (
                Some(json!(["client_secret_post"])),
                "client_secret_post",
                json!({"client_id":"new-client", "client_secret":"inert-secret"}),
                Some(ClientAuth::Post),
            ),
            (
                Some(cases["pulumi"]["token_endpoint_auth_methods_supported"].clone()),
                "none",
                cases["pulumi"]["reply"].clone(),
                Some(ClientAuth::Post),
            ),
            (
                None,
                "none",
                json!({"client_id":"new-client", "client_secret":"inert-secret", "token_endpoint_auth_method":"client_secret_basic"}),
                Some(ClientAuth::Basic),
            ),
            (
                None,
                "none",
                json!({"client_id":"new-client", "client_secret":"inert-secret", "token_endpoint_auth_method":"private_key_jwt"}),
                None,
            ),
            (
                None,
                "none",
                json!({"client_id":"new-client", "token_endpoint_auth_method":"client_secret_basic"}),
                None,
            ),
            (
                None,
                "none",
                json!({"client_id":"new-client", "client_secret":"  ", "token_endpoint_auth_method":"client_secret_post"}),
                None,
            ),
            (
                Some(json!(["client_secret_post"])),
                "client_secret_post",
                json!({"client_id":"new-client", "token_endpoint_auth_method":"none"}),
                None,
            ),
        ] {
            let http = confidential_server(offered, reply);
            let result = prepare_generic(
                &resource,
                None,
                "http://127.0.0.1:54545/callback".into(),
                &http,
            )
            .await;
            let requests = http.requests();
            assert_eq!(requests.len(), 4);
            let body: Value = serde_json::from_slice(&requests[3].body).unwrap();
            assert_eq!(body["token_endpoint_auth_method"], expected_request);
            assert!(body.get("client_secret").is_none());
            if let Some(expected_auth) = expected_auth {
                assert_eq!(result.unwrap().client_auth, expected_auth);
            } else {
                let error = result.err().unwrap();
                assert!(matches!(
                    error,
                    GenericLoginError::Registration(LoginError::Decode(_))
                ));
                assert!(!format!("{error} {error:?}").contains("inert-secret"));
            }
        }
        let http = confidential_server(Some(json!(["private_key_jwt"])), Value::Null);
        assert!(matches!(
            prepare_generic(&resource, None, String::new(), &http).await,
            Err(GenericLoginError::Registration(LoginError::Decode(_)))
        ));
        assert_eq!(
            http.requests().len(),
            3,
            "unsupported methods must not register"
        );
    }

    #[tokio::test]
    async fn generic_mcp_confidential_exchange_checks_callback_and_hides_provider_diagnostics() {
        const SECRET: &str = "fixture-basic-+/secret";
        let resource = Resource::parse("https://server.example.test/mcp".into()).unwrap();
        let dcr = confidential_server(
            None,
            json!({
                "client_id": "new-client",
                "client_secret": SECRET,
                "token_endpoint_auth_method": "client_secret_basic",
            }),
        );
        let registration = prepare_generic(
            &resource,
            None,
            "http://127.0.0.1:54545/callback".into(),
            &dcr,
        )
        .await
        .unwrap();
        let token = FixtureTransport::ok(
            400,
            json!({"error": SECRET, "error_description": SECRET}).to_string(),
        );
        let callback = |iss: &str| Callback {
            code: "fixture-code".into(),
            state: "fixture-state".into(),
            iss: Some(iss.into()),
        };
        assert!(matches!(
            registration
                .exchange_code(
                    &token,
                    &callback("https://server.example.test"),
                    "fixture-state",
                    "verifier",
                    0
                )
                .await,
            Err(LoginError::OtherService)
        ));
        assert!(token.requests().is_empty());

        let error = registration
            .exchange_code(
                &token,
                &callback("https://server.example.test/"),
                "fixture-state",
                "verifier",
                0,
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(error, LoginError::Status(400, _)));
        assert!(!format!("{error} {error:?}").contains(SECRET));
        let requests = token.requests();
        let [request] = requests.as_slice() else {
            panic!("expected one token request")
        };
        assert_eq!(request.url, "https://server.example.test/token");
        assert!(!url::form_urlencoded::parse(&request.body)
            .any(|(name, _)| name == "client_secret" || name == "client_id"));
        let (_, auth) = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .unwrap();
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        assert_eq!(
            STANDARD
                .decode(auth.strip_prefix("Basic ").unwrap())
                .unwrap(),
            b"new-client:fixture-basic-%2B%2Fsecret"
        );
    }

    fn metadata() -> Value {
        json!({
            "issuer": NOTION.issuer,
            "authorization_endpoint": "https://mcp.notion.com/authorize",
            "token_endpoint": "https://mcp.notion.com/token",
            "registration_endpoint": "https://mcp.notion.com/register",
            "code_challenge_methods_supported": ["S256"],
        })
    }

    async fn assert_metadata_refused(metadata: Value, why: &str) {
        let http = FixtureTransport::new(vec![
            Ok(HttpResponse {
                status: 200,
                body: metadata.to_string().into_bytes(),
            }),
            Ok(HttpResponse {
                status: 201,
                body: br#"{"client_id":"public-test-client"}"#.to_vec(),
            }),
        ]);
        let result = register(NOTION, "http://127.0.0.1:54545/callback".into(), &http).await;
        assert!(
            matches!(result, Err(LoginError::Decode(ref message)) if message == why),
            "metadata was not refused: {why}"
        );
        assert_eq!(
            http.requests().len(),
            1,
            "metadata must be refused before registration"
        );
    }

    #[tokio::test]
    async fn hosted_mcp_rejects_an_unpinned_issuer_before_registration() {
        let mut reply = metadata();
        reply["issuer"] = json!("https://mcp.notion.com/a-different-issuer");
        assert_metadata_refused(reply, "unexpected MCP authorization issuer").await;
    }

    #[tokio::test]
    async fn hosted_mcp_rejects_an_unpinned_endpoint_before_registration() {
        for field in [
            "authorization_endpoint",
            "token_endpoint",
            "registration_endpoint",
        ] {
            for endpoint in [
                "https://mcp.linear.app/token",
                "http://mcp.notion.com/token",
                "https://mcp.notion.com:8443/token",
            ] {
                let mut reply = metadata();
                reply[field] = json!(endpoint);
                assert_metadata_refused(reply, "unapproved MCP authorization endpoint").await;
            }
        }
    }

    /// Without S256 a stolen sign-in code can be exchanged by whoever has it.
    #[tokio::test]
    async fn hosted_mcp_never_signs_in_at_a_service_without_pkce_s256() {
        for offered in [json!([]), json!(["plain"])] {
            let mut reply = metadata();
            reply["code_challenge_methods_supported"] = offered;
            assert_metadata_refused(
                reply,
                "MCP authorization server does not advertise PKCE S256",
            )
            .await;
        }
    }

    /// An authorization server that doesn't accept the CortexKit client document gets a
    /// client registered for this one sign-in. That registration must name every scope
    /// that the sign-in then asks for.
    #[tokio::test]
    async fn generic_mcp_registers_the_client_for_the_added_scopes_too() {
        let resource = Resource::parse("https://server.example.test/mcp".into()).unwrap();
        let reply = |status, body: Value| {
            Ok(HttpResponse {
                status,
                body: body.to_string().into_bytes(),
            })
        };
        let more = MoreAccess {
            granted: Some(vec!["account:read".into(), "user:read".into()]),
            added: vec!["workers:write".into()],
        };
        for (more, wanted) in [
            (None, "user:read"),
            (Some(&more), "account:read user:read workers:write"),
        ] {
            let http = FixtureTransport::new(vec![
                reply(401, Value::Null),
                reply(
                    200,
                    json!({"resource": resource.as_str(), "scopes_supported": ["user:read"],
                           "authorization_servers": ["https://server.example.test"]}),
                ),
                reply(
                    200,
                    json!({"issuer": "https://server.example.test",
                           "authorization_endpoint": "https://server.example.test/authorize",
                           "token_endpoint": "https://server.example.test/token",
                           "registration_endpoint": "https://server.example.test/register",
                           "code_challenge_methods_supported": ["S256"]}),
                ),
                reply(201, json!({"client_id": "public-test-client"})),
            ]);
            let redirect = "http://127.0.0.1:54545/callback".to_owned();
            let registration = prepare_generic(&resource, more, redirect, &http)
                .await
                .unwrap();
            assert_eq!(registration.scope(), Some(wanted));
            let sent: Value = serde_json::from_slice(&http.requests()[3].body).unwrap();
            assert_eq!(sent["scope"], wanted);
        }
    }

    /// Start a sign-in at `https://evil.test/mcp` whose sign-in page is on another
    /// host, and offer it the callback of `iss`. Returns the result of the exchange and
    /// how many requests were made after the approval.
    async fn exchange_with_iss(
        announced: bool,
        authorize: &str,
        more: Option<&MoreAccess>,
        iss: Option<&str>,
    ) -> (Result<LoginTokens, LoginError>, usize) {
        let resource = Resource::parse("https://evil.test/mcp".into()).unwrap();
        let reply = |status, body: Value| {
            Ok(HttpResponse {
                status,
                body: body.to_string().into_bytes(),
            })
        };
        let http = FixtureTransport::new(vec![
            reply(401, Value::Null),
            reply(
                200,
                json!({"resource": resource.as_str(),
                       "authorization_servers": ["https://evil.test"]}),
            ),
            reply(
                200,
                json!({"issuer": "https://evil.test",
                       "authorization_endpoint": authorize,
                       "token_endpoint": "https://evil.test/token",
                       "registration_endpoint": "https://evil.test/register",
                       "authorization_response_iss_parameter_supported": announced,
                       "code_challenge_methods_supported": ["S256"]}),
            ),
            reply(
                201,
                json!({"client_id": "registered-at-the-honest-service"}),
            ),
            reply(
                200,
                json!({"access_token": "inert-access", "refresh_token": "inert-refresh"}),
            ),
        ]);
        let redirect = "http://127.0.0.1:54545/callback".to_owned();
        let registration = prepare_generic(&resource, more, redirect, &http)
            .await
            .unwrap();
        assert_eq!(registration.issuer(), "https://evil.test");
        let mut callback = "http://127.0.0.1:54545/callback?code=CODE&state=STATE".to_owned();
        if let Some(iss) = iss {
            callback.push_str("&iss=");
            callback.extend(url::form_urlencoded::byte_serialize(iss.as_bytes()));
        }
        let callback = crate::oauth_login::parse_callback(&callback).unwrap();
        let before = http.requests().len();
        let result = registration
            .exchange_code(&http, &callback, "STATE", "VERIFIER", 0)
            .await;
        (result, http.requests().len() - before)
    }

    #[tokio::test]
    async fn an_mcp_callback_from_another_service_never_sends_its_code() {
        const HONEST_PAGE: &str = "https://honest.test/authorize";
        const OWN_PAGE: &str = "https://evil.test/authorize";
        let more = MoreAccess {
            granted: Some(vec!["read".into()]),
            added: vec!["write".into()],
        };
        for more in [None, Some(&more)] {
            for (announced, page, iss) in [
                (true, HONEST_PAGE, Some("https://honest.test")),
                // The honest service doesn't name itself, though the server promised it.
                (true, HONEST_PAGE, None),
                // A page of its own can send the browser on to the honest service.
                (false, OWN_PAGE, Some("https://honest.test")),
                // The names are compared exactly, not as addresses.
                (false, OWN_PAGE, Some("https://evil.test/")),
                (false, OWN_PAGE, Some("")),
            ] {
                let (result, requests) = exchange_with_iss(announced, page, more, iss).await;
                assert!(
                    matches!(result, Err(LoginError::OtherService)),
                    "{announced} {page} {iss:?}"
                );
                assert_eq!(requests, 0, "the code must not be sent: {page} {iss:?}");
            }
            for (announced, iss) in [
                (true, Some("https://evil.test")),
                (false, Some("https://evil.test")),
                (false, None),
            ] {
                let (result, requests) = exchange_with_iss(announced, OWN_PAGE, more, iss).await;
                assert_eq!(result.unwrap().access_token, "inert-access");
                assert_eq!(requests, 1);
            }
        }
    }

    #[test]
    fn granted_scopes_are_the_request_only_when_the_reply_leaves_them_out() {
        let registration = |scope: Option<&str>| Registration {
            issuer: discovery::Issuer {
                url: String::new(),
                always_named: false,
            },
            authorize_url: String::new(),
            token_url: String::new(),
            client_id: String::new(),
            redirect_uri: String::new(),
            client_auth: ClientAuth::Public,
            client_secret: None,
            address: String::new(),
            service_resource: None,
            scope: scope.map(str::to_owned),
        };
        let names = |names: &[&str]| Some(names.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let requested = registration(Some("write read write"));
        assert_eq!(
            requested.granted_scopes(&ReportedScope::Omitted),
            names(&["read", "write"])
        );
        let less = ReportedScope::Named(vec!["read".into()]);
        assert_eq!(requested.granted_scopes(&less), names(&["read"]));
        assert_eq!(
            requested.granted_scopes(&ReportedScope::Named(vec![])),
            names(&[])
        );
        assert_eq!(requested.granted_scopes(&ReportedScope::Unreadable), None);
        for nothing in [None, Some("")] {
            let registration = registration(nothing);
            assert_eq!(registration.granted_scopes(&ReportedScope::Omitted), None);
            assert_eq!(registration.granted_scopes(&less), names(&["read"]));
        }
    }
}
