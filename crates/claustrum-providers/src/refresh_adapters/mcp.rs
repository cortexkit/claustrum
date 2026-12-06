//! OAuth for hosted MCP servers with authorization-server metadata and public clients.

use async_trait::async_trait;
use serde::{Deserialize, Deserializer};

use super::{form_urlencode, HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens};
use crate::oauth::OAuthCredential;
use crate::oauth_login::{login_id_is_valid, relative_expiry_ms, LoginError};
use crate::secret::SecretString;

pub const ADAPTER_NAME: &str = "hosted-mcp";
pub const LOOPBACK_REDIRECT: &str = "http://127.0.0.1:0/callback";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub default_id: &'static str,
    pub issuer: &'static str,
    pub host: &'static str,
    pub metadata_url: &'static str,
    pub resource: &'static str,
    pub scopes: &'static [&'static str],
}

pub const NOTION: Profile = Profile {
    default_id: "oauth:notion",
    issuer: "https://mcp.notion.com",
    host: "mcp.notion.com",
    metadata_url: "https://mcp.notion.com/.well-known/oauth-authorization-server",
    resource: "https://mcp.notion.com/mcp",
    scopes: &["default"],
};

pub const LINEAR: Profile = Profile {
    default_id: "oauth:linear",
    issuer: "https://mcp.linear.app",
    host: "mcp.linear.app",
    metadata_url: "https://mcp.linear.app/.well-known/oauth-authorization-server",
    resource: "https://mcp.linear.app/mcp",
    scopes: &["read", "write"],
};

impl Profile {
    fn admits_endpoint(self, endpoint: &str) -> bool {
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
}

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: String,
    code_challenge_methods_supported: Vec<String>,
}

#[derive(Deserialize)]
struct RegistrationReply {
    client_id: String,
    token_endpoint_auth_method: Option<String>,
}

pub struct Registration {
    pub authorize_url: String,
    pub token_url: String,
    pub client_id: String,
    pub redirect_uri: String,
}

/// Discover and pin all endpoints before registering a public client for this login.
pub async fn register(
    profile: Profile,
    redirect_uri: String,
    http: &dyn HttpTransport,
) -> Result<Registration, LoginError> {
    let response = http
        .get(profile.metadata_url, &[("Accept", "application/json")])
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
    if ![
        &metadata.authorization_endpoint,
        &metadata.token_endpoint,
        &metadata.registration_endpoint,
    ]
    .into_iter()
    .all(|url| profile.admits_endpoint(url))
    {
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

    let response = http
        .post(
            &metadata.registration_endpoint,
            &[("Accept", "application/json")],
            "application/json",
            serde_json::json!({
                "client_name": "CortexKit",
                "redirect_uris": [redirect_uri],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "scope": profile.scopes.join(" "),
            })
            .to_string()
            .into_bytes(),
        )
        .await
        .map_err(|_| LoginError::Transport("MCP client registration failed".into()))?;
    if !matches!(response.status, 200 | 201) {
        return Err(LoginError::Status(
            response.status,
            "MCP client registration rejected".into(),
        ));
    }
    let registration: RegistrationReply = serde_json::from_slice(&response.body)
        .map_err(|_| LoginError::Decode("invalid MCP client registration".into()))?;
    if registration.client_id.trim().is_empty()
        || registration
            .token_endpoint_auth_method
            .as_deref()
            .is_some_and(|method| method != "none")
    {
        return Err(LoginError::Decode(
            "MCP server did not register a public client".into(),
        ));
    }
    Ok(Registration {
        authorize_url: metadata.authorization_endpoint,
        token_url: metadata.token_endpoint,
        client_id: registration.client_id,
        redirect_uri,
    })
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: SecretString,
    #[serde(default, deserialize_with = "deserialize_present_refresh_token")]
    refresh_token: Option<SecretString>,
    expires_in: Option<i64>,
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
        if !profile.admits_endpoint(&cred.token_url) {
            return Err(RefreshError::InvalidGrant(
                "unapproved MCP token endpoint".into(),
            ));
        }
        let client_id = cred
            .client_id
            .as_deref()
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| RefreshError::InvalidGrant("MCP client registration missing".into()))?;
        let body = form_urlencode(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", cred.refresh_token.expose()),
            ("client_id", client_id),
            ("resource", profile.resource),
        ]);
        let response = http
            .post(
                &cred.token_url,
                &[("Accept", "application/json")],
                "application/x-www-form-urlencoded",
                body.into_bytes(),
            )
            .await
            .map_err(|_| RefreshError::Transport("MCP token endpoint request failed".into()))?;
        if response.status != 200 {
            if (400..500).contains(&response.status)
                && serde_json::from_slice::<ErrorReply>(&response.body)
                    .is_ok_and(|reply| reply.error == "invalid_grant")
            {
                return Err(RefreshError::InvalidGrant(
                    "MCP refresh token rejected".into(),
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
        })
    }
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
        let profile = [NOTION, LINEAR]
            .into_iter()
            .find(|profile| profile.admits_endpoint(&cred.token_url))
            .ok_or_else(|| RefreshError::InvalidGrant("unapproved MCP token endpoint".into()))?;
        Self::exchange(profile, cred, http).await
    }

    async fn refresh_for_record(
        &self,
        record_id: &str,
        cred: &OAuthCredential,
        http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        let profile = [NOTION, LINEAR]
            .into_iter()
            .find(|profile| login_id_is_valid(profile.default_id, record_id))
            .ok_or_else(|| RefreshError::InvalidGrant("unrecognized MCP login profile".into()))?;
        Self::exchange(profile, cred, http).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh_adapters::{fixture::FixtureTransport, HttpResponse};
    use serde_json::{json, Value};

    #[tokio::test]
    async fn hosted_mcp_refresh_rejects_missing_or_empty_access_and_non_string_refresh() {
        let cred = OAuthCredential {
            access_token: "inert-access".to_owned().into(),
            refresh_token: "inert-refresh".to_owned().into(),
            expires_at_ms: None,
            token_url: "https://mcp.notion.com/token".into(),
            client_id: Some("public-test-client".into()),
            client_secret: None,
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
}
