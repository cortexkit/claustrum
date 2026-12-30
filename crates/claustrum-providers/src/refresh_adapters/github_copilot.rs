//! GitHub Copilot's bearer exchange adapter.
//!
//! The device grant produces a durable GitHub OAuth token. Copilot consumers receive
//! a separate short-lived bearer minted by `copilot_internal/v2/token`; the durable
//! GitHub token therefore stays in the vault's refresh slot and is never rotated.

use async_trait::async_trait;
use serde::Deserialize;

use super::{HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens};
use crate::oauth::OAuthCredential;

pub mod usage;

/// GitHub's Copilot bearer exchange endpoint.
pub const TOKEN_URL: &str = "https://api.github.com/copilot_internal/v2/token";
/// The public GitHub device-flow client id used by Copilot clients.
pub const CLIENT_ID: &str = "Ov23li8tweQw6odWQebz";
/// GitHub device authorization endpoint.
pub const DEVICE_CODE_URL: &str = "https://github.com/login/device/code";
/// GitHub device token endpoint.
pub const DEVICE_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
/// The adapter name stored on Copilot records.
pub const ADAPTER_NAME: &str = "github-copilot";

const USER_AGENT: &str = "cortexkit-credentials";

fn authorization(cred: &OAuthCredential) -> String {
    format!("token {}", cred.refresh_token.expose())
}

#[derive(Debug, Deserialize)]
struct CopilotTokenResponse {
    token: String,
    expires_at: i64,
}

#[derive(Deserialize)]
struct Refusal {
    error_details: RefusalDetails,
}

#[derive(Deserialize)]
struct RefusalDetails {
    notification_id: String,
}

/// Read a 403. GitHub also answers 403 while it slows an account down, and then the
/// stored token still works. It only ends the login if the reply names a reason why this
/// account has no Copilot. The names come from GitHub's own client, where they
/// are listed as `TokenErrorNotificationId` (repository microsoft/vscode-copilot-chat).
fn forbidden(body: &[u8]) -> RefreshError {
    let reason = serde_json::from_slice::<Refusal>(body)
        .map(|refusal| refusal.error_details.notification_id)
        .unwrap_or_default();
    match reason.as_str() {
        "no_copilot_access" | "not_signed_up" | "subscription_ended" | "billing_locked" => {
            RefreshError::SubscriptionRequired
        }
        "enterprise_managed_user_account"
        | "feature_flag_blocked"
        | "spammy_user"
        | "trade_restricted" => {
            RefreshError::InvalidGrant("GitHub doesn't allow Copilot for this account".into())
        }
        _ => RefreshError::Status(403, "Copilot bearer exchange failed".into()),
    }
}

/// Refreshes a Copilot bearer from the durable GitHub OAuth token.
#[derive(Debug, Default)]
pub struct GithubCopilotAdapter;

impl GithubCopilotAdapter {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl RefreshAdapter for GithubCopilotAdapter {
    fn name(&self) -> &str {
        ADAPTER_NAME
    }

    async fn refresh(
        &self,
        cred: &OAuthCredential,
        http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        let authorization = authorization(cred);
        let response = http
            .get(
                TOKEN_URL,
                &[
                    ("Authorization", authorization.as_str()),
                    ("User-Agent", USER_AGENT),
                ],
            )
            .await?;
        match response.status {
            200 => {
                let parsed: CopilotTokenResponse = serde_json::from_slice(&response.body)
                    .map_err(|error| RefreshError::Decode(error.to_string()))?;
                Ok(RefreshedTokens {
                    access_token: parsed.token.into(),
                    refresh_token: cred.refresh_token.clone(),
                    expires_at_ms: Some(parsed.expires_at.saturating_mul(1000)),
                    github_app_permissions: None,
                    scope: Default::default(),
                })
            }
            401 if !response.is_html_page() => Err(RefreshError::InvalidGrant(
                "GitHub OAuth token was rejected by Copilot".into(),
            )),
            403 => Err(forbidden(&response.body)),
            status => Err(RefreshError::Status(
                status,
                "Copilot bearer exchange failed".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh_adapters::fixture::FixtureTransport;

    fn cred() -> OAuthCredential {
        OAuthCredential {
            access_token: "old-copilot-token".to_string().into(),
            refresh_token: "github-oauth-token".to_string().into(),
            expires_at_ms: Some(0),
            token_url: TOKEN_URL.into(),
            client_id: Some(CLIENT_ID.into()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec!["read:user".into()],
        }
    }

    #[tokio::test]
    async fn exchange_parses_token_and_absolute_expiry() {
        let http = FixtureTransport::ok(
            200,
            br#"{"token":"copilot-bearer","expires_at":1730000123}"#.to_vec(),
        );
        let tokens = GithubCopilotAdapter::new()
            .refresh(&cred(), &http)
            .await
            .unwrap();
        assert_eq!(tokens.access_token.expose(), "copilot-bearer");
        assert_eq!(tokens.refresh_token.expose(), "github-oauth-token");
        assert_eq!(tokens.expires_at_ms, Some(1_730_000_123_000));

        let requests = http.requests();
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].url, TOKEN_URL);
        assert!(requests[0]
            .headers
            .iter()
            .any(|(name, value)| name == "Authorization" && value == "token github-oauth-token"));
        assert!(requests[0]
            .headers
            .iter()
            .any(|(name, value)| name == "User-Agent" && value == "cortexkit-credentials"));
    }

    async fn refusal(status: u16, body: impl Into<Vec<u8>>) -> RefreshError {
        GithubCopilotAdapter::new()
            .refresh(&cred(), &FixtureTransport::ok(status, body))
            .await
            .unwrap_err()
    }

    #[tokio::test]
    async fn a_revoked_github_token_ends_the_login() {
        assert!(matches!(
            refusal(401, "unauthorized").await,
            RefreshError::InvalidGrant(_)
        ));
    }

    #[tokio::test]
    async fn a_403_ends_the_login_only_if_the_account_has_no_copilot() {
        let named = |reason: &str| {
            format!(
                r#"{{"can_signup_for_limited":false,"message":"no","error_details":{{"notification_id":"{reason}"}}}}"#
            )
        };
        for body in [
            r#"{"message":"API rate limit exceeded for user ID 1.","documentation_url":"https://docs.github.com/rest"}"#.to_owned(),
            r#"{"message":"You have exceeded a secondary rate limit."}"#.to_owned(),
            "forbidden".to_owned(),
            String::new(),
            named("something_new"),
        ] {
            assert!(
                matches!(refusal(403, body.as_str()).await, RefreshError::Status(403, _)),
                "{body}"
            );
        }
        for reason in [
            "no_copilot_access",
            "not_signed_up",
            "subscription_ended",
            "billing_locked",
        ] {
            assert!(matches!(
                refusal(403, named(reason)).await,
                RefreshError::SubscriptionRequired
            ));
        }
        for reason in [
            "enterprise_managed_user_account",
            "feature_flag_blocked",
            "spammy_user",
            "trade_restricted",
        ] {
            assert!(matches!(
                refusal(403, named(reason)).await,
                RefreshError::InvalidGrant(_)
            ));
        }
    }
}
