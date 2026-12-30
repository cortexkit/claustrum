//! Slack user OAuth for an internal app with Slack MCP Server enabled.

use serde::Deserialize;

use crate::oauth::OAuthCredential;
use crate::oauth_login::{
    basic_client_auth, build_authorize_url, exchange_form_response, relative_expiry_ms, Callback,
    FormClientAuth, LoginError,
};
use crate::own_client::{Error, Provider, SignIn};
use crate::record::{RecordIdentity, VaultRecord};
use crate::refresh_adapters::{
    form_urlencode, HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens,
};
use crate::secret::SecretString;

pub const PROVIDER: &str = "slack";
pub const DEFAULT_ID: &str = "oauth:slack";
pub const AUTHORIZE_URL: &str = "https://slack.com/oauth/v2_user/authorize";
pub const TOKEN_URL: &str = "https://slack.com/api/oauth.v2.user.access";
pub const REDIRECT_URI: &str = "http://127.0.0.1:0/oauth2callback";

pub(crate) fn authorize_url(
    sign_in: &SignIn,
    endpoint: &str,
    redirect: &str,
    challenge: &str,
    state: &str,
) -> Result<String, url::ParseError> {
    let user_scope = sign_in.scopes.join(",");
    let params = [("user_scope", user_scope.as_str())];
    let extra = if user_scope.is_empty() {
        &[][..]
    } else {
        &params[..]
    };
    build_authorize_url(
        endpoint,
        &sign_in.client_id,
        redirect,
        &[],
        challenge,
        state,
        extra,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn exchange(
    sign_in: SignIn,
    http: &dyn HttpTransport,
    token_endpoint: &str,
    redirect: &str,
    callback: &Callback,
    state: &str,
    verifier: &str,
    now_ms: i64,
) -> Result<VaultRecord, Error> {
    let auth = basic_client_auth(&sign_in.client_id, &sign_in.client_secret);
    let token: Token = exchange_form_response(
        http,
        token_endpoint,
        FormClientAuth::Basic(auth.expose()),
        redirect,
        callback,
        state,
        verifier,
        &[],
        &[],
    )
    .await
    .map_err(|error| match error {
        LoginError::Unparseable | LoginError::StateMismatch => Error::CallbackInvalid,
        _ => Error::Provider,
    })?;
    if !token.ok {
        return Err(match token.error.as_deref() {
            Some("invalid_code" | "invalid_grant") => Error::CallbackInvalid,
            _ => Error::Provider,
        });
    }
    let mut granted: Vec<_> = token
        .scope
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|scope| !scope.is_empty())
        .map(str::to_owned)
        .collect();
    granted.sort_unstable();
    granted.dedup();
    let missing = Provider::Slack.missing_scopes(&sign_in.scopes, &granted);
    if !missing.is_empty() {
        return Err(Error::ScopeNotGranted(missing));
    }
    if granted
        .iter()
        .any(|scope| !Provider::Slack.scope_allowed(scope))
    {
        return Err(Error::Provider);
    }
    let team = token.team.ok_or(Error::IdentityMissing)?;
    let team_id = identity_part(team.id)?;
    let user_id = identity_part(token.user_id)?;
    let account_id = if let Some(enterprise) = token.enterprise {
        format!("{}:{team_id}:{user_id}", identity_part(enterprise.id)?)
    } else {
        format!("{team_id}:{user_id}")
    };
    let access_token = nonempty(token.access_token).ok_or(Error::Provider)?;
    let oauth = OAuthCredential {
        access_token: access_token.clone().into(),
        refresh_token: nonempty(token.refresh_token).unwrap_or_default().into(),
        expires_at_ms: relative_expiry_ms(now_ms, token.expires_in),
        token_url: TOKEN_URL.into(),
        client_id: Some(sign_in.client_id),
        client_secret: Some(sign_in.client_secret),
        mcp_token_auth: None,
        service_resource: None,
        scopes: granted,
    };
    Ok(
        VaultRecord::new_oauth("login", PROVIDER, oauth, access_token.into_bytes()).with_identity(
            RecordIdentity {
                account_id: Some(account_id),
                org_name: team.name,
                ..Default::default()
            },
        ),
    )
}

fn nonempty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

fn identity_part(value: Option<String>) -> Result<String, Error> {
    nonempty(value)
        .filter(|id| !id.contains(':'))
        .ok_or(Error::IdentityMissing)
}

#[derive(Deserialize)]
struct Token {
    ok: bool,
    error: Option<String>,
    access_token: Option<String>,
    refresh_token: Option<String>,
    #[serde(default, deserialize_with = "crate::oauth_login::read_expires_in")]
    expires_in: Option<i64>,
    scope: Option<String>,
    user_id: Option<String>,
    team: Option<Organization>,
    enterprise: Option<Organization>,
}

#[derive(Deserialize)]
struct Organization {
    id: Option<String>,
    name: Option<String>,
}

pub struct SlackAdapter;

#[async_trait::async_trait]
impl RefreshAdapter for SlackAdapter {
    fn name(&self) -> &str {
        PROVIDER
    }

    fn can_refresh_credential(&self, cred: &OAuthCredential) -> bool {
        !cred.refresh_token.expose().trim().is_empty()
    }

    async fn refresh(
        &self,
        cred: &OAuthCredential,
        http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        if !self.can_refresh_credential(cred) {
            return Err(RefreshError::InvalidGrant(
                "Slack token rotation is not configured".into(),
            ));
        }
        let client_id = cred.client_id.as_deref().filter(|id| !id.trim().is_empty());
        let client_secret = cred
            .client_secret
            .as_ref()
            .filter(|secret| !secret.expose().trim().is_empty());
        let (client_id, client_secret): (&str, &SecretString) =
            client_id.zip(client_secret).ok_or_else(|| {
                RefreshError::InvalidGrant("Slack OAuth client requires operator repair".into())
            })?;
        let auth = basic_client_auth(client_id, client_secret);
        let body = form_urlencode(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", cred.refresh_token.expose()),
        ]);
        let reply = http
            .post(
                TOKEN_URL,
                &[("Authorization", auth.expose())],
                "application/x-www-form-urlencoded",
                body.into_bytes(),
            )
            .await
            .map_err(|_| {
                RefreshError::Transport("Slack token endpoint could not be reached".into())
            })?;
        if reply.status != 200 {
            return Err(RefreshError::Status(
                reply.status,
                "Slack token endpoint rejected refresh".into(),
            ));
        }
        let bad_reply =
            || RefreshError::Decode("Slack token endpoint returned invalid token data".into());
        let token: Token = serde_json::from_slice(&reply.body).map_err(|_| bad_reply())?;
        if !token.ok {
            return Err(match token.error.as_deref() {
                Some(
                    "invalid_refresh_token" | "token_revoked" | "invalid_grant" | "token_expired",
                ) => RefreshError::InvalidGrant(
                    "Slack refresh token requires operator repair".into(),
                ),
                _ => RefreshError::Status(
                    reply.status,
                    "Slack token endpoint rejected refresh".into(),
                ),
            });
        }
        Ok(RefreshedTokens {
            access_token: nonempty(token.access_token).ok_or_else(bad_reply)?.into(),
            refresh_token: nonempty(token.refresh_token)
                .map(Into::into)
                .unwrap_or_else(|| cred.refresh_token.clone()),
            expires_at_ms: relative_expiry_ms(
                chrono::Utc::now().timestamp_millis(),
                token.expires_in,
            ),
            github_app_permissions: None,
            scope: Default::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh_adapters::{fixture::FixtureTransport, HttpResponse};

    /// A person signs in for `search:read` and Slack answers that it granted `scope`.
    async fn sign_in_granted(scope: &str) -> Result<VaultRecord, Error> {
        let http = FixtureTransport::new(vec![Ok(HttpResponse {
            status: 200,
            body: serde_json::json!({
                "ok": true, "access_token": "inert-access", "scope": scope,
                "user_id": "UFIXTURE", "team": {"id": "TFIXTURE", "name": "Example"},
            })
            .to_string()
            .into_bytes(),
        })]);
        let callback = Callback {
            code: "code".into(),
            state: "state".into(),
            iss: None,
        };
        SignIn::new(
            Provider::Slack,
            Some(("client".to_owned(), "secret".to_owned().into())),
            &["search:read".to_owned()],
            None,
            None,
        )
        .unwrap()
        .exchange(
            &http,
            TOKEN_URL,
            "https://unused.test/userinfo",
            REDIRECT_URI,
            &callback,
            "state",
            "verifier",
            0,
        )
        .await
    }

    /// The granted scopes are stored and asked for again at the next sign-in, so one that a
    /// sign-in may not ask for ends this one without a record.
    #[tokio::test]
    async fn slack_sign_in_refuses_a_granted_scope_that_it_could_not_have_asked_for() {
        let too_long = "s".repeat(129);
        for extra in ["Admin", "chat write", "files*", too_long.as_str()] {
            let refused = sign_in_granted(&format!("search:read,{extra}")).await;
            assert!(matches!(refused, Err(Error::Provider)), "{extra}");
        }
        // Without the extra scope the same reply signs the person in.
        let record = sign_in_granted("search:read").await.unwrap();
        assert_eq!(record.oauth.unwrap().scopes, ["search:read"]);
    }
}
