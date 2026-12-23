//! OAuth for a person's Google Workspace MCP sign-in, using their Desktop client.

use serde::Deserialize;

pub use crate::google_login::{AUTHORIZE_URL, TOKEN_URL};
use crate::oauth::OAuthCredential;
use crate::oauth_login::{
    build_authorize_url, exchange_form_response, relative_expiry_ms, Callback, FormClientAuth,
    LoginError,
};
use crate::own_client::{scope_name_allowed, Error, Provider, SignIn};
use crate::record::{RecordIdentity, VaultRecord};
use crate::refresh_adapters::HttpTransport;

pub const PROVIDER: &str = "google-workspace";
pub const DEFAULT_ID: &str = "oauth:google-workspace";
pub const REDIRECT_URI: &str = "http://127.0.0.1:0/oauth2callback";
pub const USERINFO_URL: &str = "https://openidconnect.googleapis.com/v1/userinfo";
pub const AUTH_PARAMS: &[(&str, &str)] = &[
    ("access_type", "offline"),
    ("prompt", "consent"),
    ("include_granted_scopes", "true"),
];
pub const IDENTITY_SCOPES: &[&str] = &["openid", "email"];
const GOOGLE_SCOPE_PREFIX: &str = "https://www.googleapis.com/auth/";
const GOOGLE_EMAIL_SCOPE: &str = "https://www.googleapis.com/auth/userinfo.email";
const GOOGLE_PROFILE_SCOPE: &str = "https://www.googleapis.com/auth/userinfo.profile";

pub(crate) fn scope_allowed(scope: &str) -> bool {
    matches!(scope, "openid" | "email" | "profile")
        || scope
            .strip_prefix(GOOGLE_SCOPE_PREFIX)
            .is_some_and(|name| scope_name_allowed(name, b"._-"))
}

pub(crate) fn equivalent_scope(scope: &str) -> &str {
    match scope {
        GOOGLE_EMAIL_SCOPE => "email",
        GOOGLE_PROFILE_SCOPE => "profile",
        _ => scope,
    }
}

pub(crate) fn authorize_url(
    sign_in: &SignIn,
    endpoint: &str,
    redirect: &str,
    challenge: &str,
    state: &str,
) -> Result<String, url::ParseError> {
    let scopes: Vec<_> = sign_in.scopes.iter().map(String::as_str).collect();
    build_authorize_url(
        endpoint,
        &sign_in.client_id,
        redirect,
        &scopes,
        challenge,
        state,
        AUTH_PARAMS,
    )
}

/// Finish the sign-in without writing anything. When re-consent omits a
/// refresh token, the commit inherits it from the validated current record.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn exchange(
    sign_in: SignIn,
    http: &dyn HttpTransport,
    token_endpoint: &str,
    userinfo_endpoint: &str,
    redirect: &str,
    callback: &Callback,
    state: &str,
    verifier: &str,
    now_ms: i64,
) -> Result<VaultRecord, Error> {
    let token: Token = exchange_form_response(
        http,
        token_endpoint,
        FormClientAuth::Public(&sign_in.client_id),
        redirect,
        callback,
        state,
        verifier,
        &[("client_secret", sign_in.client_secret.expose())],
    )
    .await
    .map_err(|error| match error {
        LoginError::Status(status, code)
            if code == "invalid_grant"
                || (status == 400 && code == "provider rejected the exchange") =>
        {
            Error::CallbackInvalid
        }
        LoginError::Unparseable | LoginError::StateMismatch => Error::CallbackInvalid,
        _ => Error::Provider,
    })?;
    let refresh_token = token.refresh_token.filter(|s| !s.trim().is_empty());
    if !sign_in.reconsent && refresh_token.is_none() {
        return Err(Error::RefreshTokenMissing);
    }
    let mut granted: Vec<String> = token
        .scope
        .as_deref()
        .unwrap_or_default()
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect();
    granted.sort_unstable();
    granted.dedup();
    let missing = Provider::Workspace.missing_scopes(&sign_in.scopes, &granted);
    if !missing.is_empty() {
        return Err(Error::ScopeNotGranted(missing));
    }
    if token.access_token.trim().is_empty() || granted.iter().any(|scope| !scope_allowed(scope)) {
        return Err(Error::Provider);
    }
    let authorization = format!("Bearer {}", token.access_token);
    let response = http
        .get(userinfo_endpoint, &[("Authorization", &authorization)])
        .await
        .map_err(|_| Error::Provider)?;
    if response.status != 200 {
        return Err(Error::Provider);
    }
    let identity: UserInfo = serde_json::from_slice(&response.body).map_err(|_| Error::Provider)?;
    let account_id = identity
        .sub
        .filter(|s| !s.trim().is_empty())
        .ok_or(Error::IdentityMissing)?;
    let email = identity
        .email
        .filter(|s| identity.email_verified && !s.trim().is_empty());
    let oauth = OAuthCredential {
        access_token: token.access_token.clone().into(),
        refresh_token: refresh_token.unwrap_or_default().into(),
        expires_at_ms: relative_expiry_ms(now_ms, token.expires_in),
        token_url: TOKEN_URL.into(),
        client_id: Some(sign_in.client_id),
        client_secret: Some(sign_in.client_secret),
        scopes: granted,
    };
    Ok(
        VaultRecord::new_oauth("login", PROVIDER, oauth, token.access_token.into_bytes())
            .with_identity(RecordIdentity {
                account_id: Some(account_id),
                email,
                ..Default::default()
            }),
    )
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    refresh_token: Option<String>,
    #[serde(default, deserialize_with = "crate::oauth_login::read_expires_in")]
    expires_in: Option<i64>,
    scope: Option<String>,
}

#[derive(Deserialize)]
struct UserInfo {
    sub: Option<String>,
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn workspace_host_catalog_pins_only_generally_available_mcp_hosts() {
        let expected = BTreeSet::from([
            "gmailmcp.googleapis.com",
            "drivemcp.googleapis.com",
            "docsmcp.googleapis.com",
            "sheetsmcp.googleapis.com",
            "slidesmcp.googleapis.com",
            "calendarmcp.googleapis.com",
            "chatmcp.googleapis.com",
            "tasksmcp.googleapis.com",
            "people.googleapis.com",
        ]);
        let actual = crate::catalog::login_hosts(DEFAULT_ID, PROVIDER).unwrap();
        assert_eq!(actual.len(), 9);
        assert_eq!(actual.iter().copied().collect::<BTreeSet<_>>(), expected,);
    }

    #[test]
    fn workspace_scope_count_includes_identity_and_previous_grants() {
        let mut scopes: Vec<_> = (0..62)
            .map(|i| format!("{GOOGLE_SCOPE_PREFIX}scope-{i}"))
            .collect();
        assert_eq!(
            Provider::Workspace
                .requested_scopes(&scopes[..1], &scopes[1..])
                .unwrap()
                .len(),
            64
        );
        scopes.push(format!("{GOOGLE_SCOPE_PREFIX}another"));
        assert!(matches!(
            Provider::Workspace.requested_scopes(&scopes[..1], &scopes[1..]),
            Err(Error::ScopeNotAllowed)
        ));
    }

    #[test]
    fn workspace_scope_name_boundaries_and_allowed_vocabulary() {
        assert!(scope_allowed(&format!(
            "{GOOGLE_SCOPE_PREFIX}{}",
            "a".repeat(128)
        )));
        assert!(!scope_allowed(&format!(
            "{GOOGLE_SCOPE_PREFIX}{}",
            "a".repeat(129)
        )));
        for invalid in [
            "",
            "email profile",
            "Email",
            GOOGLE_SCOPE_PREFIX,
            "https://www.googleapis.com/auth/has/slash",
            "https://www.googleapis.com/auth/%61",
            "https://example.test/auth/calendar",
            "https://www.googleapis.com/auth/no?query",
        ] {
            assert!(!scope_allowed(invalid), "must reject {invalid}");
        }
        assert!(scope_allowed("profile"));
        assert!(scope_allowed("https://www.googleapis.com/auth/a0._-"));
    }

    #[test]
    fn workspace_scope_union_and_google_email_alias_compare_as_sets() {
        let gmail = "https://www.googleapis.com/auth/gmail.send".to_owned();
        let calendar = "https://www.googleapis.com/auth/calendar.events".to_owned();
        let union = Provider::Workspace
            .requested_scopes(
                &[calendar.clone(), gmail.clone()],
                &[gmail.clone(), "openid".into()],
            )
            .unwrap();
        assert_eq!(
            union,
            [
                "email".to_owned(),
                calendar.clone(),
                gmail.clone(),
                "openid".to_owned()
            ]
        );
        assert!(Provider::Workspace
            .missing_scopes(
                &union,
                &[
                    "openid".into(),
                    GOOGLE_EMAIL_SCOPE.into(),
                    gmail.clone(),
                    calendar.clone()
                ]
            )
            .is_empty());
        assert_eq!(
            Provider::Workspace
                .missing_scopes(&union, &["openid".into(), GOOGLE_EMAIL_SCOPE.into(), gmail]),
            [calendar]
        );
        assert!(Provider::Workspace
            .missing_scopes(&[GOOGLE_EMAIL_SCOPE.into()], &["email".into()])
            .is_empty());
    }

    #[test]
    fn workspace_profile_scope_matches_the_returned_google_alias() {
        let short = ["profile".to_owned()];
        let canonical = ["https://www.googleapis.com/auth/userinfo.profile".to_owned()];
        assert!(Provider::Workspace
            .missing_scopes(&short, &canonical)
            .is_empty());
        assert!(Provider::Workspace
            .missing_scopes(&canonical, &short)
            .is_empty());
        assert_eq!(
            Provider::Workspace.missing_scopes(&short, &[GOOGLE_EMAIL_SCOPE.into()]),
            short
        );
    }
}
