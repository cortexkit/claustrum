//! OAuth for a person's Google Workspace MCP sign-in, using their Desktop client.

use std::collections::BTreeSet;

use serde::Deserialize;

pub use crate::google_login::{AUTHORIZE_URL, TOKEN_URL};
use crate::oauth::OAuthCredential;
use crate::oauth_login::{
    build_authorize_url, exchange_form_response, relative_expiry_ms, Callback, FormClientAuth,
    LoginError,
};
use crate::record::{RecordIdentity, VaultRecord};
use crate::refresh_adapters::HttpTransport;
use crate::secret::SecretString;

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
const MAX_SCOPES: usize = 64;
const SCOPE_NAME_MAX_BYTES: usize = 128;
const GOOGLE_SCOPE_PREFIX: &str = "https://www.googleapis.com/auth/";
const GOOGLE_EMAIL_SCOPE: &str = "https://www.googleapis.com/auth/userinfo.email";
const GOOGLE_PROFILE_SCOPE: &str = "https://www.googleapis.com/auth/userinfo.profile";

#[derive(Debug)]
pub enum WorkspaceError {
    ClientRequired,
    ScopeNotAllowed,
    ScopeNotGranted(Vec<String>),
    RefreshTokenMissing,
    IdentityMissing,
    Provider,
    CallbackInvalid,
}

impl WorkspaceError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ClientRequired => "invalid_params",
            Self::ScopeNotAllowed => "scope_not_allowed",
            Self::ScopeNotGranted(_) => "scope_not_granted",
            Self::RefreshTokenMissing => "refresh_token_missing",
            Self::IdentityMissing => "identity_missing",
            Self::Provider => "provider_error",
            Self::CallbackInvalid => "callback_invalid",
        }
    }
}

impl std::fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())?;
        match self {
            Self::ClientRequired => write!(f, ": give the Google Desktop client id and secret"),
            Self::ScopeNotAllowed => write!(f, ": expected at most {MAX_SCOPES} Google scopes"),
            Self::ScopeNotGranted(missing) => write!(f, ": {}", missing.join(", ")),
            Self::RefreshTokenMissing => write!(f, ": Google did not return a refresh token"),
            Self::IdentityMissing => write!(f, ": Google did not return a usable account identity"),
            Self::Provider => write!(f, ": Google sign-in could not complete"),
            Self::CallbackInvalid => write!(f, ": the authorization callback is no longer valid"),
        }
    }
}

impl std::error::Error for WorkspaceError {}

fn scope_allowed(scope: &str) -> bool {
    matches!(scope, "openid" | "email" | "profile")
        || scope.strip_prefix(GOOGLE_SCOPE_PREFIX).is_some_and(|name| {
            (1..=SCOPE_NAME_MAX_BYTES).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        })
}

fn equivalent_scope(scope: &str) -> &str {
    match scope {
        GOOGLE_EMAIL_SCOPE => "email",
        GOOGLE_PROFILE_SCOPE => "profile",
        _ => scope,
    }
}

/// Return the requested scopes not present in the grant, in sorted order.
pub fn missing_scopes(required: &[String], granted: &[String]) -> Vec<String> {
    let granted: BTreeSet<_> = granted.iter().map(|s| equivalent_scope(s)).collect();
    required
        .iter()
        .filter(|s| !granted.contains(equivalent_scope(s)))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// A Workspace grant is the only OAuth scope set projected by the inventory.
pub fn credential(record: &VaultRecord) -> Option<&OAuthCredential> {
    (record.refresh_adapter.as_deref() == Some(PROVIDER))
        .then_some(record.oauth.as_ref())
        .flatten()
}

pub fn granted_scopes(record: &VaultRecord) -> Option<Vec<String>> {
    let mut scopes = credential(record)?.scopes.clone();
    scopes.sort_unstable();
    scopes.dedup();
    Some(scopes)
}

pub fn requested_scopes(
    caller: &[String],
    previous: &[String],
) -> Result<Vec<String>, WorkspaceError> {
    let mut scopes = BTreeSet::from_iter(IDENTITY_SCOPES.iter().copied());
    for scope in caller.iter().chain(previous) {
        if !scope_allowed(scope) {
            return Err(WorkspaceError::ScopeNotAllowed);
        }
        scopes.insert(scope);
        if scopes.len() > MAX_SCOPES {
            return Err(WorkspaceError::ScopeNotAllowed);
        }
    }
    Ok(scopes.into_iter().map(str::to_owned).collect())
}

pub struct SignIn {
    client_id: String,
    client_secret: SecretString,
    scopes: Vec<String>,
    reconsent: bool,
}

impl SignIn {
    /// Omit the client to reuse the credentials sealed by an earlier sign-in.
    pub fn new(
        client: Option<(String, SecretString)>,
        caller_scopes: &[String],
        previous_scopes: Option<&[String]>,
        previous_client: Option<(String, SecretString)>,
    ) -> Result<Self, WorkspaceError> {
        let scopes = requested_scopes(caller_scopes, previous_scopes.unwrap_or_default())?;
        let (client_id, client_secret) = client
            .or(previous_client)
            .filter(|(id, secret)| !id.trim().is_empty() && !secret.expose().trim().is_empty())
            .ok_or(WorkspaceError::ClientRequired)?;
        Ok(Self {
            client_id,
            client_secret,
            scopes,
            reconsent: previous_scopes.is_some(),
        })
    }

    pub fn authorize_url(
        &self,
        endpoint: &str,
        redirect: &str,
        challenge: &str,
        state: &str,
    ) -> Result<String, LoginError> {
        let scopes: Vec<_> = self.scopes.iter().map(String::as_str).collect();
        build_authorize_url(
            endpoint,
            &self.client_id,
            redirect,
            &scopes,
            challenge,
            state,
            AUTH_PARAMS,
        )
        .map_err(|_| LoginError::Decode("invalid authorization endpoint".into()))
    }

    /// Finish the sign-in without writing anything. When re-consent omits a
    /// refresh token, the commit inherits it from the validated current record.
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange(
        self,
        http: &dyn HttpTransport,
        token_endpoint: &str,
        userinfo_endpoint: &str,
        redirect: &str,
        callback: &Callback,
        state: &str,
        verifier: &str,
        now_ms: i64,
    ) -> Result<VaultRecord, WorkspaceError> {
        let token: Token = exchange_form_response(
            http,
            token_endpoint,
            FormClientAuth::Public(&self.client_id),
            redirect,
            callback,
            state,
            verifier,
            &[("client_secret", self.client_secret.expose())],
        )
        .await
        .map_err(|error| match error {
            LoginError::Status(status, code)
                if code == "invalid_grant"
                    || (status == 400 && code == "provider rejected the exchange") =>
            {
                WorkspaceError::CallbackInvalid
            }
            LoginError::Unparseable | LoginError::StateMismatch => WorkspaceError::CallbackInvalid,
            _ => WorkspaceError::Provider,
        })?;
        let refresh_token = token.refresh_token.filter(|s| !s.trim().is_empty());
        if !self.reconsent && refresh_token.is_none() {
            return Err(WorkspaceError::RefreshTokenMissing);
        }
        let granted: Vec<String> = token
            .scope
            .as_deref()
            .unwrap_or_default()
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let missing = missing_scopes(&self.scopes, &granted);
        if !missing.is_empty() {
            return Err(WorkspaceError::ScopeNotGranted(missing));
        }
        if token.access_token.trim().is_empty() || granted.iter().any(|scope| !scope_allowed(scope))
        {
            return Err(WorkspaceError::Provider);
        }
        let authorization = format!("Bearer {}", token.access_token);
        let response = http
            .get(userinfo_endpoint, &[("Authorization", &authorization)])
            .await
            .map_err(|_| WorkspaceError::Provider)?;
        if response.status != 200 {
            return Err(WorkspaceError::Provider);
        }
        let identity: UserInfo =
            serde_json::from_slice(&response.body).map_err(|_| WorkspaceError::Provider)?;
        let account_id = identity
            .sub
            .filter(|s| !s.trim().is_empty())
            .ok_or(WorkspaceError::IdentityMissing)?;
        let email = identity
            .email
            .filter(|s| identity.email_verified && !s.trim().is_empty());
        let oauth = OAuthCredential {
            access_token: token.access_token.clone().into(),
            refresh_token: refresh_token.unwrap_or_default().into(),
            expires_at_ms: relative_expiry_ms(now_ms, token.expires_in),
            token_url: TOKEN_URL.into(),
            client_id: Some(self.client_id),
            client_secret: Some(self.client_secret),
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
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    refresh_token: Option<String>,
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
            requested_scopes(&scopes[..1], &scopes[1..]).unwrap().len(),
            64
        );
        scopes.push(format!("{GOOGLE_SCOPE_PREFIX}another"));
        assert!(matches!(
            requested_scopes(&scopes[..1], &scopes[1..]),
            Err(WorkspaceError::ScopeNotAllowed)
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
        let union = requested_scopes(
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
        assert!(missing_scopes(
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
            missing_scopes(&union, &["openid".into(), GOOGLE_EMAIL_SCOPE.into(), gmail]),
            [calendar]
        );
        assert!(missing_scopes(&[GOOGLE_EMAIL_SCOPE.into()], &["email".into()]).is_empty());
    }

    #[test]
    fn workspace_profile_scope_matches_the_returned_google_alias() {
        let short = ["profile".to_owned()];
        let canonical = ["https://www.googleapis.com/auth/userinfo.profile".to_owned()];
        assert!(missing_scopes(&short, &canonical).is_empty());
        assert!(missing_scopes(&canonical, &short).is_empty());
        assert_eq!(missing_scopes(&short, &[GOOGLE_EMAIL_SCOPE.into()]), short);
    }
}
