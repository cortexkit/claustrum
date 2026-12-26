//! Browser OAuth profiles that use the operator's own client credentials.

use std::collections::BTreeSet;

use crate::granted_scopes;
use crate::oauth::OAuthCredential;
use crate::oauth_login::{Callback, LoginError};
use crate::record::VaultRecord;
use crate::refresh_adapters::HttpTransport;
use crate::secret::SecretString;
use crate::{google_workspace as workspace, slack};

const MAX_SCOPES: usize = 64;
const SCOPE_NAME_MAX_BYTES: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Workspace,
    Slack,
}

impl Provider {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            workspace::PROVIDER => Some(Self::Workspace),
            slack::PROVIDER => Some(Self::Slack),
            _ => None,
        }
    }

    pub fn for_record(record: &VaultRecord) -> Option<Self> {
        Self::parse(record.refresh_adapter.as_deref()?)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Workspace => workspace::PROVIDER,
            Self::Slack => slack::PROVIDER,
        }
    }

    pub fn credential(self, record: &VaultRecord) -> Option<&OAuthCredential> {
        (Self::for_record(record) == Some(self))
            .then_some(record.oauth.as_ref())
            .flatten()
    }

    pub fn identity_scopes(self) -> &'static [&'static str] {
        match self {
            Self::Workspace => workspace::IDENTITY_SCOPES,
            Self::Slack => &[],
        }
    }

    pub fn requested_scopes(
        self,
        caller: &[String],
        previous: &[String],
    ) -> Result<Vec<String>, Error> {
        let mut scopes = BTreeSet::from_iter(self.identity_scopes().iter().copied());
        // Google grants `email` under another name. Both names can be here when a saved login
        // is signed in again, but they are one permission and take one place in the limit.
        let mut permissions: BTreeSet<_> = scopes
            .iter()
            .map(|&scope| self.equivalent_scope(scope))
            .collect();
        for scope in caller.iter().chain(previous) {
            if !self.scope_allowed(scope) {
                return Err(Error::ScopeNotAllowed);
            }
            scopes.insert(scope);
            permissions.insert(self.equivalent_scope(scope));
            if permissions.len() > MAX_SCOPES {
                return Err(Error::ScopeNotAllowed);
            }
        }
        Ok(scopes.into_iter().map(str::to_owned).collect())
    }

    pub fn missing_scopes(self, required: &[String], granted: &[String]) -> Vec<String> {
        granted_scopes::missing(required, granted, |scope| self.equivalent_scope(scope))
    }

    fn equivalent_scope(self, scope: &str) -> &str {
        match self {
            Self::Workspace => workspace::equivalent_scope(scope),
            Self::Slack => scope,
        }
    }

    pub(crate) fn scope_allowed(self, scope: &str) -> bool {
        match self {
            Self::Workspace => workspace::scope_allowed(scope),
            Self::Slack => scope_name_allowed(scope, b".:_-"),
        }
    }
}

pub(crate) fn scope_name_allowed(name: &str, punctuation: &[u8]) -> bool {
    (1..=SCOPE_NAME_MAX_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || punctuation.contains(&b))
}

pub fn granted_scopes(record: &VaultRecord) -> Option<Vec<String>> {
    let mut scopes = Provider::for_record(record)?
        .credential(record)?
        .scopes
        .clone();
    scopes.sort_unstable();
    scopes.dedup();
    Some(scopes)
}

#[derive(Debug)]
pub enum Error {
    ClientRequired,
    ScopeNotAllowed,
    ScopeNotGranted(Vec<String>),
    RefreshTokenMissing,
    IdentityMissing,
    Provider,
    CallbackInvalid,
}

impl Error {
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

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())?;
        match self {
            Self::ClientRequired => write!(f, ": give your OAuth app's client id and secret"),
            Self::ScopeNotAllowed => write!(f, ": expected at most {MAX_SCOPES} valid scopes"),
            Self::ScopeNotGranted(missing) => write!(f, ": {}", missing.join(", ")),
            Self::RefreshTokenMissing => write!(f, ": the provider did not return a refresh token"),
            Self::IdentityMissing => {
                write!(f, ": the provider did not return a usable account identity")
            }
            Self::Provider => write!(f, ": sign-in could not complete"),
            Self::CallbackInvalid => write!(f, ": the authorization callback is no longer valid"),
        }
    }
}

impl std::error::Error for Error {}

pub struct SignIn {
    provider: Provider,
    pub(crate) client_id: String,
    pub(crate) client_secret: SecretString,
    pub(crate) scopes: Vec<String>,
    pub(crate) reconsent: bool,
}

impl SignIn {
    /// Omit the client to reuse the credentials sealed by an earlier sign-in.
    pub fn new(
        provider: Provider,
        client: Option<(String, SecretString)>,
        caller_scopes: &[String],
        previous_scopes: Option<&[String]>,
        previous_client: Option<(String, SecretString)>,
    ) -> Result<Self, Error> {
        let scopes =
            provider.requested_scopes(caller_scopes, previous_scopes.unwrap_or_default())?;
        let (client_id, client_secret) = client
            .or(previous_client)
            .filter(|(id, secret)| !id.trim().is_empty() && !secret.expose().trim().is_empty())
            .ok_or(Error::ClientRequired)?;
        Ok(Self {
            provider,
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
        match self.provider {
            Provider::Workspace => {
                workspace::authorize_url(self, endpoint, redirect, challenge, state)
            }
            Provider::Slack => slack::authorize_url(self, endpoint, redirect, challenge, state),
        }
        .map_err(|_| LoginError::Decode("invalid authorization endpoint".into()))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn exchange(
        self,
        http: &dyn HttpTransport,
        token_endpoint: &str,
        workspace_userinfo: &str,
        redirect: &str,
        callback: &Callback,
        state: &str,
        verifier: &str,
        now_ms: i64,
    ) -> Result<VaultRecord, Error> {
        match self.provider {
            Provider::Workspace => {
                workspace::exchange(
                    self,
                    http,
                    token_endpoint,
                    workspace_userinfo,
                    redirect,
                    callback,
                    state,
                    verifier,
                    now_ms,
                )
                .await
            }
            Provider::Slack => {
                slack::exchange(
                    self,
                    http,
                    token_endpoint,
                    redirect,
                    callback,
                    state,
                    verifier,
                    now_ms,
                )
                .await
            }
        }
    }
}
