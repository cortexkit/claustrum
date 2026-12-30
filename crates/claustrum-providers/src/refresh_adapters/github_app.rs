//! GitHub App installation-token refresh adapter.
//!
//! The vault keeps the App's PKCS#8 private key in `OAuthCredential::refresh_token`.
//! Each refresh signs a short-lived App JWT, discovers the current installation lazily,
//! and exchanges that assertion for the installation token a consumer may use. The PEM
//! is never copied into an HTTP request or returned as the credential payload.

use std::collections::{BTreeMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use ring::{rand::SystemRandom, signature};
use serde::{Deserialize, Serialize};

use super::{HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens, ValidityOutcome};
use crate::oauth::OAuthCredential;
use crate::secret::SecretString;

/// GitHub REST API endpoint used to discover an App's current installations.
pub const INSTALLATIONS_URL: &str = "https://api.github.com/app/installations";
/// Prefix of the endpoint that exchanges an App JWT for an installation token.
pub const ACCESS_TOKENS_URL_PREFIX: &str = "https://api.github.com/app/installations/";
/// The adapter name stored on GitHub App records.
pub const ADAPTER_NAME: &str = "github_app";

const GITHUB_ACCEPT: &str = "application/vnd.github+json";
const GITHUB_API_VERSION: &str = "2022-11-28";
/// Sent on every GitHub call because the REST API REFUSES a request without one, with
/// `403 "Request forbidden by administrative rules..."` -- a status indistinguishable
/// from a permission refusal, which is how it cost a sibling module hours on
/// 2026-08-17. `reqwest` sends none unless configured.
///
/// Enforcement VARIES BY ENDPOINT on this vendor (GitHub's MCP surface does not require
/// it), so "our calls work today" is not evidence that a new endpoint will accept them.
/// The test asserts it on the captured request rather than reading this constant.
///
/// Value is a plain module identifier: GitHub asks for a name it can contact an operator
/// about, and any non-empty string satisfies the check. Safe to rename -- unlike the
/// keychain-service and AAD domain strings, nothing is derived from it.
const USER_AGENT: &str = "claustrum";
const JWT_BACKDATE_SECS: i64 = 60;
const JWT_LIFETIME_SECS: i64 = 9 * 60;
/// An installation with more repositories is refused as a whole. A list of an App's
/// repositories can't be longer than this either.
pub const MAX_INSTALLATION_REPOSITORIES: usize = 1_000;
const MAX_REPOSITORY_PAGES: usize = 10;
const MAX_INSTALLATION_REPOSITORIES_PER_PAGE: usize = 100;

#[derive(Serialize)]
struct AppJwtClaims<'a> {
    iss: &'a str,
    iat: i64,
    exp: i64,
}

#[derive(Deserialize)]
struct Installation {
    id: u64,
    client_id: String,
    app_slug: Option<String>,
    app_id: Option<serde_json::Value>,
    account: Option<serde_json::Value>,
    permissions: Option<serde_json::Value>,
    suspended_at: Option<String>,
    repository_selection: Option<String>,
}

/// The matched App's public identity, distinct from its installation ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GithubAppIdentity {
    pub app_id: String,
    pub slug: String,
}

impl Installation {
    fn app_identity(&self) -> Option<GithubAppIdentity> {
        // Malformed identity metadata should not prevent use of a valid token.
        let id = self.app_id.as_ref()?.as_u64().filter(|id| *id > 0)?;
        Some(GithubAppIdentity {
            app_id: id.to_string(),
            slug: self.app_slug.clone()?,
        })
    }

    /// The installation's GitHub permissions, or `None` if GitHub gave a shape or a level
    /// that this version doesn't know.
    fn known_permissions(&self) -> Option<BTreeMap<String, String>> {
        canonical_permissions(self.permissions.as_ref()).filter(|permissions| {
            permissions
                .values()
                .all(|level| matches!(level.as_str(), "read" | "write" | "admin"))
        })
    }
}

enum InstallationDiscovery {
    Found {
        installation: Installation,
        slug: String,
    },
    Check(GithubAppCheck),
}

/// An installation token held only in memory, with permissions from its installation
/// record, not the possibly narrower permissions in the token-exchange response.
#[derive(Debug)]
pub struct GithubInstallationToken {
    pub access_token: SecretString,
    pub expires_at_ms: i64,
    pub installation_permissions: BTreeMap<String, String>,
    repository_selection: Option<String>,
}

struct MintedInstallation {
    access_token: SecretString,
    expires_at_ms: i64,
    token_permissions: Option<BTreeMap<String, String>>,
    installation: Installation,
}

enum InstallationMintOutcome {
    Minted(Box<MintedInstallation>),
    Check(GithubAppCheck),
    Suspended,
}

/// Typed installation observations let callers distinguish configuration failures
/// from request failures without interpreting refresh error messages.
#[derive(Debug)]
pub enum GithubInstallationOutcome {
    Minted(GithubInstallationToken),
    /// Only non-`Ok` checks are returned here.
    Check(GithubAppCheck),
    Suspended,
}

/// Request failures retain their stage so refresh can preserve its historical
/// token-exchange error handling without applying it to installation discovery.
#[derive(Debug)]
pub enum GithubInstallationError {
    Discovery(RefreshError),
    TokenExchange(RefreshError),
}

impl GithubInstallationError {
    pub fn into_refresh_error(self) -> RefreshError {
        match self {
            Self::Discovery(error) | Self::TokenExchange(error) => error,
        }
    }
}

/// A token whose exchange reply confirmed exactly the requested GitHub scope.
#[derive(Debug)]
pub struct GithubNarrowedInstallationToken {
    pub access_token: SecretString,
    pub expires_at_ms: i64,
    pub repositories: Vec<String>,
    pub permissions: BTreeMap<String, String>,
}

/// Narrowed mint failures never carry GitHub's response text. Only `GithubUnavailable`
/// is retryable. `ScopeUnavailable` carries a reason only when GitHub answered the
/// token exchange with 422 and the installation's permissions were readable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GithubNarrowedInstallationError {
    InstallationUnusable,
    InstallationSuspended,
    ScopeUnavailable(Option<GithubScopeUnavailableReason>),
    ScopeMismatch,
    GithubUnavailable,
}

/// What is missing after GitHub refused a narrowed token exchange with 422, decided
/// from the installation permissions already read during that mint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GithubScopeUnavailableReason {
    RepositoryNotAccessible,
    PermissionNotGranted { missing: Vec<String> },
}

#[derive(Debug, Serialize)]
pub struct GithubInstallationRepositories {
    repository_selection: RepositorySelection,
    total_count: usize,
    repositories: Vec<GithubInstallationRepository>,
}

#[derive(Debug, Serialize, Deserialize)]
struct GithubInstallationRepository {
    full_name: String,
    private: bool,
    archived: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RepositorySelection {
    All,
    Selected,
}

#[derive(Debug)]
pub enum GithubInstallationRepositoriesError {
    Mint(GithubNarrowedInstallationError),
    TooMany,
    ListingChanged,
}

impl From<GithubNarrowedInstallationError> for GithubInstallationRepositoriesError {
    fn from(error: GithubNarrowedInstallationError) -> Self {
        Self::Mint(error)
    }
}

/// Result of a read-only repository check. No bearer token leaves this check.
#[derive(Debug, PartialEq, Eq)]
pub enum GithubRepositoryCheck {
    Found {
        full_name: String,
        installation_permissions: BTreeMap<String, String>,
    },
    NotInstalled,
    InstallationAll,
    InstallationUnusable,
    InstallationTooLarge,
    GithubUnavailable,
}

/// Read-only observation from GitHub's authenticated installations list.
#[derive(Debug)]
pub enum GithubAppCheck {
    Ok { installation_id: u64, slug: String },
    Mismatch { slug: String, record_id: String },
    NotInstalled,
    SeveralInstallations(usize),
}

impl GithubAppCheck {
    pub fn observed_slug(&self) -> Option<&str> {
        match self {
            Self::Ok { slug, .. } | Self::Mismatch { slug, .. } => Some(slug),
            _ => None,
        }
    }

    pub fn status(&self) -> &'static str {
        match self {
            Self::Ok { .. } => "ok",
            Self::Mismatch { .. } => "mismatch",
            Self::NotInstalled => "not installed",
            Self::SeveralInstallations(_) => "several installations",
        }
    }

    /// Refuse permanent identity/configuration failures before any token mint or write.
    pub fn require_match(self) -> Result<u64, RefreshError> {
        match self {
            Self::Ok {
                installation_id, ..
            } => Ok(installation_id),
            Self::Mismatch { slug, record_id } => Err(RefreshError::InvalidGrant(format!(
                "the App's GitHub slug is `{slug}` but this record is `{record_id}`; \
                 deposit it again as `github_app:{slug}`"
            ))),
            Self::NotInstalled => Err(RefreshError::InvalidGrant(
                "GitHub returned no installation for this App client_id".into(),
            )),
            Self::SeveralInstallations(count) => Err(RefreshError::InvalidGrant(format!(
                "this App is installed on {count} accounts, and the vault will not choose one; \
                 remove the extra installations or use one App per account"
            ))),
        }
    }
}

/// Check a record's slug without minting an installation token or changing the vault.
pub async fn check_github_app(
    record_id: &str,
    cred: &OAuthCredential,
    http: &dyn HttpTransport,
) -> Result<GithubAppCheck, RefreshError> {
    let client_id = cred
        .client_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| RefreshError::Decode("GitHub App record has no client_id".into()))?;
    let jwt = GithubAppAdapter::mint_app_jwt(cred, now_secs())?;
    let authorization = format!("Bearer {jwt}");
    match GithubAppAdapter::new()
        .discover_installation(
            record_id,
            client_id,
            &GithubAppAdapter::auth_headers(&authorization),
            http,
        )
        .await?
    {
        InstallationDiscovery::Found { installation, slug } => Ok(GithubAppCheck::Ok {
            installation_id: installation.id,
            slug,
        }),
        InstallationDiscovery::Check(check) => Ok(check),
    }
}

#[derive(Deserialize)]
struct InstallationTokenResponse {
    token: String,
    expires_at: String,
    /// GitHub omits this on some valid token responses. It is diagnostic metadata, so
    /// preserve the token-serving parse even when this field is absent or malformed.
    #[serde(default)]
    permissions: Option<serde_json::Value>,
}

/// Decode GitHub's permission object into a map whose ordered keys make equality
/// independent of the response object's wire order. Any shape outside string scopes and
/// string levels is deliberately not observed: the minted token remains authoritative.
fn canonical_permissions(value: Option<&serde_json::Value>) -> Option<BTreeMap<String, String>> {
    value?
        .as_object()?
        .iter()
        .map(|(scope, level)| Some((scope.clone(), level.as_str()?.to_owned())))
        .collect()
}

/// A narrowed token may add GitHub's implicit metadata read, but nothing else.
pub fn narrowed_installation_permissions_match(
    observed: &BTreeMap<String, String>,
    expected: &BTreeMap<String, String>,
) -> bool {
    let implicit_metadata = !expected.contains_key("metadata")
        && observed
            .get("metadata")
            .is_some_and(|level| level == "read");
    observed.len() == expected.len() + usize::from(implicit_metadata)
        && expected
            .iter()
            .all(|(name, level)| observed.get(name) == Some(level))
}

/// Mints GitHub App installation tokens from vaulted PKCS#8 RSA private keys.
///
/// Discover installations on every refresh so account ambiguity cannot be hidden
/// by an earlier successful mint.
#[derive(Debug, Default)]
pub struct GithubAppAdapter;

impl GithubAppAdapter {
    pub fn new() -> Self {
        Self
    }

    /// Check that a PKCS#1 or PKCS#8 PEM can be used by the App JWT signer.
    /// Do not disclose parse details: the PEM and even its armour are untrusted.
    pub fn valid_private_key_pem(pem: &str) -> bool {
        Self::key_pair(pem).is_ok()
    }

    fn key_pair(pem: &str) -> Result<signature::RsaKeyPair, RefreshError> {
        let (encoding, der) = private_key_der_from_pem(pem)?;
        match encoding {
            KeyEncoding::Pkcs8 => signature::RsaKeyPair::from_pkcs8(&der),
            KeyEncoding::Pkcs1 => signature::RsaKeyPair::from_der(&der),
        }
        .map_err(|error| {
            RefreshError::Decode(format!("invalid GitHub App {encoding:?} key: {error}"))
        })
    }

    /// Mint an App-scoped bearer without making a GitHub request.
    /// Errors omit untrusted key material, including invalid PEM armour.
    pub fn build_app_jwt(cred: &OAuthCredential, now_secs: i64) -> Result<String, RefreshError> {
        Self::mint_app_jwt(cred, now_secs)
            .map_err(|_| RefreshError::Decode("could not sign GitHub App JWT".into()))
    }

    fn mint_app_jwt(cred: &OAuthCredential, now_secs: i64) -> Result<String, RefreshError> {
        let client_id = cred
            .client_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| RefreshError::Decode("GitHub App record has no client_id".into()))?;
        let key_pair = Self::key_pair(cred.refresh_token.expose())?;

        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = AppJwtClaims {
            // GitHub recommends the client id here. The numeric App id remains accepted
            // by GitHub but would leave new Apps on legacy behavior.
            iss: client_id,
            iat: now_secs.saturating_sub(JWT_BACKDATE_SECS),
            exp: now_secs.saturating_add(JWT_LIFETIME_SECS),
        };
        let claims = serde_json::to_vec(&claims).map_err(|error| {
            RefreshError::Decode(format!("encode GitHub App JWT claims: {error}"))
        })?;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims);
        let signing_input = format!("{header}.{payload}");

        let mut signature_bytes = vec![0; key_pair.public().modulus_len()];
        key_pair
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signing_input.as_bytes(),
                &mut signature_bytes,
            )
            .map_err(|error| RefreshError::Decode(format!("sign GitHub App JWT: {error}")))?;
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature_bytes);
        Ok(format!("{signing_input}.{signature}"))
    }

    async fn discover_installation(
        &self,
        record_id: &str,
        client_id: &str,
        headers: &[(&str, &str)],
        http: &dyn HttpTransport,
    ) -> Result<InstallationDiscovery, RefreshError> {
        let response = http.get(INSTALLATIONS_URL, headers).await?;
        // A 401 HERE IS NOT A DEATH STATEMENT, so it must not become one.
        //
        // InvalidGrant is reserved in this crate for a provider EXPLICITLY declaring a
        // grant dead: anthropic raises it only when the body literally contains
        // "invalid_grant", and a bare 400 falls through to Status. GitHub's 401 on an App
        // JWT carries no such statement -- it is returned for a revoked key AND for CLOCK
        // SKEW, since an `iat` in the future or an `exp` too far out are both rejected
        // this way.
        //
        // Mapped to InvalidGrant, a clock blip flips a healthy App to needs_reauth: a
        // permanent, serving-stopped state that only an operator re-deposit clears, for a
        // condition that heals itself. Transient is the honest reading -- a genuinely
        // dead key keeps failing and surfaces through auth_events, and a slow alarm is
        // cheaper than a wrong permanent verdict.
        if response.status == 401 {
            return Err(RefreshError::Status(
                401,
                format!(
                    "GitHub rejected the App JWT while discovering installations: {}",
                    String::from_utf8_lossy(&response.body)
                ),
            ));
        }
        if response.status != 200 {
            return Err(RefreshError::Status(
                response.status,
                String::from_utf8_lossy(&response.body).into_owned(),
            ));
        }

        let installations: Vec<Installation> = serde_json::from_slice(&response.body)
            .map_err(|error| RefreshError::Decode(error.to_string()))?;
        let mut matching = installations
            .into_iter()
            .filter(|installation| installation.client_id == client_id);
        let first = matching.next();
        let others = matching.count();
        // AN APP INSTALLED ON SEVERAL ACCOUNTS HAS NO ANSWER HERE, SO REFUSE RATHER THAN
        // PICK. Every installation of one App shares its client_id, and this list is in
        // whatever order GitHub returns. Taking the first would mint a token scoped to an
        // account nobody chose and serve it as success: repositories on the intended
        // account then fail with 404s that point at permissions, not at the vault. The
        // record does not say which account it belongs to, so the vault cannot choose.
        // Like the uninstalled case below, this is unserviceable until a human acts:
        // remove the extra installations (or deposit a separate App per account), then
        // `ck auth reactivate`.
        if others > 0 {
            return Ok(InstallationDiscovery::Check(
                GithubAppCheck::SeveralInstallations(others + 1),
            ));
        }
        let Some(installation) = first else {
            // INVALID_GRANT, NOT DECODE, and the distinction is the difference
            // between a retry loop and a repair.
            //
            // GitHub authenticated the App JWT and returned a well-formed
            // installations list; none of them is this App. So the App is not
            // installed anywhere, or the stored client_id belongs to a different
            // App. Either way NO RETRY CAN SUCCEED — a human must install it in org
            // settings — and every attempt costs a real App JWT mint against a
            // vendor budget shared by every holder of that App.
            //
            // It was `Decode`, which maps to wire class `transient`, so a consumer
            // doing the correct thing for a transient error retried forever and
            // spent a mint each time. Found on 2026-08-27 while proving installation
            // coverage before a fleet rollout: one of 23 Apps failed exactly here,
            // and the class told its caller to keep trying.
            //
            // `InvalidGrant` is the disposition variant rather than an OAuth-specific
            // one: it means UNSERVICEABLE UNTIL A HUMAN ACTS. Routing here latches
            // `needs_reauth`, so an uninstalled App becomes visible in `ck auth list`
            // and in health instead of being discovered at rollout time, and the
            // repair after installing is `ck auth reactivate`.
            return Ok(InstallationDiscovery::Check(GithubAppCheck::NotInstalled));
        };
        // Missing vendor data is retryable; it is not evidence of a wrong record id.
        let slug = installation
            .app_slug
            .clone()
            .ok_or_else(|| RefreshError::Decode("GitHub installation has no app_slug".into()))?;
        let expected = record_id.strip_prefix("github_app:").ok_or_else(|| {
            RefreshError::Decode("GitHub App record id must start with github_app:".into())
        })?;
        if slug != expected {
            return Ok(InstallationDiscovery::Check(GithubAppCheck::Mismatch {
                slug,
                record_id: record_id.to_owned(),
            }));
        }
        Ok(InstallationDiscovery::Found { installation, slug })
    }

    fn auth_headers(authorization: &str) -> [(&str, &str); 4] {
        [
            ("Accept", GITHUB_ACCEPT),
            ("Authorization", authorization),
            ("X-GitHub-Api-Version", GITHUB_API_VERSION),
            ("User-Agent", USER_AGENT),
        ]
    }
}

#[async_trait]
impl RefreshAdapter for GithubAppAdapter {
    fn name(&self) -> &str {
        ADAPTER_NAME
    }

    async fn refresh(
        &self,
        _cred: &OAuthCredential,
        _http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        Err(RefreshError::Decode(
            "GitHub App refresh requires a record id".into(),
        ))
    }

    async fn refresh_for_record(
        &self,
        record_id: &str,
        cred: &OAuthCredential,
        http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        self.refresh_for_record_with_metadata(record_id, cred, None, http)
            .await
            .map(|(tokens, _)| tokens)
    }

    async fn refresh_for_record_with_metadata(
        &self,
        record_id: &str,
        cred: &OAuthCredential,
        _resource: Option<&str>,
        http: &dyn HttpTransport,
    ) -> Result<(RefreshedTokens, Option<GithubAppIdentity>), RefreshError> {
        // Retrying an import with no App client ID cannot supply it. InvalidGrant
        // makes the engine mark the record needs_reauth until an operator repairs it.
        if cred.client_id.as_deref().is_none_or(str::is_empty) {
            return Err(RefreshError::InvalidGrant(
                "GitHub App record has no client_id".into(),
            ));
        }
        match mint_installation_token_inner(record_id, cred, http).await {
            Ok(InstallationMintOutcome::Minted(token)) => Ok((
                RefreshedTokens {
                    access_token: token.access_token,
                    refresh_token: cred.refresh_token.clone(),
                    expires_at_ms: Some(token.expires_at_ms),
                    github_app_permissions: token.token_permissions,
                    scope: Default::default(),
                },
                token.installation.app_identity(),
            )),
            Ok(InstallationMintOutcome::Check(check)) => {
                check.require_match()?;
                unreachable!("mint returns only non-Ok checks")
            }
            Ok(InstallationMintOutcome::Suspended) => Err(suspended_refresh_error()),
            // Preserve the refresh adapter's legacy suspension classification. Repository
            // checks use the structured installation field and never inspect this text.
            Err(GithubInstallationError::TokenExchange(RefreshError::Status(403, body))) => {
                let suspended = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|body| {
                        body.get("message")?
                            .as_str()
                            .map(|message| message.to_ascii_lowercase().contains("suspended"))
                    })
                    .unwrap_or(false);
                if suspended {
                    Err(suspended_refresh_error())
                } else {
                    Err(RefreshError::Status(403, body))
                }
            }
            Err(error) => Err(error.into_refresh_error()),
        }
    }

    /// An interrupted App refresh spends nothing. The stored "refresh token" is the
    /// App's private key, which a refresh only uses to sign a JWT and returns unchanged,
    /// so the record is exactly as usable as before the refresh began. Startup recovery
    /// therefore keeps the App active instead of marking it for re-login. A key that
    /// GitHub really refuses still latches `needs_reauth` on the next refresh.
    async fn non_mutating_check(
        &self,
        _cred: &OAuthCredential,
        _http: &dyn HttpTransport,
    ) -> Option<Result<ValidityOutcome, RefreshError>> {
        Some(Ok(ValidityOutcome::Valid))
    }
}

fn suspended_refresh_error() -> RefreshError {
    RefreshError::InvalidGrant(
        "GitHub installation is suspended and requires operator repair".into(),
    )
}

/// Discover and mint without the refresh engine, a store handle, or an audit write.
/// The caller owns the ephemeral token; a suspended installation never mints one.
pub async fn mint_installation_token(
    record_id: &str,
    cred: &OAuthCredential,
    http: &dyn HttpTransport,
) -> Result<GithubInstallationOutcome, GithubInstallationError> {
    match mint_installation_token_inner(record_id, cred, http).await? {
        InstallationMintOutcome::Minted(token) => {
            // Approval must show the complete installation grant. Refresh does not
            // consume this metadata, so malformed metadata must not stop token serving.
            let installation_permissions =
                token.installation.known_permissions().ok_or_else(|| {
                    GithubInstallationError::Discovery(RefreshError::Decode(
                        "GitHub installation has invalid permissions".into(),
                    ))
                })?;
            Ok(GithubInstallationOutcome::Minted(GithubInstallationToken {
                access_token: token.access_token,
                expires_at_ms: token.expires_at_ms,
                installation_permissions,
                repository_selection: token.installation.repository_selection,
            }))
        }
        InstallationMintOutcome::Check(check) => Ok(GithubInstallationOutcome::Check(check)),
        InstallationMintOutcome::Suspended => Ok(GithubInstallationOutcome::Suspended),
    }
}

/// Read what GitHub lets the App's installation do, with one request and without a token.
pub async fn read_installation_permissions(
    record_id: &str,
    cred: &OAuthCredential,
    http: &dyn HttpTransport,
) -> Result<BTreeMap<String, String>, GithubNarrowedInstallationError> {
    let authorization = app_authorization(cred)?;
    let headers = GithubAppAdapter::auth_headers(authorization.expose());
    discover_narrowed_installation(record_id, cred, &headers, http)
        .await?
        .known_permissions()
        .ok_or(GithubNarrowedInstallationError::GithubUnavailable)
}

/// Mint only for the caller's policy-selected `owner/repo` names and permissions.
/// A failed narrowed exchange never falls back to the whole installation's grant.
/// This mint does not change the stored credential or mark it as needing re-authentication.
pub async fn mint_narrowed_installation_token(
    record_id: &str,
    cred: &OAuthCredential,
    repositories: &[String],
    permissions: &BTreeMap<String, String>,
    http: &dyn HttpTransport,
) -> Result<GithubNarrowedInstallationToken, GithubNarrowedInstallationError> {
    use GithubNarrowedInstallationError as Error;

    let mut repositories: Vec<_> = repositories
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    repositories.sort_unstable();
    if repositories.is_empty() || repositories.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(Error::ScopeUnavailable(None));
    }
    let names: Vec<_> = repositories
        .iter()
        .map(|full_name| {
            full_name.split_once('/').filter(|(owner, name)| {
                !owner.is_empty() && !name.is_empty() && !name.contains('/')
            })
        })
        .collect::<Option<_>>()
        .ok_or(Error::ScopeUnavailable(None))?;
    let authorization = app_authorization(cred)?;
    let headers = GithubAppAdapter::auth_headers(authorization.expose());
    let installation = discover_narrowed_installation(record_id, cred, &headers, http).await?;
    let login = installation
        .account
        .as_ref()
        .and_then(|account| account.get("login"))
        .and_then(serde_json::Value::as_str)
        .filter(|login| !login.is_empty())
        .ok_or(Error::GithubUnavailable)?;
    if names
        .iter()
        .any(|(owner, _)| !login.eq_ignore_ascii_case(owner))
    {
        return Err(Error::InstallationUnusable);
    }

    #[derive(Serialize)]
    struct Scope<'a> {
        repositories: Vec<&'a str>,
        permissions: &'a BTreeMap<String, String>,
    }
    let body = serde_json::to_vec(&Scope {
        repositories: names.into_iter().map(|(_, name)| name).collect(),
        permissions,
    })
    .map_err(|_| Error::ScopeUnavailable(None))?;
    let (access_token, expires_at_ms, reply) =
        exchange_narrowed_token(&installation, permissions, &headers, body, http).await?;
    if !narrowed_repositories_match(reply.get("repositories"), &repositories) {
        return Err(Error::ScopeMismatch);
    }
    let observed = canonical_permissions(reply.get("permissions")).ok_or(Error::ScopeMismatch)?;
    if !narrowed_installation_permissions_match(&observed, permissions) {
        return Err(Error::ScopeMismatch);
    }
    Ok(GithubNarrowedInstallationToken {
        access_token,
        expires_at_ms,
        repositories,
        permissions: permissions.clone(),
    })
}

fn app_authorization(
    cred: &OAuthCredential,
) -> Result<SecretString, GithubNarrowedInstallationError> {
    let jwt = GithubAppAdapter::mint_app_jwt(cred, now_secs())
        .map_err(|_| GithubNarrowedInstallationError::InstallationUnusable)?;
    Ok(format!("Bearer {jwt}").into())
}

async fn discover_narrowed_installation(
    record_id: &str,
    cred: &OAuthCredential,
    headers: &[(&str, &str)],
    http: &dyn HttpTransport,
) -> Result<Installation, GithubNarrowedInstallationError> {
    use GithubNarrowedInstallationError as Error;
    let client_id = cred
        .client_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .ok_or(Error::InstallationUnusable)?;
    match GithubAppAdapter::new()
        .discover_installation(record_id, client_id, headers, http)
        .await
        .map_err(|_| Error::GithubUnavailable)?
    {
        InstallationDiscovery::Found { installation, .. }
            if installation.suspended_at.is_some() =>
        {
            Err(Error::InstallationSuspended)
        }
        InstallationDiscovery::Found { installation, .. } => Ok(installation),
        InstallationDiscovery::Check(_) => Err(Error::InstallationUnusable),
    }
}

type NarrowedTokenReply = (
    SecretString,
    i64,
    serde_json::Map<String, serde_json::Value>,
);

async fn exchange_narrowed_token(
    installation: &Installation,
    requested_permissions: &BTreeMap<String, String>,
    headers: &[(&str, &str)],
    body: Vec<u8>,
    http: &dyn HttpTransport,
) -> Result<NarrowedTokenReply, GithubNarrowedInstallationError> {
    use GithubNarrowedInstallationError as Error;
    let response = http
        .post(
            &access_tokens_url(installation.id),
            headers,
            "application/json",
            body,
        )
        .await
        .map_err(|_| Error::GithubUnavailable)?;
    match response.status {
        201 => {}
        422 => {
            return Err(Error::ScopeUnavailable(scope_unavailable_reason(
                installation,
                requested_permissions,
            )))
        }
        _ => return Err(Error::GithubUnavailable),
    }

    let mut reply: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&response.body).map_err(|_| Error::GithubUnavailable)?;
    let Some(serde_json::Value::String(token)) = reply.remove("token") else {
        return Err(Error::GithubUnavailable);
    };
    let access_token: SecretString = token.into();
    let expires_at_ms = reply
        .get("expires_at")
        .and_then(serde_json::Value::as_str)
        .and_then(|date| chrono::DateTime::parse_from_rfc3339(date).ok())
        .ok_or(Error::GithubUnavailable)?
        .timestamp_millis();
    if access_token.expose().is_empty() || expires_at_ms <= chrono::Utc::now().timestamp_millis() {
        return Err(Error::GithubUnavailable);
    }
    Ok((access_token, expires_at_ms, reply))
}

#[derive(Deserialize)]
struct MetadataRepositoryPage {
    #[serde(default, deserialize_with = "present_repository_selection")]
    repository_selection: Option<RepositorySelection>,
    total_count: usize,
    repositories: Vec<GithubInstallationRepository>,
}

fn present_repository_selection<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RepositorySelection>, D::Error> {
    RepositorySelection::deserialize(deserializer).map(Some)
}

/// List repository names, visibility and archive state with a metadata-only token. The result
/// cannot carry an installation token or other token-exchange fields.
pub async fn list_installation_repositories(
    record_id: &str,
    cred: &OAuthCredential,
    http: &dyn HttpTransport,
) -> Result<GithubInstallationRepositories, GithubInstallationRepositoriesError> {
    use GithubInstallationRepositoriesError::{ListingChanged, TooMany};
    use GithubNarrowedInstallationError::GithubUnavailable;

    let authorization = app_authorization(cred)?;
    let headers = GithubAppAdapter::auth_headers(authorization.expose());
    let installation = discover_narrowed_installation(record_id, cred, &headers, http).await?;
    let repository_selection = match installation.repository_selection.as_deref() {
        Some("all") => RepositorySelection::All,
        Some("selected") => RepositorySelection::Selected,
        _ => return Err(GithubUnavailable.into()),
    };
    let permissions = BTreeMap::from([("metadata".to_owned(), "read".to_owned())]);
    let body = serde_json::to_vec(&serde_json::json!({"permissions": permissions}))
        .map_err(|_| GithubUnavailable)?;
    let (token, _, reply) =
        exchange_narrowed_token(&installation, &permissions, &headers, body, http)
            .await
            .map_err(|error| match error {
                GithubNarrowedInstallationError::ScopeUnavailable(_) => GithubUnavailable,
                other => other,
            })?;
    if canonical_permissions(reply.get("permissions")).as_ref() != Some(&permissions) {
        return Err(GithubUnavailable.into());
    }

    let authorization: SecretString = format!("Bearer {}", token.expose()).into();
    let headers = GithubAppAdapter::auth_headers(authorization.expose());
    let mut total_count = None;
    let mut repositories = Vec::new();
    let mut seen = HashSet::new();
    for page_number in 1..=MAX_REPOSITORY_PAGES {
        let response = http
            .get(&installation_repository_page_url(page_number), &headers)
            .await
            .map_err(|_| GithubUnavailable)?;
        if response.status != 200 {
            return Err(GithubUnavailable.into());
        }
        let page: MetadataRepositoryPage =
            serde_json::from_slice(&response.body).map_err(|_| GithubUnavailable)?;
        match total_count {
            None if page.total_count > MAX_INSTALLATION_REPOSITORIES => return Err(TooMany),
            None => total_count = Some(page.total_count),
            Some(count) if count != page.total_count => return Err(ListingChanged),
            Some(_) => {}
        }
        // GitHub reports selection during discovery and may omit it on repository pages.
        if page
            .repository_selection
            .is_some_and(|value| value != repository_selection)
            || page.repositories.len() > MAX_INSTALLATION_REPOSITORIES_PER_PAGE
            || repositories.len() + page.repositories.len() > page.total_count
            || (page.repositories.is_empty() && repositories.len() < page.total_count)
        {
            return Err(ListingChanged);
        }
        // A page boundary can shift without changing GitHub's total_count.
        if page
            .repositories
            .iter()
            .any(|entry| !seen.insert(entry.full_name.to_ascii_lowercase()))
        {
            return Err(ListingChanged);
        }
        repositories.extend(page.repositories);
        if repositories.len() == page.total_count {
            return Ok(GithubInstallationRepositories {
                repository_selection,
                total_count: page.total_count,
                repositories,
            });
        }
    }
    Err(ListingChanged)
}

fn permission_level_rank(level: &str) -> Option<u8> {
    match level {
        "read" => Some(0),
        "write" => Some(1),
        "admin" => Some(2),
        _ => None,
    }
}

/// Explain a 422 exchange refusal from the installation permissions already read, with
/// no extra GitHub request and without reading GitHub's message text. Only names from
/// `requested` (the vault's own requested scope) are ever placed in `missing`, and the
/// entries are sorted strings so their order never depends on `:` relative to other
/// characters in a permission name.
fn scope_unavailable_reason(
    installation: &Installation,
    requested: &BTreeMap<String, String>,
) -> Option<GithubScopeUnavailableReason> {
    let held = installation.known_permissions()?;
    let mut missing = Vec::new();
    for (name, level) in requested {
        let requested_rank = permission_level_rank(level)?;
        let holds = held
            .get(name)
            .and_then(|granted| permission_level_rank(granted))
            .is_some_and(|granted_rank| granted_rank >= requested_rank);
        if !holds {
            missing.push(format!("{name}:{level}"));
        }
    }
    if missing.is_empty() {
        Some(GithubScopeUnavailableReason::RepositoryNotAccessible)
    } else {
        missing.sort_unstable();
        Some(GithubScopeUnavailableReason::PermissionNotGranted { missing })
    }
}

fn narrowed_repositories_match(value: Option<&serde_json::Value>, expected: &[String]) -> bool {
    fn names(value: &serde_json::Value) -> Option<Vec<String>> {
        value
            .as_array()?
            .iter()
            .map(|repo| Some(repo.get("full_name")?.as_str()?.to_ascii_lowercase()))
            .collect()
    }
    let Some(mut observed) = value.and_then(names) else {
        return false;
    };
    observed.sort_unstable();
    // The request is duplicate-free; keeping reply duplicates in the sorted list rejects them.
    observed == expected
}

fn access_tokens_url(installation_id: u64) -> String {
    format!("{ACCESS_TOKENS_URL_PREFIX}{installation_id}/access_tokens")
}

fn installation_repository_page_url(page_number: usize) -> String {
    format!("https://api.github.com/installation/repositories?per_page={MAX_INSTALLATION_REPOSITORIES_PER_PAGE}&page={page_number}")
}

async fn mint_installation_token_inner(
    record_id: &str,
    cred: &OAuthCredential,
    http: &dyn HttpTransport,
) -> Result<InstallationMintOutcome, GithubInstallationError> {
    let client_id = cred
        .client_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| RefreshError::Decode("GitHub App record has no client_id".into()))
        .map_err(GithubInstallationError::Discovery)?;
    let jwt = GithubAppAdapter::mint_app_jwt(cred, now_secs())
        .map_err(GithubInstallationError::Discovery)?;
    let authorization = format!("Bearer {jwt}");
    let headers = GithubAppAdapter::auth_headers(&authorization);

    let installation = match GithubAppAdapter::new()
        .discover_installation(record_id, client_id, &headers, http)
        .await
        .map_err(GithubInstallationError::Discovery)?
    {
        InstallationDiscovery::Found { installation, .. } => installation,
        InstallationDiscovery::Check(check) => return Ok(InstallationMintOutcome::Check(check)),
    };
    if installation.suspended_at.is_some() {
        return Ok(InstallationMintOutcome::Suspended);
    }
    let url = access_tokens_url(installation.id);
    let response = http
        .post(&url, &headers, "application/json", b"{}".to_vec())
        .await
        .map_err(GithubInstallationError::TokenExchange)?;
    // Same reasoning as the discovery 401 above: transient, never InvalidGrant.
    if response.status == 401 {
        return Err(GithubInstallationError::TokenExchange(
            RefreshError::Status(
                401,
                format!(
                    "GitHub rejected the App JWT at the token exchange: {}",
                    String::from_utf8_lossy(&response.body)
                ),
            ),
        ));
    }
    if response.status == 404 {
        // An uninstall/reinstall can remove an installation between discovery and
        // exchange. Keep 404 retryable: the next refresh discovers the new id.
        return Err(GithubInstallationError::TokenExchange(
            RefreshError::Status(
                response.status,
                String::from_utf8_lossy(&response.body).into_owned(),
            ),
        ));
    }
    if response.status != 201 {
        return Err(GithubInstallationError::TokenExchange(
            RefreshError::Status(
                response.status,
                String::from_utf8_lossy(&response.body).into_owned(),
            ),
        ));
    }

    let parsed: InstallationTokenResponse =
        serde_json::from_slice(&response.body).map_err(|error| {
            GithubInstallationError::TokenExchange(RefreshError::Decode(error.to_string()))
        })?;
    let expires_at_ms = chrono::DateTime::parse_from_rfc3339(&parsed.expires_at)
        .map_err(|error| {
            GithubInstallationError::TokenExchange(RefreshError::Decode(format!(
                "invalid GitHub token expiry: {error}"
            )))
        })?
        .timestamp_millis();
    let token_permissions = canonical_permissions(parsed.permissions.as_ref());
    Ok(InstallationMintOutcome::Minted(Box::new(
        MintedInstallation {
            access_token: parsed.token.into(),
            expires_at_ms,
            token_permissions,
            installation,
        },
    )))
}

#[derive(Deserialize)]
struct RepositoryPage {
    repository_selection: Option<String>,
    total_count: usize,
    repositories: Vec<RepositoryEntry>,
}

#[derive(Deserialize)]
struct RepositoryEntry {
    full_name: String,
}

/// Check the installation's live repository listing, preserving GitHub's full-name
/// casing. Only a complete, consistent listing establishes absence.
pub async fn check_github_repository(
    record_id: &str,
    cred: &OAuthCredential,
    repo: &str,
    http: &dyn HttpTransport,
) -> GithubRepositoryCheck {
    check_github_repository_inner(record_id, cred, repo, http)
        .await
        .unwrap_or(GithubRepositoryCheck::GithubUnavailable)
}

async fn check_github_repository_inner(
    record_id: &str,
    cred: &OAuthCredential,
    repo: &str,
    http: &dyn HttpTransport,
) -> Result<GithubRepositoryCheck, RefreshError> {
    let token = match mint_installation_token(record_id, cred, http)
        .await
        .map_err(GithubInstallationError::into_refresh_error)?
    {
        GithubInstallationOutcome::Minted(token) => token,
        GithubInstallationOutcome::Check(GithubAppCheck::NotInstalled) => {
            return Ok(GithubRepositoryCheck::NotInstalled)
        }
        GithubInstallationOutcome::Check(_) | GithubInstallationOutcome::Suspended => {
            return Ok(GithubRepositoryCheck::InstallationUnusable)
        }
    };
    let authorization = format!("Bearer {}", token.access_token.expose());
    let headers = GithubAppAdapter::auth_headers(&authorization);
    let mut total_count = None;
    let mut entries = 0;
    let mut seen = HashSet::new();
    for page_number in 1..=MAX_REPOSITORY_PAGES {
        let url = installation_repository_page_url(page_number);
        let response = http.get(&url, &headers).await?;
        if response.status != 200 {
            return Ok(GithubRepositoryCheck::GithubUnavailable);
        }
        let page: RepositoryPage = serde_json::from_slice(&response.body)
            .map_err(|error| RefreshError::Decode(error.to_string()))?;
        if page.repository_selection.is_some()
            && page.repository_selection != token.repository_selection
        {
            return Ok(GithubRepositoryCheck::GithubUnavailable);
        }
        if page_number == 1 {
            // GitHub reports the selection on the installation, not necessarily on
            // repository pages. Check it with page one's count before paging further.
            match token.repository_selection.as_deref() {
                Some("all") => return Ok(GithubRepositoryCheck::InstallationAll),
                Some("selected") => {}
                _ => return Ok(GithubRepositoryCheck::GithubUnavailable),
            }
            if page.total_count > MAX_INSTALLATION_REPOSITORIES {
                return Ok(GithubRepositoryCheck::InstallationTooLarge);
            }
            total_count = Some(page.total_count);
        }
        if total_count != Some(page.total_count)
            || page.repositories.len() > page.total_count.saturating_sub(entries)
        {
            return Ok(GithubRepositoryCheck::GithubUnavailable);
        }
        let page_len = page.repositories.len();
        entries += page_len;
        for entry in page.repositories {
            if entry.full_name.eq_ignore_ascii_case(repo) {
                return Ok(GithubRepositoryCheck::Found {
                    full_name: entry.full_name,
                    installation_permissions: token.installation_permissions,
                });
            }
            seen.insert(entry.full_name.to_ascii_lowercase());
        }
        if entries == page.total_count {
            return Ok(if seen.len() == page.total_count {
                GithubRepositoryCheck::NotInstalled
            } else {
                GithubRepositoryCheck::GithubUnavailable
            });
        }
        // A short page is not a completeness signal: the transport has no Link header.
        // Even a non-empty tenth page cannot establish absence below total_count.
        if page_len == 0 {
            return Ok(GithubRepositoryCheck::GithubUnavailable);
        }
    }
    Ok(GithubRepositoryCheck::GithubUnavailable)
}

/// Everything an App's installation can reach, from one read. No bearer token leaves it.
#[derive(Debug, PartialEq, Eq)]
pub enum GithubRepositoryListing {
    Complete {
        /// Whether each repository is archived, by its lower-case `owner/name`.
        archived: BTreeMap<String, bool>,
        installation_permissions: BTreeMap<String, String>,
    },
    NotInstalled,
    InstallationUnusable,
    InstallationTooLarge,
    GithubUnavailable,
}

#[derive(Deserialize)]
struct ListedRepositoryPage {
    repository_selection: Option<RepositorySelection>,
    total_count: usize,
    repositories: Vec<ListedRepository>,
}

#[derive(Deserialize)]
struct ListedRepository {
    full_name: String,
    archived: bool,
}

/// Read the whole repository listing of an App's installation, for either repository
/// selection. An incomplete or changing listing is `GithubUnavailable`, never a guess
/// about a repository that is missing from it.
pub async fn read_github_repositories(
    record_id: &str,
    cred: &OAuthCredential,
    http: &dyn HttpTransport,
) -> GithubRepositoryListing {
    read_github_repositories_inner(record_id, cred, http)
        .await
        .unwrap_or(GithubRepositoryListing::GithubUnavailable)
}

async fn read_github_repositories_inner(
    record_id: &str,
    cred: &OAuthCredential,
    http: &dyn HttpTransport,
) -> Result<GithubRepositoryListing, RefreshError> {
    use GithubRepositoryListing as Listing;
    let token = match mint_installation_token(record_id, cred, http)
        .await
        .map_err(GithubInstallationError::into_refresh_error)?
    {
        GithubInstallationOutcome::Minted(token) => token,
        GithubInstallationOutcome::Check(GithubAppCheck::NotInstalled) => {
            return Ok(Listing::NotInstalled)
        }
        GithubInstallationOutcome::Check(_) | GithubInstallationOutcome::Suspended => {
            return Ok(Listing::InstallationUnusable)
        }
    };
    let selection = match token.repository_selection.as_deref() {
        Some("all") => RepositorySelection::All,
        Some("selected") => RepositorySelection::Selected,
        _ => return Ok(Listing::GithubUnavailable),
    };
    let authorization: SecretString = format!("Bearer {}", token.access_token.expose()).into();
    let headers = GithubAppAdapter::auth_headers(authorization.expose());
    let mut total_count = None;
    let mut archived = BTreeMap::new();
    for page_number in 1..=MAX_REPOSITORY_PAGES {
        let response = http
            .get(&installation_repository_page_url(page_number), &headers)
            .await?;
        if response.status != 200 {
            return Ok(Listing::GithubUnavailable);
        }
        let page: ListedRepositoryPage = serde_json::from_slice(&response.body)
            .map_err(|error| RefreshError::Decode(error.to_string()))?;
        let total = *total_count.get_or_insert(page.total_count);
        if total > MAX_INSTALLATION_REPOSITORIES {
            return Ok(Listing::InstallationTooLarge);
        }
        // GitHub may leave the selection out of repository pages.
        if total != page.total_count
            || page
                .repository_selection
                .is_some_and(|value| value != selection)
            || (page.repositories.is_empty() && archived.len() < total)
        {
            return Ok(Listing::GithubUnavailable);
        }
        for entry in page.repositories {
            // A repeated name means that a page boundary moved, so another one may be missing.
            if archived
                .insert(entry.full_name.to_ascii_lowercase(), entry.archived)
                .is_some()
            {
                return Ok(Listing::GithubUnavailable);
            }
        }
        if archived.len() > total {
            return Ok(Listing::GithubUnavailable);
        }
        if archived.len() == total {
            return Ok(Listing::Complete {
                archived,
                installation_permissions: token.installation_permissions,
            });
        }
    }
    Ok(Listing::GithubUnavailable)
}

/// Which ASN.1 container a private-key PEM carries, decided by its armour label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyEncoding {
    /// `-----BEGIN PRIVATE KEY-----`
    Pkcs8,
    /// `-----BEGIN RSA PRIVATE KEY-----`
    Pkcs1,
}

/// Decode a private-key PEM, accepting BOTH containers GitHub and OpenSSL emit.
///
/// THE DEFAULT GITHUB HANDS YOU IS PKCS#1, AND ONLY PKCS#1. "Generate a private key"
/// on an App's settings page downloads `-----BEGIN RSA PRIVATE KEY-----`. Accepting
/// only PKCS#8 therefore rejects every key an operator can actually obtain, while
/// passing every test written with a key made by `openssl genpkey` (whose default IS
/// PKCS#8). Measured, not assumed: 21 real App keys deposited across the fleet all
/// failed here with a decode error before any HTTP call.
///
/// The armour label is the discriminator, and it is reliable: the two containers are
/// different ASN.1 structures and the label names which one follows. `ring` parses each
/// with a different constructor, so the caller must know which it has -- hence returning
/// the encoding rather than silently normalising.
///
/// NOT SOLVED WITH DOCUMENTATION. Telling operators to run `openssl pkcs8 -topk8` first
/// would work and is what most projects do; it also means every future deposit is one
/// forgotten step away from a credential that decodes as garbage hours later. The vault
/// takes the key the platform issues.
fn private_key_der_from_pem(pem: &str) -> Result<(KeyEncoding, Vec<u8>), RefreshError> {
    let encoding = if pem.contains("-----BEGIN PRIVATE KEY-----") {
        KeyEncoding::Pkcs8
    } else if pem.contains("-----BEGIN RSA PRIVATE KEY-----") {
        KeyEncoding::Pkcs1
    } else {
        // Name what WAS found rather than only what was wanted -- an EC or encrypted key
        // pasted here should say so, not produce a generic "must be PEM".
        let found = pem
            .lines()
            .find(|line| line.starts_with("-----BEGIN"))
            .unwrap_or("no PEM armour at all");
        return Err(RefreshError::Decode(format!(
            "GitHub App private key must be an RSA PEM (PKCS#1 or PKCS#8); found: {found}"
        )));
    };
    let encoded: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| RefreshError::Decode(format!("decode GitHub App key PEM: {error}")))?;
    Ok((encoding, der))
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "github_app_narrowed_tests.rs"]
mod narrowed_tests;

#[cfg(test)]
#[path = "github_app_repository_tests.rs"]
mod repository_tests;

#[cfg(test)]
mod tests {
    // `base64::Engine` is deliberately NOT imported here: the parent module imports it
    // and `use super::*` below brings it in, so an explicit one is redundant. The
    // decode call further down proves it is still in scope -- if this comment is ever
    // wrong, that call stops compiling rather than silently degrading.
    use ring::signature;
    use serde_json::Value;

    use super::*;
    use crate::refresh_adapters::fixture::FixtureTransport;

    const JWT_NOW_SECS: i64 = 1_700_000_000;
    const RECORDED_INSTALLATION_ID: u64 = 154_356_189;
    const RECORDED_EXPIRY_MS: i64 = 1_786_961_937_000;
    const TEST_PRIVATE_KEY: &str =
        include_str!("../../../credentials-core/tests/fixtures/github_app/test_private_key.pem");
    const TEST_PUBLIC_KEY: &[u8] =
        include_bytes!("../../../credentials-core/tests/fixtures/github_app/test_public_key.der");
    const RECORDED_APP: &[u8] =
        include_bytes!("../../../credentials-core/tests/fixtures/github_app/app.json");
    const RECORDED_INSTALLATIONS: &[u8] =
        include_bytes!("../../../credentials-core/tests/fixtures/github_app/installations.json");
    const RECORDED_ACCESS_TOKENS: &[u8] =
        include_bytes!("../../../credentials-core/tests/fixtures/github_app/access_tokens.json");

    #[test]
    fn public_app_key_check_accepts_both_rsa_encodings() {
        let pkcs1 = include_str!(
            "../../../credentials-core/tests/fixtures/github_app/test_private_key_pkcs1.pem"
        );
        assert!(GithubAppAdapter::valid_private_key_pem(TEST_PRIVATE_KEY));
        assert!(GithubAppAdapter::valid_private_key_pem(pkcs1));
        assert!(!GithubAppAdapter::valid_private_key_pem(
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"
        ));
    }

    #[test]
    fn public_app_jwt_builder_uses_the_same_signer_and_flattens_key_errors() {
        let mut cred = credential();
        let jwt = GithubAppAdapter::build_app_jwt(&cred, JWT_NOW_SECS).unwrap();
        let (input, signature) = jwt.rsplit_once('.').unwrap();
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(signature)
            .unwrap();
        signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, TEST_PUBLIC_KEY)
            .verify(input.as_bytes(), &signature)
            .unwrap();
        cred.refresh_token = "-----BEGIN armour-canary-----\nAAAA\n-----END armour-canary-----"
            .to_owned()
            .into();
        let error = GithubAppAdapter::build_app_jwt(&cred, JWT_NOW_SECS).unwrap_err();
        assert!(
            matches!(error, RefreshError::Decode(message) if message == "could not sign GitHub App JWT")
        );
    }

    #[tokio::test]
    async fn suspended_installation_token_exchange_requires_operator_repair() {
        for message in [
            "This installation has been suspended",
            "This installation has been SUSPENDED",
        ] {
            let body = serde_json::to_vec(&serde_json::json!({"message": message})).unwrap();
            let http = fixture_transport(vec![(200, RECORDED_INSTALLATIONS), (403, &body)]);
            assert!(matches!(
                GithubAppAdapter::new()
                    .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
                    .await,
                Err(RefreshError::InvalidGrant(_))
            ));
        }
    }

    #[tokio::test]
    async fn primary_rate_limit_at_token_exchange_remains_transient() {
        let http = fixture_transport(vec![
            (200, RECORDED_INSTALLATIONS),
            (
                403,
                br#"{"message":"API rate limit exceeded for 192.0.2.1."}"#,
            ),
        ]);
        assert!(matches!(
            GithubAppAdapter::new()
                .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
                .await,
            Err(RefreshError::Status(403, _))
        ));
    }

    #[tokio::test]
    async fn secondary_rate_limit_at_token_exchange_remains_transient() {
        let http = fixture_transport(vec![(200, RECORDED_INSTALLATIONS), (403, br#"{"message":"You have exceeded a secondary rate limit. Please wait a few minutes before you try again."}"#)]);
        assert!(matches!(
            GithubAppAdapter::new()
                .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
                .await,
            Err(RefreshError::Status(403, _))
        ));
    }

    #[tokio::test]
    async fn suspension_must_be_in_a_parsed_message_field() {
        for body in [
            b"suspended".as_slice(),
            br#"{"detail":"suspended","message":"Request forbidden"}"#,
            br#"{"message":{"detail":"suspended"}}"#,
            b"{}",
        ] {
            let http = fixture_transport(vec![(200, RECORDED_INSTALLATIONS), (403, body)]);
            assert!(matches!(
                GithubAppAdapter::new()
                    .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
                    .await,
                Err(RefreshError::Status(403, _))
            ));
        }
    }

    #[tokio::test]
    async fn later_installation_ambiguity_is_not_hidden_by_previous_mint() {
        let mut installations: Vec<Value> = serde_json::from_slice(RECORDED_INSTALLATIONS).unwrap();
        let mut second = installations[0].clone();
        second["id"] = serde_json::json!(999);
        installations.push(second);
        let body = serde_json::to_vec(&installations).unwrap();
        let http = fixture_transport(vec![
            (200, RECORDED_INSTALLATIONS),
            (201, RECORDED_ACCESS_TOKENS),
            (200, &body),
        ]);
        let adapter = GithubAppAdapter::new();
        adapter
            .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
            .await
            .unwrap();
        assert!(matches!(
            adapter
                .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
                .await,
            Err(RefreshError::InvalidGrant(_))
        ));
        assert_eq!(http.requests().len(), 3);
    }

    fn recorded_client_id() -> String {
        serde_json::from_slice::<Value>(RECORDED_APP).unwrap()["client_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn credential() -> OAuthCredential {
        OAuthCredential {
            access_token: String::new().into(),
            refresh_token: TEST_PRIVATE_KEY.to_string().into(),
            expires_at_ms: Some(0),
            token_url: String::new(),
            client_id: Some(recorded_client_id()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        }
    }

    fn jwt_parts(jwt: &str) -> (Value, Value, Vec<u8>, String) {
        let mut parts = jwt.split('.');
        let header = parts.next().unwrap();
        let claims = parts.next().unwrap();
        let signature = parts.next().unwrap();
        assert!(parts.next().is_none(), "JWT has exactly three segments");
        let decode = |value: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value)
                .unwrap()
        };
        (
            serde_json::from_slice(&decode(header)).unwrap(),
            serde_json::from_slice(&decode(claims)).unwrap(),
            decode(signature),
            format!("{header}.{claims}"),
        )
    }

    fn fixture_transport(responses: Vec<(u16, &[u8])>) -> FixtureTransport {
        FixtureTransport::new(
            responses
                .into_iter()
                .map(|(status, body)| {
                    Ok(super::super::HttpResponse {
                        status,
                        body: body.to_vec(),
                    })
                })
                .collect(),
        )
    }

    #[tokio::test]
    async fn github_app_slug_mismatch_refuses_before_token_exchange() {
        let http = fixture_transport(vec![
            (200, RECORDED_INSTALLATIONS),
            (201, RECORDED_ACCESS_TOKENS),
        ]);
        let error = GithubAppAdapter::new()
            .refresh_for_record("github_app:wrong-name", &credential(), &http)
            .await
            .expect_err("a record with the wrong slug cannot mint");
        match error {
            RefreshError::InvalidGrant(message) => assert_eq!(
                message,
                "the App's GitHub slug is `plex-alfonso` but this record is \
                 `github_app:wrong-name`; deposit it again as `github_app:plex-alfonso`"
            ),
            other => panic!("a slug mismatch needs operator repair: {other:?}"),
        }
        assert_eq!(http.requests().len(), 1, "no token request may be sent");
    }

    #[tokio::test]
    async fn github_app_refresh_without_record_id_refuses_before_network() {
        let http = fixture_transport(vec![]);
        assert!(matches!(
            GithubAppAdapter::new().refresh(&credential(), &http).await,
            Err(RefreshError::Decode(_))
        ));
        assert!(http.requests().is_empty());
    }

    #[tokio::test]
    async fn github_app_selected_installation_without_slug_is_retryable() {
        let mut installations: Vec<Value> = serde_json::from_slice(RECORDED_INSTALLATIONS).unwrap();
        installations[0].as_object_mut().unwrap().remove("app_slug");
        // Missing slugs on unrelated installations must not mask the selected one.
        let mut unrelated = installations[0].clone();
        unrelated["client_id"] = serde_json::json!("another-app");
        installations.push(unrelated);
        let body = serde_json::to_vec(&installations).unwrap();
        let http = fixture_transport(vec![(200, &body)]);
        assert!(matches!(
            GithubAppAdapter::new()
                .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
                .await,
            Err(RefreshError::Decode(_))
        ));
        assert_eq!(http.requests().len(), 1);
    }

    #[tokio::test]
    async fn github_app_matching_slug_mints_despite_unrelated_missing_slug() {
        let mut installations: Vec<Value> = serde_json::from_slice(RECORDED_INSTALLATIONS).unwrap();
        let mut unrelated = installations[0].clone();
        unrelated["client_id"] = serde_json::json!("another-app");
        unrelated.as_object_mut().unwrap().remove("app_slug");
        installations.insert(0, unrelated);
        let body = serde_json::to_vec(&installations).unwrap();
        let http = fixture_transport(vec![(200, &body), (201, RECORDED_ACCESS_TOKENS)]);
        let tokens = GithubAppAdapter::new()
            .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
            .await
            .expect("the selected App's slug matches");
        assert!(!tokens.access_token.expose().is_empty());
        assert_eq!(http.requests().len(), 2);
    }

    /// GitHub's JWT issuer is the App client id, not its still-accepted numeric app id.
    #[test]
    fn an_app_jwt_issuer_is_the_client_id_not_the_numeric_app_id() {
        let cred = credential();
        let jwt = GithubAppAdapter::mint_app_jwt(&cred, JWT_NOW_SECS).unwrap();
        let (_, claims, _, _) = jwt_parts(&jwt);

        assert_eq!(claims["iss"], recorded_client_id());
        assert_ne!(
            claims["iss"], 4_617_236,
            "the issuer is not the numeric app id"
        );
    }

    /// GitHub rejects App JWTs with clock-skewed issuance times or a lifetime over ten minutes.
    #[test]
    fn an_app_jwt_is_backdated_and_expires_within_ten_minutes() {
        let jwt = GithubAppAdapter::mint_app_jwt(&credential(), JWT_NOW_SECS).unwrap();
        let (_, claims, _, _) = jwt_parts(&jwt);

        assert_eq!(claims["iat"], JWT_NOW_SECS - JWT_BACKDATE_SECS);
        assert!(claims["exp"].as_i64().unwrap() > JWT_NOW_SECS);
        assert!(
            claims["exp"].as_i64().unwrap() <= JWT_NOW_SECS + 10 * 60,
            "GitHub refuses App JWTs whose expiry is more than ten minutes ahead"
        );
    }

    /// The JWT advertises and actually carries the RS256 signature GitHub verifies.
    #[test]
    fn an_app_jwt_has_an_rs256_signature_over_its_header_and_claims() {
        let jwt = GithubAppAdapter::mint_app_jwt(&credential(), JWT_NOW_SECS).unwrap();
        let (header, _, signature_bytes, signing_input) = jwt_parts(&jwt);

        assert_eq!(header["alg"], "RS256");
        signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, TEST_PUBLIC_KEY)
            .verify(signing_input.as_bytes(), &signature_bytes)
            .expect("the JWT signature must verify over its compact-JWS signing input");
    }

    /// Discovery chooses the recorded installation and keeps its id out of the durable credential.
    /// An App with no matching installation is UNSERVICEABLE UNTIL A HUMAN ACTS, and
    /// must not be reported as something a retry can fix.
    ///
    /// GitHub authenticates the App JWT and returns a well-formed installations list
    /// that does not contain this App. No retry can change that — someone has to install
    /// it in org settings — and every attempt costs a real App JWT mint against a vendor
    /// budget shared by every holder of that App.
    ///
    /// This was `Decode` (wire class `transient`) until 2026-08-27, so a consumer doing
    /// the CORRECT thing for a transient error retried forever. Found while proving
    /// installation coverage across 23 Apps before a fleet rollout: one failed exactly
    /// here, and its class told the caller to keep trying.
    ///
    /// Asserting the VARIANT rather than the message is the point. The message was
    /// already right and carried no disposition; the variant is what decides whether the
    /// engine latches `needs_reauth` (making it visible in `ck auth list` and health) or
    /// hands the caller a retry instruction.
    #[tokio::test]
    async fn an_app_with_no_installation_needs_a_human_rather_than_a_retry() {
        let adapter = GithubAppAdapter::new();
        // A well-formed list that simply does not contain this App: the shape GitHub
        // returns for an App that exists and is installed nowhere.
        let transport = fixture_transport(vec![(200, b"[]")]);
        let error = adapter
            .refresh_for_record("github_app:plex-alfonso", &credential(), &transport)
            .await
            .expect_err("an App with no installation cannot mint");

        assert!(
            matches!(error, RefreshError::InvalidGrant(_)),
            "no-installation must route to the needs-a-human disposition so the engine \
             latches needs_reauth; got {error:?}. Decode/Transport here means wire class \
             `transient`, and a consumer retrying a permanently uninstallable App spends \
             one App JWT mint per attempt forever"
        );
    }

    /// An App installed on two accounts must refuse, not mint for whichever GitHub lists
    /// first. The second installation is the recorded one with a different id and
    /// account, which is exactly what GitHub returns when the same App is installed
    /// twice: both carry the App's client_id. No token request may be sent, because any
    /// token minted here would be scoped to an account the record never named.
    #[tokio::test]
    async fn an_app_installed_on_two_accounts_refuses_rather_than_picking_one() {
        let mut installations: Vec<serde_json::Value> =
            serde_json::from_slice(RECORDED_INSTALLATIONS).expect("recorded fixture parses");
        let mut second = installations[0].clone();
        second["id"] = serde_json::json!(999_000_001u64);
        second["account"]["login"] = serde_json::json!("someone-else");
        installations.push(second);
        let body = serde_json::to_vec(&installations).unwrap();
        let transport = fixture_transport(vec![(200, body.as_slice())]);

        let error = GithubAppAdapter::new()
            .refresh_for_record("github_app:plex-alfonso", &credential(), &transport)
            .await
            .expect_err("an App on two accounts has no single installation to mint for");

        match &error {
            RefreshError::InvalidGrant(message) => assert!(
                message.contains("installed on 2 accounts"),
                "the refusal must name the count: {message}"
            ),
            other => panic!("ambiguity needs a human, not a retry; got {other:?}"),
        }
        assert_eq!(
            transport.requests().len(),
            1,
            "only the installations list is fetched; no token may be minted"
        );
    }

    #[tokio::test]
    async fn installation_discovery_is_repeated_without_replacing_the_private_key() {
        let cred = credential();
        let http = fixture_transport(vec![
            (200, RECORDED_INSTALLATIONS),
            (201, RECORDED_ACCESS_TOKENS),
            (200, RECORDED_INSTALLATIONS),
            (201, RECORDED_ACCESS_TOKENS),
        ]);
        let adapter = GithubAppAdapter::new();

        let first = adapter
            .refresh_for_record("github_app:plex-alfonso", &cred, &http)
            .await
            .unwrap();
        let second = adapter
            .refresh_for_record("github_app:plex-alfonso", &cred, &http)
            .await
            .unwrap();

        assert_eq!(first.refresh_token.expose(), TEST_PRIVATE_KEY);
        assert_eq!(second.refresh_token.expose(), TEST_PRIVATE_KEY);
        let requests = http.requests();
        assert_eq!(
            requests.len(),
            4,
            "the second mint rechecks installation discovery"
        );
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].url, INSTALLATIONS_URL);
        assert_eq!(
            requests[1].url,
            format!("{ACCESS_TOKENS_URL_PREFIX}{RECORDED_INSTALLATION_ID}/access_tokens")
        );
        assert_eq!(requests[2].method, "GET");
        assert_eq!(requests[3].method, "POST");
        for request in requests {
            let authorization = request
                .headers
                .iter()
                .find(|(name, _)| name == "Authorization")
                .map(|(_, value)| value)
                .expect("every GitHub request is authenticated by the App JWT");
            assert!(authorization.starts_with("Bearer "));
            assert!(
                !authorization.contains("BEGIN PRIVATE KEY"),
                "only the derived JWT may leave the vault"
            );
        }
    }

    /// The captured 201 body supplies the opaque installation token and absolute expiry.
    /// The key format GitHub ACTUALLY issues must sign, not merely the one our
    /// fixtures were generated with.
    ///
    /// "Generate a private key" on an App's settings page downloads PKCS#1
    /// (`BEGIN RSA PRIVATE KEY`). `openssl genpkey` -- the natural way to make a test
    /// key -- emits PKCS#8. So a PKCS#8-only parser passes every test and rejects every
    /// real key, which is exactly what happened: 21 deposited App keys all failed with a
    /// decode error before any HTTP call.
    ///
    /// Both arms are asserted because accepting only PKCS#1 would be the same defect
    /// mirrored, and a fixture-shaped key must keep working.
    #[test]
    fn both_pem_containers_parse_because_github_issues_the_one_openssl_does_not_default_to() {
        // BOTH FIXTURES ARE VENDORED, and the previous version of this test is why.
        //
        // It generated its PKCS#1 fixture by shelling out to `openssl genrsa 2048` and
        // asserting the container BEFORE reaching the parser. On OpenSSL 3.x `genrsa`
        // emits PKCS#8 (`-traditional` was added in 3.0 precisely because the default
        // flipped), so that assertion was a statement about the local toolchain, not
        // about the code under test.
        //
        // The consequence was worse than a red arm: the assertion died three lines
        // before `private_key_der_from_pem` was first called, so on every OpenSSL 3.x
        // host the PKCS#1 path — THE FORMAT GITHUB ACTUALLY ISSUES — had zero coverage
        // while the suite reported an openssl problem. It ran green on the author's
        // LibreSSL box and red on both CI platforms for days.
        //
        // The irony is the lesson: this test's own docstring says the format GitHub
        // issues must sign, "not merely the one our fixtures were generated with" —
        // and its fixture GENERATION step was itself toolchain-dependent. A fixture
        // built by the machine running the test agrees with that machine.
        let pkcs1 = include_str!(
            "../../../credentials-core/tests/fixtures/github_app/test_private_key_pkcs1.pem"
        );
        assert!(
            pkcs1.contains("BEGIN RSA PRIVATE KEY"),
            "the vendored PKCS#1 fixture must actually be PKCS#1"
        );
        let (encoding, der) = private_key_der_from_pem(pkcs1).expect("PKCS#1 must decode");
        assert_eq!(encoding, KeyEncoding::Pkcs1);
        let from_pkcs1 =
            signature::RsaKeyPair::from_der(&der).expect("PKCS#1 DER must load as a signing key");

        // Vendored for the same reason, before `genpkey` earns its own incident: its
        // default is PKCS#8 today, and a default nobody promised is not a fixture.
        let pkcs8 = include_str!(
            "../../../credentials-core/tests/fixtures/github_app/test_private_key.pem"
        );
        assert!(
            pkcs8.contains("BEGIN PRIVATE KEY"),
            "the vendored PKCS#8 fixture must actually be PKCS#8"
        );
        let (encoding, der) = private_key_der_from_pem(pkcs8).expect("PKCS#8 must decode");
        assert_eq!(encoding, KeyEncoding::Pkcs8);
        let from_pkcs8 =
            signature::RsaKeyPair::from_pkcs8(&der).expect("PKCS#8 DER must load as a signing key");

        // THE PROPERTY WORTH ASSERTING, which the shell-out version could not: the two
        // fixtures are the SAME KEY in different containers, so a parser that accepted
        // both formats while decoding one of them WRONG would still pass every check
        // above. Container is presentation; the key is identity.
        assert_eq!(
            from_pkcs1.public().as_ref(),
            from_pkcs8.public().as_ref(),
            "both containers hold one key, so both must decode to one public key"
        );

        // A key that is neither must name what it found, so an EC or encrypted key pasted
        // here is diagnosable rather than a generic refusal.
        let err = private_key_der_from_pem(
            "-----BEGIN EC PRIVATE KEY-----\nAA==\n-----END EC PRIVATE KEY-----",
        )
        .expect_err("an EC key must be refused");
        assert!(
            format!("{err}").contains("EC PRIVATE KEY"),
            "the refusal must name what was found; got {err}"
        );
    }

    /// EVERY GitHub call must carry a User-Agent, on the wire, not in a constant.
    ///
    /// GitHub's REST API refuses a request without one -- `403 "Request forbidden by
    /// administrative rules. Please make sure your request has a User-Agent header"` --
    /// and `reqwest` sends none unless configured. A peer lost hours to exactly this on
    /// 2026-08-17: five hypotheses eliminated from the outside because a bare 403 is
    /// compatible with all of them, and the body named the cause in one line.
    ///
    /// WHY OUR SUCCESS DOES NOT PROVE OUR SAFETY, which is the reason this test exists:
    /// enforcement VARIES BY ENDPOINT on this vendor. GitHub's MCP surface does not
    /// enforce it, and the peer's REST path did. So an adapter can pass every live call
    /// it happens to make today and fail the moment it reaches a stricter endpoint --
    /// installation discovery and the token exchange are two different paths, and this
    /// asserts BOTH rather than trusting that a shared helper stays shared.
    ///
    /// Asserted on the CAPTURED REQUEST, never on the constant: a test that reads
    /// `USER_AGENT` proves a value is stored, not that a vendor would see it.
    #[tokio::test]
    async fn every_github_request_carries_a_user_agent_because_the_api_refuses_without_one() {
        let http = fixture_transport(vec![
            (200, RECORDED_INSTALLATIONS),
            (201, RECORDED_ACCESS_TOKENS),
        ]);
        let adapter = GithubAppAdapter::new();
        let _ = adapter
            .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
            .await;

        let requests = http.requests();
        assert!(
            requests.len() >= 2,
            "expected discovery AND exchange to be attempted; got {}",
            requests.len()
        );
        for request in requests.iter() {
            let ua = request
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"));
            assert!(
                ua.is_some(),
                "no User-Agent on {} -- GitHub answers 403 with an administrative-rules \
                 message, which is indistinguishable from a permission refusal",
                request.url
            );
            assert!(
                !ua.expect("checked").1.is_empty(),
                "an empty User-Agent is refused the same as a missing one: {}",
                request.url
            );
        }
    }

    /// A GitHub 401 must be TRANSIENT, never a permanent needs_reauth.
    ///
    /// GitHub returns 401 on an App JWT for a revoked key AND for clock skew. Only the
    /// first is permanent, and nothing in the response distinguishes them -- so the
    /// classification has to take the recoverable reading. InvalidGrant here would flip
    /// a healthy App to needs_reauth on a clock blip: serving stops, and only an
    /// operator re-deposit clears it.
    #[tokio::test]
    async fn a_github_401_is_transient_because_clock_skew_also_produces_one() {
        let http = fixture_transport(vec![(
            401,
            br#"{"message":"A JSON web token could not be decoded"}"#,
        )]);
        let adapter = GithubAppAdapter::new();
        let err = adapter
            .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
            .await
            .expect_err("a 401 must fail the refresh");
        assert!(
            !matches!(err, RefreshError::InvalidGrant(_)),
            "a bare 401 is not the provider declaring the key dead; got {err:?}"
        );
        assert!(
            matches!(err, RefreshError::Status(401, _)),
            "expected a transient status error carrying the code; got {err:?}"
        );
    }

    #[tokio::test]
    async fn a_recorded_installation_token_response_sets_token_and_expiry() {
        let http = fixture_transport(vec![
            (200, RECORDED_INSTALLATIONS),
            (201, RECORDED_ACCESS_TOKENS),
        ]);
        let tokens = GithubAppAdapter::new()
            .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
            .await
            .unwrap();

        assert_eq!(tokens.access_token.expose(), "ghs_4617...MASKED_LIVE_TOKEN");
        assert!(
            tokens.access_token.expose().is_ascii(),
            "installation tokens are header-safe ASCII"
        );
        assert_eq!(tokens.expires_at_ms, Some(RECORDED_EXPIRY_MS));
        assert_eq!(
            tokens.github_app_permissions,
            Some(BTreeMap::from([
                ("contents".to_string(), "read".to_string()),
                ("issues".to_string(), "write".to_string()),
                ("metadata".to_string(), "read".to_string()),
                ("pull_requests".to_string(), "write".to_string()),
            ])),
            "the recorded grant is canonicalized before the store compares it"
        );
    }

    /// A missing grant is a valid GitHub response, so diagnostic parsing cannot become
    /// part of the token-serving contract. Making `permissions` strict makes this test
    /// fail before a token is returned.
    #[tokio::test]
    async fn a_missing_permissions_key_still_mints_an_installation_token() {
        let http = fixture_transport(vec![
            (200, RECORDED_INSTALLATIONS),
            (
                201,
                br#"{"token":"ghs_without_permissions","expires_at":"2026-08-17T10:18:57Z"}"#,
            ),
        ]);

        let tokens = GithubAppAdapter::new()
            .refresh_for_record("github_app:plex-alfonso", &credential(), &http)
            .await
            .expect("an absent diagnostic field must not discard a valid installation token");
        assert_eq!(tokens.access_token.expose(), "ghs_without_permissions");
        assert_eq!(tokens.expires_at_ms, Some(RECORDED_EXPIRY_MS));
        assert!(
            tokens.github_app_permissions.is_none(),
            "an absent field is unobserved rather than a synthetic empty grant"
        );
    }

    /// The recorded mint body has no inline repository list, so parsing must not require one.
    #[test]
    fn a_recorded_installation_token_without_inline_repositories_is_accepted() {
        let response: InstallationTokenResponse = serde_json::from_slice(RECORDED_ACCESS_TOKENS)
            .expect("an empty or absent repositories list is not a token-mint failure");

        assert_eq!(response.token, "ghs_4617...MASKED_LIVE_TOKEN");
        assert_eq!(response.expires_at, "2026-08-17T10:18:57Z");
    }
}
