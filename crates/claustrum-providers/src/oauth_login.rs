//! Vault-native first-party OAuth login (the authorization-code half of OAuth).
//!
//! The refresh adapters ([`crate::refresh_adapters`]) own the `grant_type=refresh_token`
//! exchange for a credential the vault ALREADY holds. This module owns the OTHER
//! half: minting a brand-new credential by driving an interactive authorization-code
//! login with provider-appropriate authorization-code protection (PKCE for public
//! clients and Google's standard client-secret exchange), so the vault becomes the SOLE custodian of an INDEPENDENT refresh
//! token (its own rotation chain) rather than sharing a chain imported from another
//! custodian. That independence is what structurally eliminates the dual-custody
//! refresh-rotation race: two independently-minted grants for the same account are
//! separate chains and do not invalidate each other.
//!
//! ## The custody boundary
//!
//! This is PURE MECHANISM: PKCE generation, authorize-URL construction, callback
//! parsing, and the code-for-token exchanges over the shared [`HttpTransport`]. It
//! opens NO browser and runs NO inbound redirect listener — the interactive half
//! (opening the URL, capturing the pasted code) belongs to the offline CLI driver,
//! and later the CK app. The vault daemon stays headless. The chosen redirect shape
//! is MANUAL CODE-PASTE (the provider hosts a page that displays the code), so there
//! is zero inbound network surface on either the CLI or the daemon.
//!
//! ## Fidelity
//!
//! The wire shape (authorize params, PKCE method, the exact token-exchange body incl.
//! the non-standard `state` field the provider expects) is pinned against the
//! first-party CortexKit `anthropic-auth` plugin — the working Claude Pro/Max login —
//! not invented here. Provider-specific constants (authorize URL, callback URL,
//! scopes) live with that provider's adapter; this module is provider-agnostic.

use serde::Deserialize;

use crate::encoding::base64url;
use crate::granted_scopes::ReportedScope;
use crate::refresh_adapters::{HttpTransport, RefreshError};

/// A PKCE verifier/challenge pair (RFC 7636, method S256).
#[derive(Debug, Clone)]
pub struct Pkce {
    /// The high-entropy secret sent ONLY in the final token exchange. Never leaves
    /// the process before then; never logged.
    pub verifier: String,
    /// `base64url(sha256(verifier))` — the public value placed in the authorize URL.
    pub challenge: String,
}

/// The PKCE challenge method. The provider (Anthropic Claude Code client) requires
/// S256; the plain method is never used.
pub const CODE_CHALLENGE_METHOD: &str = "S256";

/// Generate a PKCE pair: a 256-bit CSPRNG verifier (base64url, 43 chars, within the
/// RFC 7636 43-128 unreserved-char range) and its SHA-256 challenge.
pub fn generate_pkce() -> Result<Pkce, getrandom::Error> {
    use sha2::{Digest, Sha256};
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)?;
    let verifier = base64url(&bytes);
    let challenge = base64url(&Sha256::digest(verifier.as_bytes()));
    Ok(Pkce {
        verifier,
        challenge,
    })
}

/// Generate the CSPRNG `state` (256 bits, base64url) that binds the authorize
/// request to its callback. Generated INDEPENDENTLY of the verifier (never derived
/// from it) so a leaked state reveals nothing about the verifier.
pub fn generate_state() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)?;
    Ok(base64url(&bytes))
}

/// Build the provider authorize URL the operator opens in a browser: the RFC param
/// set (`client_id`, `response_type=code`, `redirect_uri`, space-joined `scope`,
/// `code_challenge`, `code_challenge_method=S256`, `state`) plus whatever
/// provider-specific `extra_params` the provider's wire requires (Anthropic's
/// non-standard `code=true`; OpenAI's `id_token_add_organizations` etc. — each
/// pinned in that provider's adapter constants).
pub fn build_authorize_url(
    authorize_url: &str,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[&str],
    challenge: &str,
    state: &str,
    extra_params: &[(&str, &str)],
) -> Result<String, url::ParseError> {
    let mut url = url::Url::parse(authorize_url)?;
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in extra_params {
            pairs.append_pair(k, v);
        }
        pairs
            .append_pair("client_id", client_id)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", redirect_uri);
        if !scopes.is_empty() {
            pairs.append_pair("scope", &scopes.join(" "));
        }
        pairs
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", CODE_CHALLENGE_METHOD)
            .append_pair("state", state);
    }
    Ok(url.to_string())
}

/// Build Google's authorization URL for its installed-app flow. Google uses a
/// client secret at the token endpoint but does not use PKCE; state is still
/// generated independently and validated before the code exchange.
pub fn build_authorize_url_google(
    authorize_url: &str,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[&str],
    state: &str,
    extra_params: &[(&str, &str)],
) -> Result<String, url::ParseError> {
    let mut url = url::Url::parse(authorize_url)?;
    {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in extra_params {
            pairs.append_pair(key, value);
        }
        pairs
            .append_pair("client_id", client_id)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", state);
    }
    Ok(url.to_string())
}

/// A parsed authorization callback: the code and the returned state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callback {
    pub code: String,
    pub state: String,
    /// The server that sent this callback, as it names itself (RFC 9207). Only an MCP
    /// sign-in checks it.
    pub iss: Option<String>,
}

/// Collect the callback parameters from a decoded query string.
fn callback_from_pairs<'a>(
    pairs: impl Iterator<Item = (std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>)>,
) -> Option<Callback> {
    let (mut code, mut state, mut iss) = (None, None, None);
    for (key, value) in pairs {
        match key.as_ref() {
            "code" => code = Some(value.into_owned()),
            "state" => state = Some(value.into_owned()),
            // A repeated value names nobody. Keep it as an empty name, which no server
            // has, so that the sign-in is refused.
            "iss" if iss.is_some() => iss = Some(String::new()),
            "iss" => iss = Some(value.into_owned()),
            _ => {}
        }
    }
    Some(Callback {
        code: code?,
        state: state?,
        iss,
    })
}

/// Parse whatever the operator pastes back. Accepts three shapes (mirroring the
/// first-party plugin so any form the provider's callback page presents works):
/// a full callback URL (`?code=..&state=..`), the bare `code#state` fragment the
/// manual page renders, or a raw `code=..&state=..` querystring. Returns `None` if
/// neither a code nor a state can be recovered.
pub fn parse_callback(input: &str) -> Option<Callback> {
    let trimmed = input.trim();

    // 1. A full URL with query params.
    if let Ok(url) = url::Url::parse(trimmed) {
        if let Some(callback) = callback_from_pairs(url.query_pairs()) {
            return Some(callback);
        }
    }

    // 2. The manual `code#state` form.
    if let Some((code, state)) = trimmed.split_once('#') {
        if !code.is_empty() && !state.is_empty() && !code.contains('&') {
            return Some(Callback {
                code: code.to_string(),
                state: state.to_string(),
                iss: None,
            });
        }
    }

    // 3. A bare querystring `code=..&state=..`. Decode percent escapes here too:
    // the loopback listener forwards the raw HTTP request target rather than a
    // parsed URL object.
    callback_from_pairs(url::form_urlencoded::parse(trimmed.as_bytes()))
}

/// The tokens minted by a successful login. Same shape as a refresh result, so the
/// caller stores them through the existing `OAuthCredential`/`VaultRecord` path.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at_ms: Option<i64>,
    /// The OIDC id_token, when the provider issues one (OpenAI does; Anthropic does
    /// not). Carried so the caller can read identity claims (e.g. the ChatGPT account
    /// id) — never stored in the credential record.
    pub id_token: Option<String>,
    /// Non-secret account identity disclosed by the exchange response itself
    /// (Anthropic inlines `account`/`organization` blocks; form-wire providers leave
    /// this empty and identity comes from id_token claims instead).
    pub account: Option<ExchangeAccount>,
    pub organization: Option<ExchangeOrganization>,
    /// What the token reply said about the granted scopes. Read in the exchange that
    /// follows RFC 6749, but only an MCP sign-in records it.
    pub scope: ReportedScope,
}

impl std::fmt::Debug for LoginTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginTokens")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

/// Anthropic always returns a relative lifetime, including when it declines to
/// grant a year. `tokens` keeps a refresh token only for a refreshing login.
#[derive(Debug)]
pub struct AnthropicLoginTokens {
    pub tokens: LoginTokens,
    pub expires_in: i64,
}

/// A login id is either the provider's default or that id with one nonempty label.
pub fn login_id_is_valid(default_id: &str, id: &str) -> bool {
    id == default_id
        || id
            .strip_prefix(default_id)
            .and_then(|rest| rest.strip_prefix(':'))
            .is_some_and(|label| !label.is_empty() && !label.contains(':'))
}

/// The `account` block of Anthropic's token exchange response: the provider-stable
/// account uuid and the login email. Non-secret display/routing metadata.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExchangeAccount {
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub email_address: Option<String>,
}

/// The `organization` block of Anthropic's token exchange response: the workspace
/// the token draws subscription limits from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExchangeOrganization {
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

/// What a person reads when the approval page isn't the entered server's own.
pub(crate) const OTHER_SERVICE_MESSAGE: &str =
    "The sign-in page belongs to another service than the server you entered. Nothing was sent.";

/// What a person reads when an MCP service doesn't let the vault register as a client.
pub const REGISTRATION_REFUSED_MESSAGE: &str =
    "This service only lets in programs it has approved, and CortexKit isn't one of them yet.";

/// A login failure.
#[derive(Debug)]
pub enum LoginError {
    /// The pasted callback could not be parsed into a code+state pair.
    Unparseable,
    /// The returned state did not match the state we generated — a forged or
    /// stale callback; the exchange is refused BEFORE any network call.
    StateMismatch,
    /// The callback came from another server than the one this sign-in was started
    /// with, or doesn't say which although that server always says it. The code is not
    /// sent to anyone.
    OtherService,
    /// An MCP service refused to register the vault as a client, with this HTTP status.
    RegistrationRefused(u16),
    /// A transport/HTTP error reaching the token endpoint.
    Transport(String),
    /// The token endpoint returned a non-success status and a safe diagnostic.
    Status(u16, String),
    /// A success status with an undecodable body.
    Decode(String),
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoginError::Unparseable => {
                write!(f, "could not parse the pasted authorization callback")
            }
            LoginError::StateMismatch => {
                write!(f, "authorization state mismatch (forged or stale callback)")
            }
            LoginError::OtherService => f.write_str(OTHER_SERVICE_MESSAGE),
            LoginError::RegistrationRefused(status) => {
                write!(f, "{REGISTRATION_REFUSED_MESSAGE} (HTTP {status})")
            }
            LoginError::Transport(m) => write!(f, "login transport error: {m}"),
            LoginError::Status(code, m) => {
                write!(
                    f,
                    "login token exchange failed ({code}): {}",
                    m.escape_debug()
                )
            }
            LoginError::Decode(m) => write!(f, "login response decode error: {m}"),
        }
    }
}

impl std::error::Error for LoginError {}

impl From<RefreshError> for LoginError {
    fn from(e: RefreshError) -> Self {
        LoginError::Transport(e.to_string())
    }
}

/// Anthropic's authorization-code reply. Both token fields and the integer
/// lifetime must be present. The refresh token is only used on a fallback grant.
/// The lifetime is read strictly here, unlike in every other token reply, because it
/// decides which kind of login is stored; a refused sign-in can simply be repeated.
#[derive(Deserialize)]
struct ExchangeResponseBody {
    access_token: String,
    refresh_token: String,
    expires_in: i64,
    #[serde(default)]
    account: Option<ExchangeAccount>,
    #[serde(default)]
    organization: Option<ExchangeOrganization>,
}

/// The success response body of the STANDARD (RFC 6749/7636) form-encoded exchange
/// (OpenAI Codex). `id_token` is present for OIDC providers; `expires_in` is not
/// guaranteed by the official Codex browser flow, so it is optional.
#[derive(Deserialize)]
struct FormExchangeResponseBody {
    access_token: String,
    refresh_token: String,
    #[serde(default, deserialize_with = "read_expires_in")]
    expires_in: Option<i64>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    scope: ReportedScope,
}

fn decode_exchange_response<T: serde::de::DeserializeOwned>(
    response: crate::refresh_adapters::HttpResponse,
) -> Result<T, LoginError> {
    if response.status != 200 {
        // Provider diagnostics may repeat the callback code or the verifier.
        let code = serde_json::from_slice::<serde_json::Value>(&response.body)
            .ok()
            .and_then(|body| {
                match body["error"]
                    .as_str()
                    .or_else(|| body["error"]["code"].as_str())
                {
                    Some(
                        code @ ("invalid_request"
                        | "invalid_client"
                        | "invalid_grant"
                        | "unauthorized_client"
                        | "unsupported_grant_type"
                        | "invalid_scope"
                        | "access_denied"
                        | "server_error"
                        | "temporarily_unavailable"),
                    ) => Some(code.to_owned()),
                    _ => None,
                }
            });
        return Err(LoginError::Status(
            response.status,
            code.unwrap_or_else(|| "provider rejected the exchange".into()),
        ));
    }
    serde_json::from_slice(&response.body).map_err(|_| {
        LoginError::Decode(format!(
            "HTTP {} reply did not contain valid token data",
            response.status
        ))
    })
}

const ANTHROPIC_REQUESTED_LIFETIME_SECS: i64 = 365 * 24 * 60 * 60;
const ANTHROPIC_LONG_LIVED_MIN_SECS: i64 = 300 * 24 * 60 * 60;

/// Validate the callback's state against the expected state, then exchange the code
/// for tokens at the provider's token endpoint. State is checked BEFORE the network
/// call so a mismatched callback never reaches the provider.
///
/// The Anthropic JSON exchange includes the non-standard `state` field and
/// requests a one-year lifetime. Expiry is anchored to the exchange clock.
#[allow(clippy::too_many_arguments)]
pub async fn exchange_authorization_code(
    http: &dyn HttpTransport,
    token_url: &str,
    client_id: &str,
    redirect_uri: &str,
    callback: &Callback,
    expected_state: &str,
    verifier: &str,
    now_ms: i64,
) -> Result<AnthropicLoginTokens, LoginError> {
    if !states_equal(&callback.state, expected_state) {
        return Err(LoginError::StateMismatch);
    }

    let body = serde_json::json!({
        "code": callback.code,
        "state": callback.state,
        "grant_type": "authorization_code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
        "expires_in": ANTHROPIC_REQUESTED_LIFETIME_SECS,
    });
    let body = serde_json::to_vec(&body).expect("serializing a fixed-shape json body never fails");

    let resp = http.post(token_url, &[], "application/json", body).await?;

    let parsed: ExchangeResponseBody = decode_exchange_response(resp)?;

    let expires_in = parsed.expires_in;
    let long_lived_deadline = (expires_in >= ANTHROPIC_LONG_LIVED_MIN_SECS)
        .then(|| expires_in.checked_mul(1000)?.checked_add(now_ms))
        .flatten();
    let (refresh_token, expires_at_ms) = if let Some(deadline) = long_lived_deadline {
        if parsed.access_token.is_empty() {
            return Err(LoginError::Decode(
                "long-lived login has no access token".into(),
            ));
        }
        (String::new(), Some(deadline))
    } else {
        if parsed.refresh_token.is_empty() {
            return Err(LoginError::Decode(
                "refreshing login has no refresh token".into(),
            ));
        }
        (
            parsed.refresh_token,
            relative_expiry_ms(now_ms, Some(expires_in)),
        )
    };

    Ok(AnthropicLoginTokens {
        tokens: LoginTokens {
            access_token: parsed.access_token,
            refresh_token,
            expires_at_ms,
            // Anthropic sends identity in the account/organization blocks, not an id_token.
            id_token: None,
            account: parsed.account,
            organization: parsed.organization,
            scope: Default::default(),
        },
        expires_in,
    })
}

/// The STANDARD authorization-code exchange (RFC 6749 + 7636): form-encoded body
/// `grant_type=authorization_code&code&redirect_uri&client_id&code_verifier`, NO
/// non-standard `state` field in the body (state is still validated here, before the
/// network call). This is the wire the official OpenAI Codex CLI uses; providers that
/// deviate (Anthropic's JSON body with an embedded `state`) use
/// [`exchange_authorization_code`] instead.
///
/// `extra_body` appends provider-specific form fields after the standard set. OpenAI
/// passes none (byte-identical to the RFC body); xAI passes `code_challenge` +
/// `code_challenge_method` because its public-client token endpoint expects the
/// challenge echoed alongside the verifier (matching the Grok CLI / Hermes flow).
#[allow(clippy::too_many_arguments)]
pub async fn exchange_authorization_code_form(
    http: &dyn HttpTransport,
    token_url: &str,
    client_id: &str,
    redirect_uri: &str,
    callback: &Callback,
    expected_state: &str,
    verifier: &str,
    extra_body: &[(&str, &str)],
    now_ms: i64,
) -> Result<LoginTokens, LoginError> {
    let parsed: FormExchangeResponseBody = exchange_form_response(
        http,
        token_url,
        FormClientAuth::Public(client_id),
        redirect_uri,
        callback,
        expected_state,
        verifier,
        extra_body,
        &[],
    )
    .await?;
    Ok(LoginTokens {
        access_token: parsed.access_token,
        refresh_token: parsed.refresh_token,
        expires_at_ms: relative_expiry_ms(now_ms, parsed.expires_in),
        id_token: parsed.id_token,
        account: None,
        organization: None,
        scope: parsed.scope,
    })
}

pub(crate) enum FormClientAuth<'a> {
    Public(&'a str),
    Basic(&'a str),
    Post(&'a str, &'a str),
}

pub(crate) fn basic_client_auth(
    client_id: &str,
    secret: &crate::secret::SecretString,
) -> crate::secret::SecretString {
    use crate::secret::SecretString;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    // RFC 6749 encodes each credential as a form value before Basic auth.
    let secret: SecretString = url::form_urlencoded::byte_serialize(secret.expose().as_bytes())
        .collect::<String>()
        .into();
    let pair: SecretString = format!(
        "{}:{}",
        url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect::<String>(),
        secret.expose()
    )
    .into();
    let mut header = String::from("Basic ");
    STANDARD.encode_string(pair.expose().as_bytes(), &mut header);
    header.into()
}

impl<'a> FormClientAuth<'a> {
    pub(crate) fn apply(
        self,
        fields: &mut Vec<(&'a str, &'a str)>,
        headers: &mut Vec<(&'a str, &'a str)>,
    ) {
        match self {
            Self::Public(client_id) => fields.push(("client_id", client_id)),
            Self::Basic(header) => headers.push(("Authorization", header)),
            Self::Post(client_id, secret) => {
                fields.extend([("client_id", client_id), ("client_secret", secret)])
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn exchange_form_response<T: serde::de::DeserializeOwned>(
    http: &dyn HttpTransport,
    token_url: &str,
    client_auth: FormClientAuth<'_>,
    redirect_uri: &str,
    callback: &Callback,
    expected_state: &str,
    verifier: &str,
    extra_body: &[(&str, &str)],
    extra_headers: &[(&str, &str)],
) -> Result<T, LoginError> {
    if !states_equal(&callback.state, expected_state) {
        return Err(LoginError::StateMismatch);
    }

    let mut fields: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", callback.code.as_str()),
        ("redirect_uri", redirect_uri),
    ];
    let mut headers = extra_headers.to_vec();
    client_auth.apply(&mut fields, &mut headers);
    fields.push(("code_verifier", verifier));
    fields.extend_from_slice(extra_body);
    let body = crate::refresh_adapters::form_urlencode(&fields);

    let resp = http
        .post(
            token_url,
            &headers,
            "application/x-www-form-urlencoded",
            body.into_bytes(),
        )
        .await?;

    decode_exchange_response(resp)
}

/// Google's non-PKCE authorization-code exchange. Google requires the public
/// installed-app `client_secret` in this form body; unlike the generic form
/// helper, this wire deliberately carries no `code_verifier`, `state`, or extra
/// fields. State is checked before the first network call.
#[allow(clippy::too_many_arguments)]
pub async fn exchange_authorization_code_google(
    http: &dyn HttpTransport,
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    redirect_uri: &str,
    callback: &Callback,
    expected_state: &str,
    now_ms: i64,
) -> Result<LoginTokens, LoginError> {
    if !states_equal(&callback.state, expected_state) {
        return Err(LoginError::StateMismatch);
    }

    let body = crate::refresh_adapters::form_urlencode(&[
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("code", callback.code.as_str()),
        ("grant_type", "authorization_code"),
        ("redirect_uri", redirect_uri),
    ]);
    let resp = http
        .post(
            token_url,
            &[],
            "application/x-www-form-urlencoded",
            body.into_bytes(),
        )
        .await?;

    if resp.status != 200 {
        return Err(LoginError::Status(
            resp.status,
            "Google token endpoint rejected the authorization code".into(),
        ));
    }

    let parsed: FormExchangeResponseBody =
        serde_json::from_slice(&resp.body).map_err(|e| LoginError::Decode(e.to_string()))?;
    let expires_in = parsed
        .expires_in
        .ok_or_else(|| LoginError::Decode("Google token response omitted expires_in".into()))?;
    Ok(LoginTokens {
        access_token: parsed.access_token,
        refresh_token: parsed.refresh_token,
        expires_at_ms: relative_expiry_ms(now_ms, Some(expires_in)),
        id_token: parsed.id_token,
        account: None,
        organization: None,
        scope: Default::default(),
    })
}

/// Compare callback state without data-dependent early exits for equal-length values.
pub fn states_equal(actual: &str, expected: &str) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(actual.as_bytes().ct_eq(expected.as_bytes()))
}

// THRESHOLD: read a lifetime written as a fraction only below 30,000 years. No token
// lasts that long, and larger values can't be converted to whole seconds exactly.
const MAX_FRACTIONAL_SECONDS: f64 = 1e12;

/// Read `expires_in` from a token reply as whole seconds. It should be a number, but some
/// services send a fraction or numeric text. Anything else means that the lifetime is
/// unknown. It never fails: the tokens beside it work without it, and refusing the reply
/// would throw away a refresh token that the service has already replaced.
pub(crate) fn read_expires_in<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<i64>, D::Error> {
    let text = match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(text) => text,
        _ => return Ok(None),
    };
    let text = text.trim();
    Ok(text.parse::<i64>().ok().or_else(|| {
        text.parse::<f64>()
            .ok()
            .filter(|seconds| seconds.abs() < MAX_FRACTIONAL_SECONDS)
            .map(|seconds| seconds.floor() as i64)
    }))
}

/// Invalid negative lifetimes are treated as absent, not as already-expired tokens.
pub(crate) fn relative_expiry_ms(now_ms: i64, seconds: Option<i64>) -> Option<i64> {
    seconds
        .filter(|s| *s >= 0)
        .map(|s| now_ms.saturating_add(s.saturating_mul(1000)))
}

/// A non-JWT access token has no decodable expiry, so its expiry remains unknown.
pub fn access_token_expiry_ms(token: &str) -> Option<i64> {
    decode_jwt_claims(token)?
        .get("exp")?
        .as_i64()
        .filter(|s| *s >= 0)
        .map(|s| s.saturating_mul(1000))
}

pub use claustrum_model::oauth::decode_jwt_claims;

fn chatgpt_auth_claims_from_jwt(jwt: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
    decode_jwt_claims(jwt)?
        .get("https://api.openai.com/auth")?
        .as_object()
        .cloned()
}

/// Read the ChatGPT account id out of one JWT's claims: the claim path is
/// `"https://api.openai.com/auth"."chatgpt_account_id"` (verified against the official
/// Codex CLI's token_data.rs). `None` when the token does not carry it.
fn chatgpt_account_id_from_jwt(jwt: &str) -> Option<String> {
    chatgpt_auth_claims_from_jwt(jwt)?
        .get("chatgpt_account_id")?
        .as_str()
        .map(str::to_string)
}

/// Why a ChatGPT token cannot establish a person without guessing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatgptPersonIdError {
    /// A user id is not a nonempty bounded ASCII provider identity.
    InvalidUserId,
    /// `chatgpt_user_id` and its fallback `user_id` disagree.
    UserIdsDiffer,
    /// `chatgpt_account_user_id` is not the exact person/workspace pair.
    AccountUserIdMismatch,
}

/// Whether `value` is acceptable as a ChatGPT person id: a nonempty, bounded ASCII
/// provider identity. Ids parsed from a token and ids another vault sends for a shared
/// login are held to this same rule.
pub fn is_valid_chatgpt_person_id(value: &str) -> bool {
    claustrum_model::record::is_valid_org_id(value)
}

/// Read the per-person ChatGPT id from the same nested claims as the workspace id.
///
/// The access token's top-level `sub` is deliberately not consulted: it names a
/// different OpenAI identity. A present composite claim must exactly agree with the
/// person and workspace; an absent person or malformed token simply establishes no
/// person. The caller adds its credential id to diagnostics, which never belong here
/// because this crate has no logging dependency.
fn chatgpt_person_id_from_jwt(jwt: &str) -> Result<Option<String>, ChatgptPersonIdError> {
    let Some(auth) = chatgpt_auth_claims_from_jwt(jwt) else {
        return Ok(None);
    };
    let claim = |name| auth.get(name).and_then(serde_json::Value::as_str);
    let chatgpt_user_id = claim("chatgpt_user_id");
    let user_id = claim("user_id");
    if [chatgpt_user_id, user_id]
        .into_iter()
        .flatten()
        .any(|id| !is_valid_chatgpt_person_id(id))
    {
        return Err(ChatgptPersonIdError::InvalidUserId);
    }
    if chatgpt_user_id
        .zip(user_id)
        .is_some_and(|(preferred, fallback)| preferred != fallback)
    {
        return Err(ChatgptPersonIdError::UserIdsDiffer);
    }
    let person = chatgpt_user_id.or(user_id);
    if let Some(account_user) = claim("chatgpt_account_user_id") {
        let agrees = match (person, claim("chatgpt_account_id")) {
            (Some(person), Some(account)) => account_user == format!("{person}__{account}"),
            _ => false,
        };
        if !agrees {
            return Err(ChatgptPersonIdError::AccountUserIdMismatch);
        }
    }
    Ok(person.map(str::to_owned))
}

/// The per-provider person-identity claim table. Only OpenAI/ChatGPT has a person
/// distinct from its workspace account; other adapters establish no person here.
pub fn person_id_for_adapter(
    adapter: &str,
    access_token: &str,
) -> Result<Option<String>, ChatgptPersonIdError> {
    match adapter {
        "openai" => chatgpt_person_id_from_jwt(access_token),
        _ => Ok(None),
    }
}

/// Read the xAI account id out of one JWT's claims: `sub`, the xAI user the token acts
/// as. Its `principal_id` claim carries the same value. `team_id` is deliberately not
/// used: one user can hold logins in several teams, and the account the vault reports
/// is the signed-in user, as it is for Anthropic. `None` when `sub` is absent or empty.
fn xai_account_id_from_jwt(jwt: &str) -> Option<String> {
    decode_jwt_claims(jwt)?
        .get("sub")?
        .as_str()
        .filter(|sub| !sub.is_empty())
        .map(str::to_string)
}

/// Extract the ChatGPT account id from a freshly-minted OpenAI token set. Tries the
/// id_token first (the official browser-flow source), then the access token — the same
/// fallback order the ecosystem uses. Used at login time to sanity-warn the operator.
pub fn extract_chatgpt_account_id(tokens: &LoginTokens) -> Option<String> {
    tokens
        .id_token
        .as_deref()
        .and_then(chatgpt_account_id_from_jwt)
        .or_else(|| chatgpt_account_id_from_jwt(&tokens.access_token))
}

/// The per-provider account-identity claim table: given a credential's stored refresh
/// adapter and the access token being served, return the NON-SECRET provider account id
/// (the identity the token executes under), or `None` when the adapter has no known
/// account claim or the token does not carry one.
///
/// This is the single home for provider claim-path knowledge, so a consumer never
/// re-implements JWT extraction. Parse-live (from the exact token being served) rather
/// than persisted, so the returned id always matches the served token with no migration
/// or drift between a stored column and a refreshed token. Like [`decode_jwt_claims`] it
/// only reads non-secret metadata from a TLS-delivered token; never an authz decision.
///
/// Providers are keyed by the adapter name [`crate::credential_id::default_refresh_adapter`]
/// stores on the record. `openai` covers both `chatgpt:openai` and `oauth:openai` (a
/// plain oauth:openai token simply carries no chatgpt_account_id claim → `None`). Add a
/// provider row here when a consumer needs its account id.
pub fn account_id_for_adapter(adapter: &str, access_token: &str) -> Option<String> {
    match adapter {
        "openai" => chatgpt_account_id_from_jwt(access_token),
        "xai" => xai_account_id_from_jwt(access_token),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh_adapters::fixture::FixtureTransport;

    #[tokio::test]
    async fn exchange_diagnostics_do_not_echo_provider_body() {
        let callback = Callback {
            code: "synthetic-callback-value".into(),
            state: "state".into(),
            iss: None,
        };
        let verifier = "synthetic-verifier-value";
        for use_form in [false, true] {
            for (status, body, expected) in [
                (
                    400,
                    serde_json::json!({"error":"invalid_grant","error_description":format!("{} {verifier}",callback.code)}),
                    "invalid_grant",
                ),
                (400, serde_json::json!({"error":callback.code}), "400"),
                (
                    200,
                    // A decoder that named the value it couldn't read would repeat it.
                    serde_json::json!(format!("{} {verifier}", callback.code)),
                    "decode error",
                ),
            ] {
                let http = FixtureTransport::ok(status, serde_json::to_vec(&body).unwrap());
                let result = if use_form {
                    exchange_authorization_code_form(
                        &http,
                        "unused",
                        "client",
                        "redirect",
                        &callback,
                        "state",
                        verifier,
                        &[],
                        0,
                    )
                    .await
                    .map(|_| ())
                } else {
                    exchange_authorization_code(
                        &http, "unused", "client", "redirect", &callback, "state", verifier, 0,
                    )
                    .await
                    .map(|_| ())
                };
                let Err(error) = result else {
                    panic!("exchange must fail");
                };
                let message = error.to_string();
                assert!(message.contains(expected));
                assert!(
                    !message.contains(&callback.code),
                    "diagnostic echoed the callback code"
                );
                assert!(
                    !message.contains(verifier),
                    "diagnostic echoed the verifier"
                );
            }
        }
    }

    #[test]
    fn provider_error_controls_are_visible_not_terminal_commands() {
        let error = LoginError::Status(400, "rejected\x1b[2J\nretry".into());
        assert_eq!(
            error.to_string(),
            "login token exchange failed (400): rejected\\u{1b}[2J\\nretry"
        );
    }

    // The Anthropic (Claude Pro/Max) constants, pinned against the first-party
    // anthropic-auth plugin, used to exercise the real wire shape.
    const AUTHORIZE_URL: &str = "https://claude.com/cai/oauth/authorize";
    const TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
    const CALLBACK_URL: &str = "https://platform.claude.com/oauth/code/callback";
    const CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";

    #[test]
    fn pkce_challenge_is_sha256_of_verifier() {
        use sha2::{Digest, Sha256};
        let pkce = generate_pkce().unwrap();
        // The challenge is base64url(sha256(verifier)) — recompute and compare.
        let expected = base64url(&Sha256::digest(pkce.verifier.as_bytes()));
        assert_eq!(pkce.challenge, expected);
        // A 256-bit value base64url-encodes to 43 chars (no padding), within the
        // RFC 7636 43-128 range.
        assert_eq!(pkce.verifier.len(), 43);
    }

    #[test]
    fn state_is_independent_of_verifier() {
        // Two fresh generations differ (CSPRNG), and state is not derived from the
        // verifier: generate a pkce and a state and confirm no relationship.
        let pkce = generate_pkce().unwrap();
        let state = generate_state().unwrap();
        assert_ne!(state, pkce.verifier);
        assert_ne!(state, pkce.challenge);
        assert_eq!(state.len(), 43);
        // Distinct calls yield distinct states.
        assert_ne!(generate_state().unwrap(), generate_state().unwrap());
    }

    #[test]
    fn authorize_url_carries_the_pinned_params() {
        let url = build_authorize_url(
            AUTHORIZE_URL,
            CLIENT_ID,
            CALLBACK_URL,
            crate::refresh_adapters::anthropic::LOGIN_SCOPES,
            "CHALLENGE",
            "STATE123",
            &[("code", "true")],
        )
        .unwrap();
        let parsed = url::Url::parse(&url).unwrap();
        let pairs: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(pairs["code"], "true");
        assert_eq!(pairs["client_id"], CLIENT_ID);
        assert_eq!(pairs["response_type"], "code");
        assert_eq!(pairs["redirect_uri"], CALLBACK_URL);
        assert_eq!(pairs["scope"], "user:profile user:inference");
        assert_eq!(pairs["code_challenge"], "CHALLENGE");
        assert_eq!(pairs["code_challenge_method"], "S256");
        assert_eq!(pairs["state"], "STATE123");
        assert!(parsed.host_str().unwrap().contains("claude.com"));
    }

    #[test]
    fn xai_authorize_url_carries_the_grok_flow_params_and_nonce() {
        use crate::refresh_adapters::xai;
        // Reproduce how the login driver composes xAI's authorize params: the pinned
        // extras (plan + referrer) plus a per-flow nonce appended for the openid scope.
        let mut params: Vec<(&str, &str)> = xai::LOGIN_EXTRA_AUTHORIZE_PARAMS.to_vec();
        params.push(("nonce", "NONCE-xyz"));
        let url = build_authorize_url(
            xai::AUTHORIZE_URL,
            xai::GROK_CLI_CLIENT_ID,
            xai::LOGIN_REDIRECT_URI,
            xai::LOGIN_SCOPES,
            "CHALLENGE",
            "STATE123",
            &params,
        )
        .unwrap();
        let parsed = url::Url::parse(&url).unwrap();
        let pairs: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(parsed.host_str().unwrap(), "auth.x.ai");
        assert_eq!(pairs["client_id"], xai::GROK_CLI_CLIENT_ID);
        assert_eq!(pairs["response_type"], "code");
        assert_eq!(pairs["redirect_uri"], "http://127.0.0.1:56121/callback");
        assert_eq!(pairs["code_challenge_method"], "S256");
        // Load-bearing xAI-specific params for this public client.
        assert_eq!(pairs["plan"], "generic");
        assert_eq!(pairs["referrer"], "hermes-agent");
        assert_eq!(pairs["nonce"], "NONCE-xyz");
        // offline_access is what grants the refresh token; openid drives the nonce.
        let scope = &pairs["scope"];
        assert!(scope.contains("offline_access"), "scope: {scope}");
        assert!(scope.contains("openid"), "scope: {scope}");
        assert!(scope.contains("api:access"), "scope: {scope}");
    }

    #[test]
    fn parse_callback_accepts_hash_form() {
        let cb = parse_callback("  abc123#STATE456  ").unwrap();
        assert_eq!(cb.code, "abc123");
        assert_eq!(cb.state, "STATE456");
    }

    #[test]
    fn parse_callback_accepts_full_url() {
        let cb = parse_callback(
            "https://platform.claude.com/oauth/code/callback?code=abc123&state=STATE456",
        )
        .unwrap();
        assert_eq!(cb.code, "abc123");
        assert_eq!(cb.state, "STATE456");
    }

    #[test]
    fn parse_callback_accepts_bare_querystring() {
        let cb = parse_callback("code=abc123&state=STATE456").unwrap();
        assert_eq!(cb.code, "abc123");
        assert_eq!(cb.state, "STATE456");
        let encoded = parse_callback("code=abc%2F123%2Bxyz&state=STATE%20456").unwrap();
        assert_eq!(encoded.code, "abc/123+xyz");
        assert_eq!(encoded.state, "STATE 456");
    }

    #[test]
    fn parse_callback_keeps_the_name_of_the_answering_server() {
        for prefix in ["http://127.0.0.1:1455/callback?", ""] {
            let iss = |extra: &str| {
                parse_callback(&format!("{prefix}code=abc&state=STATE{extra}"))
                    .unwrap()
                    .iss
            };
            assert_eq!(iss(""), None);
            assert_eq!(
                iss("&iss=https%3A%2F%2Fhonest.test").as_deref(),
                Some("https://honest.test")
            );
            assert_eq!(
                iss("&iss=https%3A%2F%2Fhonest.test&iss=https%3A%2F%2Fevil.test").as_deref(),
                Some(""),
                "two names name nobody"
            );
        }
        assert_eq!(parse_callback("abc#STATE").unwrap().iss, None);
    }

    #[test]
    fn parse_callback_rejects_garbage() {
        assert!(parse_callback("not-a-callback").is_none());
        assert!(parse_callback("").is_none());
    }

    #[tokio::test]
    async fn exchange_rejects_state_mismatch_before_network() {
        // A forged callback (wrong state) must be refused WITHOUT any HTTP call.
        let http = FixtureTransport::new(vec![]); // empty queue: any post() would panic
        let cb = Callback {
            code: "code".into(),
            state: "FORGED".into(),
            iss: None,
        };
        let err = exchange_authorization_code(
            &http,
            TOKEN_URL,
            CLIENT_ID,
            CALLBACK_URL,
            &cb,
            "EXPECTED",
            "verifier",
            1000,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, LoginError::StateMismatch));
        // Proof no network happened: the fixture recorded zero requests.
        assert_eq!(http.requests().len(), 0);
    }

    #[tokio::test]
    async fn exchange_sends_the_pinned_body_and_parses_tokens() {
        // A recorded-shape success response (fidelity: same shape as the refresh
        // response — access_token, refresh_token, expires_in).
        let body = br#"{"access_token":"acc-NEW","refresh_token":"ref-NEW","expires_in":28800}"#;
        let http = FixtureTransport::ok(200, body.to_vec());
        let cb = Callback {
            code: "the-code".into(),
            state: "STATE".into(),
            iss: None,
        };
        let exchange = exchange_authorization_code(
            &http,
            TOKEN_URL,
            CLIENT_ID,
            CALLBACK_URL,
            &cb,
            "STATE",
            "the-verifier",
            1_000_000,
        )
        .await
        .unwrap();

        assert_eq!(exchange.expires_in, 28_800);
        let debug = format!("{exchange:?}");
        assert!(!debug.contains("acc-NEW"), "Debug exposed the access token");
        assert!(
            !debug.contains("ref-NEW"),
            "Debug exposed the refresh token"
        );
        let tokens = exchange.tokens;
        assert_eq!(tokens.access_token, "acc-NEW");
        assert_eq!(tokens.refresh_token, "ref-NEW");
        assert_eq!(tokens.expires_at_ms, Some(1_000_000 + 28_800 * 1000));
        // No identity blocks in the response ⇒ none captured (no fabrication).
        assert!(tokens.account.is_none());
        assert!(tokens.organization.is_none());

        // Pin the JSON field set, including Anthropic's non-standard state and lifetime.
        let reqs = http.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, TOKEN_URL);
        assert_eq!(reqs[0].content_type, "application/json");
        let sent: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(
            sent,
            serde_json::json!({
                "grant_type": "authorization_code",
                "code": "the-code",
                "state": "STATE",
                "client_id": CLIENT_ID,
                "redirect_uri": CALLBACK_URL,
                "code_verifier": "the-verifier",
                "expires_in": 31_536_000,
            })
        );
    }

    #[tokio::test]
    async fn anthropic_grant_switches_to_long_lived_at_300_days() {
        let cb = Callback {
            code: "c".into(),
            state: "STATE".into(),
            iss: None,
        };
        for (seconds, exchange_ms, refresh, deadline) in [
            (25_919_999, 1_755_000_000_000, "ref", 1_780_919_999_000),
            (25_920_000, 1_755_000_000_000, "", 1_780_920_000_000),
            (25_920_000, i64::MAX - 25_920_000_000, "", i64::MAX),
            (25_920_000, i64::MAX - 25_919_999_999, "ref", i64::MAX),
        ] {
            let http = FixtureTransport::ok(
                200,
                serde_json::to_vec(&serde_json::json!({
                    "access_token": "acc", "refresh_token": "ref", "expires_in": seconds,
                }))
                .unwrap(),
            );
            let exchange = exchange_authorization_code(
                &http,
                TOKEN_URL,
                CLIENT_ID,
                CALLBACK_URL,
                &cb,
                "STATE",
                "v",
                exchange_ms,
            )
            .await
            .unwrap();
            assert_eq!(exchange.expires_in, seconds);
            assert_eq!(exchange.tokens.access_token, "acc");
            assert_eq!(exchange.tokens.refresh_token, refresh, "grant: {seconds} s");
            assert_eq!(exchange.tokens.expires_at_ms, Some(deadline));
        }
    }

    #[tokio::test]
    async fn exchange_captures_account_and_organization_identity() {
        // The recorded-shape response WITH Anthropic's inline identity blocks (the
        // shape the claude.ai exchange returns; field names verified against the
        // oh-my-pi reference client). Unknown sub-fields are ignored.
        let body = br#"{"access_token":"acc","refresh_token":"ref","expires_in":3600,
            "account":{"uuid":"acct-uuid-1","email_address":"op@example.com"},
            "organization":{"uuid":"org-uuid-1","name":"op@example.com's Organization"}}"#;
        let http = FixtureTransport::ok(200, body.to_vec());
        let cb = Callback {
            code: "c".into(),
            state: "STATE".into(),
            iss: None,
        };
        let tokens = exchange_authorization_code(
            &http,
            TOKEN_URL,
            CLIENT_ID,
            CALLBACK_URL,
            &cb,
            "STATE",
            "v",
            0,
        )
        .await
        .unwrap();
        let account = tokens.tokens.account.expect("account captured");
        assert_eq!(account.uuid.as_deref(), Some("acct-uuid-1"));
        assert_eq!(account.email_address.as_deref(), Some("op@example.com"));
        let org = tokens.tokens.organization.expect("organization captured");
        assert_eq!(org.name.as_deref(), Some("op@example.com's Organization"));
    }

    #[tokio::test]
    async fn exchange_surfaces_provider_error_status() {
        let http = FixtureTransport::ok(400, br#"{"error":"invalid_grant"}"#.to_vec());
        let cb = Callback {
            code: "code".into(),
            state: "STATE".into(),
            iss: None,
        };
        let err = exchange_authorization_code(
            &http,
            TOKEN_URL,
            CLIENT_ID,
            CALLBACK_URL,
            &cb,
            "STATE",
            "verifier",
            0,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, LoginError::Status(400, _)));
    }

    // ── The STANDARD form-encoded exchange (OpenAI Codex wire) ────────────────

    // The OpenAI Codex login constants, pinned against the first-party openai-auth
    // plugin (same wire as the official codex CLI browser flow).
    const OPENAI_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
    const OPENAI_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
    const OPENAI_REDIRECT: &str = "http://localhost:1455/auth/callback";

    /// Build an unsigned JWT with the given JSON payload (alg is irrelevant — claims
    /// decoding never validates the signature; transport is the trust anchor).
    fn fake_jwt(payload: &serde_json::Value) -> String {
        let header = base64url(br#"{"alg":"none","typ":"JWT"}"#);
        let body = base64url(payload.to_string().as_bytes());
        format!("{header}.{body}.sig")
    }

    #[tokio::test]
    async fn form_exchange_sends_the_rfc_body_and_parses_id_token() {
        let id_token = fake_jwt(&serde_json::json!({
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct-uuid-1" },
            "email": "u@example.com",
        }));
        let body = serde_json::json!({
            "access_token": "acc-OAI",
            "refresh_token": "ref-OAI",
            "id_token": id_token,
        });
        let http = FixtureTransport::ok(200, serde_json::to_vec(&body).unwrap());
        let cb = Callback {
            code: "the-code".into(),
            state: "STATE".into(),
            iss: None,
        };
        let tokens = exchange_authorization_code_form(
            &http,
            OPENAI_TOKEN_URL,
            OPENAI_CLIENT_ID,
            OPENAI_REDIRECT,
            &cb,
            "STATE",
            "the-verifier",
            &[],
            1_000_000,
        )
        .await
        .unwrap();

        assert_eq!(tokens.access_token, "acc-OAI");
        assert_eq!(tokens.refresh_token, "ref-OAI");
        // No expires_in in the official browser-flow response: no stored expiry
        // (the refresh path treats an empty/absent expiry as refresh-on-first-use).
        assert_eq!(tokens.expires_at_ms, None);

        // The EXACT bytes sent: FORM-encoded RFC body, NO non-standard state field.
        let reqs = http.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, OPENAI_TOKEN_URL);
        assert_eq!(reqs[0].content_type, "application/x-www-form-urlencoded");
        let sent = String::from_utf8(reqs[0].body.clone()).unwrap();
        assert!(sent.contains("grant_type=authorization_code"));
        assert!(sent.contains("code=the-code"));
        assert!(sent.contains("client_id=app_EMoamEEZ73f0CkXaXp7hrann"));
        assert!(sent.contains("code_verifier=the-verifier"));
        assert!(sent.contains("redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback"));
        assert!(
            !sent.contains("state="),
            "RFC body must not carry state: {sent}"
        );

        // The account id extracts from the id_token's nested claim path.
        assert_eq!(
            extract_chatgpt_account_id(&tokens).as_deref(),
            Some("acct-uuid-1")
        );
    }

    const XAI_TOKEN_URL: &str = "https://auth.x.ai/oauth2/token";
    const XAI_CLIENT_ID: &str = "b1a00492-073a-47ea-816f-4c329264a828";
    const XAI_REDIRECT: &str = "http://127.0.0.1:56121/callback";

    #[tokio::test]
    async fn xai_form_exchange_echoes_the_pkce_challenge_and_parses_the_bare_refresh() {
        // xAI's public-client token endpoint expects the PKCE challenge echoed in the
        // exchange body (verified against the opencode-grok-auth plugin, which mirrors
        // Hermes Agent's live flow). The refresh token comes back BARE (no packing) and
        // is stored verbatim — the same shape the xAI refresh adapter already sends.
        let body = serde_json::json!({
            "access_token": "acc-XAI",
            "refresh_token": "ref-XAI-bare",
            "expires_in": 3600,
            "token_type": "Bearer",
        });
        let http = FixtureTransport::ok(200, serde_json::to_vec(&body).unwrap());
        let cb = Callback {
            code: "xai-code".into(),
            state: "XSTATE".into(),
            iss: None,
        };
        let tokens = exchange_authorization_code_form(
            &http,
            XAI_TOKEN_URL,
            XAI_CLIENT_ID,
            XAI_REDIRECT,
            &cb,
            "XSTATE",
            "xai-verifier",
            &[
                ("code_challenge", "xai-challenge"),
                ("code_challenge_method", "S256"),
            ],
            2_000_000,
        )
        .await
        .unwrap();

        assert_eq!(tokens.access_token, "acc-XAI");
        assert_eq!(tokens.refresh_token, "ref-XAI-bare");
        assert_eq!(tokens.expires_at_ms, Some(2_000_000 + 3600 * 1000));

        // The EXACT bytes: the standard fields PLUS the echoed challenge, form-encoded,
        // and no non-standard state field.
        let reqs = http.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, XAI_TOKEN_URL);
        assert_eq!(reqs[0].content_type, "application/x-www-form-urlencoded");
        let sent = String::from_utf8(reqs[0].body.clone()).unwrap();
        assert!(sent.contains("grant_type=authorization_code"));
        assert!(sent.contains("code=xai-code"));
        assert!(sent.contains("client_id=b1a00492-073a-47ea-816f-4c329264a828"));
        assert!(sent.contains("code_verifier=xai-verifier"));
        assert!(
            sent.contains("code_challenge=xai-challenge"),
            "xAI exchange must echo the PKCE challenge: {sent}"
        );
        assert!(
            sent.contains("code_challenge_method=S256"),
            "xAI exchange must echo the challenge method: {sent}"
        );
        assert!(
            sent.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A56121%2Fcallback"),
            "redirect must be the loopback callback: {sent}"
        );
        assert!(
            !sent.contains("state="),
            "RFC body must not carry state: {sent}"
        );
    }

    #[tokio::test]
    async fn xai_form_exchange_rejects_state_mismatch_before_network() {
        let http = FixtureTransport::new(vec![]);
        let cb = Callback {
            code: "code".into(),
            state: "FORGED".into(),
            iss: None,
        };
        let err = exchange_authorization_code_form(
            &http,
            XAI_TOKEN_URL,
            XAI_CLIENT_ID,
            XAI_REDIRECT,
            &cb,
            "EXPECTED",
            "verifier",
            &[("code_challenge", "c"), ("code_challenge_method", "S256")],
            0,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, LoginError::StateMismatch));
        assert_eq!(http.requests().len(), 0);
    }

    #[test]
    fn account_id_for_adapter_reads_openai_claim_from_the_served_access_token() {
        // The vault serves the ACCESS token (it persists no id_token), so the account
        // id must resolve from the access token itself — not only the login-time id_token.
        let access = fake_jwt(&serde_json::json!({
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct-served-42" },
            "exp": 4_102_444_800i64,
        }));
        assert_eq!(
            account_id_for_adapter("openai", &access).as_deref(),
            Some("acct-served-42")
        );
    }

    #[test]
    fn account_id_for_adapter_is_none_when_the_openai_token_lacks_the_claim() {
        // A plain oauth:openai token (or any OpenAI token without the ChatGPT claim)
        // yields None rather than a fabricated id.
        let access = fake_jwt(&serde_json::json!({ "sub": "user-1", "exp": 4_102_444_800i64 }));
        assert_eq!(account_id_for_adapter("openai", &access), None);
    }

    #[test]
    fn person_id_for_adapter_reads_chatgpt_user_and_validates_the_workspace_pair() {
        let access = fake_jwt(&serde_json::json!({
            "sub": "different-top-level-subject",
            "https://api.openai.com/auth": {
                "chatgpt_user_id": "person-synthetic-1",
                "user_id": "person-synthetic-1",
                "chatgpt_account_id": "workspace-synthetic-1",
                "chatgpt_account_user_id": "person-synthetic-1__workspace-synthetic-1"
            }
        }));
        assert_eq!(
            person_id_for_adapter("openai", &access),
            Ok(Some("person-synthetic-1".into()))
        );
        assert_eq!(
            account_id_for_adapter("openai", &access).as_deref(),
            Some("workspace-synthetic-1")
        );
    }

    #[test]
    fn person_id_for_adapter_falls_back_to_user_id_without_using_sub() {
        let access = fake_jwt(&serde_json::json!({
            "sub": "different-top-level-subject",
            "https://api.openai.com/auth": {
                "user_id": "person-fallback-synthetic",
                "chatgpt_account_id": "workspace-synthetic-1",
                "chatgpt_account_user_id": "person-fallback-synthetic__workspace-synthetic-1"
            }
        }));
        assert_eq!(
            person_id_for_adapter("openai", &access),
            Ok(Some("person-fallback-synthetic".into()))
        );
    }

    #[test]
    fn person_id_for_adapter_refuses_empty_overlong_and_malformed_user_ids() {
        for invalid in ["", "a/b", "person\n", "é", &"a".repeat(129)] {
            let access = fake_jwt(&serde_json::json!({
                "https://api.openai.com/auth": {
                    "chatgpt_user_id": invalid,
                    "chatgpt_account_id": "workspace-synthetic-1"
                }
            }));
            assert_eq!(
                person_id_for_adapter("openai", &access),
                Err(ChatgptPersonIdError::InvalidUserId),
                "an invalid person id must not reach clients"
            );
        }
    }

    #[test]
    fn person_id_for_adapter_refuses_disagreeing_user_claims() {
        let access = fake_jwt(&serde_json::json!({
            "https://api.openai.com/auth": {
                "chatgpt_user_id": "person-synthetic-a",
                "user_id": "person-synthetic-b",
                "chatgpt_account_id": "workspace-synthetic-1"
            }
        }));
        assert_eq!(
            person_id_for_adapter("openai", &access),
            Err(ChatgptPersonIdError::UserIdsDiffer)
        );
    }

    #[test]
    fn person_id_for_adapter_refuses_a_mismatched_account_user_claim() {
        let access = fake_jwt(&serde_json::json!({
            "https://api.openai.com/auth": {
                "chatgpt_user_id": "person-synthetic-1",
                "chatgpt_account_id": "workspace-synthetic-1",
                "chatgpt_account_user_id": "person-synthetic-1__workspace-synthetic-other"
            }
        }));
        assert_eq!(
            person_id_for_adapter("openai", &access),
            Err(ChatgptPersonIdError::AccountUserIdMismatch)
        );
    }

    #[test]
    fn person_id_for_adapter_does_not_change_other_providers() {
        let access = fake_jwt(&serde_json::json!({
            "sub": "person-from-sub-must-not-leak",
            "https://api.openai.com/auth": {
                "chatgpt_user_id": "person-openai-only",
                "chatgpt_account_id": "workspace-openai-only"
            }
        }));
        for adapter in ["anthropic", "xai", "antigravity"] {
            assert_eq!(person_id_for_adapter(adapter, &access), Ok(None));
        }
        let xai = fake_jwt(&serde_json::json!({"sub": "person-xai-synthetic"}));
        assert_eq!(person_id_for_adapter("xai", &xai), Ok(None));
        assert_eq!(
            account_id_for_adapter("xai", &xai).as_deref(),
            Some("person-xai-synthetic")
        );
    }

    #[test]
    fn account_id_for_adapter_gates_by_provider_and_does_not_leak_across_adapters() {
        // The per-provider table is the guard: a token that DOES carry the OpenAI claim
        // must NOT surface an account id under a different adapter — the claim path is
        // openai-specific, and another provider's account identity lives elsewhere. This
        // proves the match arm is load-bearing, not incidental.
        let access = fake_jwt(&serde_json::json!({
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct-openai-only" },
        }));
        assert_eq!(account_id_for_adapter("anthropic", &access), None);
        assert_eq!(account_id_for_adapter("xai", &access), None);
        assert_eq!(account_id_for_adapter("antigravity", &access), None);
    }

    #[test]
    fn account_id_for_adapter_reads_the_xai_user_from_sub_and_never_the_team() {
        // The claim shape recorded from a live auth.x.ai access token: `sub` and
        // `principal_id` name the user, `team_id` the billing team.
        let access = fake_jwt(&serde_json::json!({
            "iss": "https://auth.x.ai",
            "sub": "user-xai-7",
            "principal_id": "user-xai-7",
            "principal_type": "User",
            "team_id": "team-xai-3",
        }));
        assert_eq!(
            account_id_for_adapter("xai", &access).as_deref(),
            Some("user-xai-7")
        );
        let teamless = fake_jwt(&serde_json::json!({ "team_id": "team-xai-3", "sub": "" }));
        assert_eq!(account_id_for_adapter("xai", &teamless), None);
        // The xAI row reads only its own claim: an xAI token gives no OpenAI account.
        assert_eq!(account_id_for_adapter("openai", &access), None);
    }

    #[test]
    fn account_id_for_adapter_returns_none_on_a_malformed_token_without_panicking() {
        // A non-JWT / truncated payload must fail closed to None, never panic on the
        // serve path.
        assert_eq!(account_id_for_adapter("openai", "not-a-jwt"), None);
        assert_eq!(account_id_for_adapter("openai", "only.two"), None);
        assert_eq!(account_id_for_adapter("openai", ""), None);
    }

    #[test]
    fn google_authorize_url_is_pkce_less_and_carries_offline_consent() {
        let url = build_authorize_url_google(
            "https://accounts.google.com/o/oauth2/v2/auth",
            "google-client",
            "http://127.0.0.1:8085/oauth2callback",
            &[
                "https://www.googleapis.com/auth/cloud-platform",
                "https://www.googleapis.com/auth/userinfo.email",
                "https://www.googleapis.com/auth/userinfo.profile",
            ],
            "STATE",
            &[("access_type", "offline"), ("prompt", "consent")],
        )
        .unwrap();
        let parsed = url::Url::parse(&url).unwrap();
        let pairs: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(pairs["client_id"], "google-client");
        assert_eq!(pairs["response_type"], "code");
        assert_eq!(
            pairs["redirect_uri"],
            "http://127.0.0.1:8085/oauth2callback"
        );
        assert_eq!(
            pairs["scope"],
            "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile"
        );
        assert_eq!(pairs["access_type"], "offline");
        assert_eq!(pairs["prompt"], "consent");
        assert_eq!(pairs["state"], "STATE");
        assert!(!parsed.query().unwrap().contains("code_challenge"));
        assert!(!parsed.query().unwrap().contains("code_verifier"));
    }

    #[tokio::test]
    async fn google_exchange_sends_exact_form_without_pkce() {
        let http = FixtureTransport::ok(
            200,
            br#"{"access_token":"acc-google","refresh_token":"ref-google","expires_in":3600}"#
                .to_vec(),
        );
        let callback = Callback {
            code: "code/with+symbols".into(),
            state: "STATE".into(),
            iss: None,
        };
        let tokens = exchange_authorization_code_google(
            &http,
            "https://oauth2.googleapis.com/token",
            "google-client",
            "google-secret",
            "http://127.0.0.1:8085/oauth2callback",
            &callback,
            "STATE",
            1_000_000,
        )
        .await
        .unwrap();
        assert_eq!(tokens.access_token, "acc-google");
        assert_eq!(tokens.refresh_token, "ref-google");
        assert_eq!(tokens.expires_at_ms, Some(1_000_000 + 3_600_000));
        let request = &http.requests()[0];
        assert_eq!(request.method, "POST");
        assert_eq!(request.url, "https://oauth2.googleapis.com/token");
        assert_eq!(request.content_type, "application/x-www-form-urlencoded");
        assert_eq!(
            String::from_utf8(request.body.clone()).unwrap(),
            "client_id=google-client&client_secret=google-secret&code=code%2Fwith%2Bsymbols&grant_type=authorization_code&redirect_uri=http%3A%2F%2F127.0.0.1%3A8085%2Foauth2callback"
        );
        assert!(!String::from_utf8(request.body.clone())
            .unwrap()
            .contains("code_verifier"));
    }

    #[tokio::test]
    async fn google_exchange_surfaces_error_status_without_response_body() {
        let http = FixtureTransport::ok(400, br#"{\"error\":\"invalid_grant\"}"#.to_vec());
        let callback = Callback {
            code: "code".into(),
            state: "STATE".into(),
            iss: None,
        };
        let error = exchange_authorization_code_google(
            &http,
            "https://oauth2.googleapis.com/token",
            "client",
            "secret",
            "http://127.0.0.1:8085/oauth2callback",
            &callback,
            "STATE",
            0,
        )
        .await
        .unwrap_err();
        match error {
            LoginError::Status(400, message) => assert!(!message.contains("invalid_grant")),
            other => panic!("expected status error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn google_exchange_rejects_state_mismatch_before_network() {
        let http = FixtureTransport::new(vec![]);
        let callback = Callback {
            code: "code".into(),
            state: "FORGED".into(),
            iss: None,
        };
        let error = exchange_authorization_code_google(
            &http,
            "https://oauth2.googleapis.com/token",
            "client",
            "secret",
            "http://127.0.0.1:8085/oauth2callback",
            &callback,
            "EXPECTED",
            0,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, LoginError::StateMismatch));
        assert!(http.requests().is_empty());
    }

    #[tokio::test]
    async fn form_exchange_rejects_state_mismatch_before_network() {
        let http = FixtureTransport::new(vec![]);
        let cb = Callback {
            code: "code".into(),
            state: "FORGED".into(),
            iss: None,
        };
        let err = exchange_authorization_code_form(
            &http,
            OPENAI_TOKEN_URL,
            OPENAI_CLIENT_ID,
            OPENAI_REDIRECT,
            &cb,
            "EXPECTED",
            "verifier",
            &[],
            0,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, LoginError::StateMismatch));
        assert_eq!(http.requests().len(), 0);
    }

    #[test]
    fn account_id_falls_back_to_the_access_token_claims() {
        // No id_token: the nested claim on the ACCESS token is used (the ecosystem
        // fallback order; llm-runner's transport reads the same access-token claim).
        let access = fake_jwt(&serde_json::json!({
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct-from-access" },
        }));
        let tokens = LoginTokens {
            access_token: access,
            refresh_token: "r".into(),
            expires_at_ms: None,
            id_token: None,
            account: None,
            organization: None,
            scope: Default::default(),
        };
        assert_eq!(
            extract_chatgpt_account_id(&tokens).as_deref(),
            Some("acct-from-access")
        );

        // No claim anywhere: None (the CLI warns; the consumer fails loud on read).
        let bare = LoginTokens {
            access_token: fake_jwt(&serde_json::json!({"email":"x@y.z"})),
            refresh_token: "r".into(),
            expires_at_ms: None,
            id_token: None,
            account: None,
            organization: None,
            scope: Default::default(),
        };
        assert_eq!(extract_chatgpt_account_id(&bare), None);
    }

    #[test]
    fn jwt_claims_decode_handles_base64url_payloads() {
        // A payload whose base64url form contains '-'/'_' and needs padding
        // restoration — exercises the manual decoder.
        let payload = serde_json::json!({"k": "value~with?special>chars", "n": 7});
        let jwt = fake_jwt(&payload);
        let decoded = decode_jwt_claims(&jwt).unwrap();
        assert_eq!(decoded["k"], "value~with?special>chars");
        assert_eq!(decoded["n"], 7);
        // Garbage is None, never a panic.
        assert!(decode_jwt_claims("not-a-jwt").is_none());
        assert!(decode_jwt_claims("a.!!!.c").is_none());
    }
}

#[cfg(test)]
mod lifetime_rules {
    use super::*;
    use crate::refresh_adapters::fixture::FixtureTransport;
    #[tokio::test]
    async fn login_lifetimes_saturate_and_negative_lifetimes_are_absent() {
        let callback = Callback {
            code: "code".into(),
            state: "state".into(),
            iss: None,
        };
        for (seconds, expected) in [(i64::MAX, Some(i64::MAX)), (-1, None)] {
            let body = serde_json::to_vec(
                &serde_json::json!({"access_token":"a", "refresh_token":"r", "expires_in":seconds}),
            )
            .unwrap();
            let http = FixtureTransport::ok(200, body.clone());
            assert_eq!(
                exchange_authorization_code(
                    &http,
                    "https://example.com",
                    "c",
                    "r",
                    &callback,
                    "state",
                    "v",
                    1000
                )
                .await
                .unwrap()
                .tokens
                .expires_at_ms,
                expected
            );
            let http = FixtureTransport::ok(200, body.clone());
            assert_eq!(
                exchange_authorization_code_form(
                    &http,
                    "https://example.com",
                    "c",
                    "r",
                    &callback,
                    "state",
                    "v",
                    &[],
                    1000
                )
                .await
                .unwrap()
                .expires_at_ms,
                expected
            );
            let http = FixtureTransport::ok(200, body);
            assert_eq!(
                exchange_authorization_code_google(
                    &http,
                    "https://example.com",
                    "c",
                    "s",
                    "r",
                    &callback,
                    "state",
                    1000
                )
                .await
                .unwrap()
                .expires_at_ms,
                expected
            );
        }
    }
    #[test]
    fn state_comparison_uses_constant_time_primitive() {
        let source = include_str!("oauth_login.rs");
        let needle = ["actual.as_bytes().", "ct_eq(expected.as_bytes())"].concat();
        assert!(source.contains(&needle));
        // Guard the call sites too: an unused constant-time helper protects no callback.
        for (source, prefix, count) in [
            (source, "if !", 3),
            (
                include_str!("refresh_adapters/devin.rs"),
                "if !crate::oauth_login::",
                1,
            ),
            (
                include_str!("refresh_adapters/snowflake.rs"),
                "if !crate::oauth_login::",
                1,
            ),
            (
                include_str!("refresh_adapters/digitalocean.rs"),
                "if !crate::oauth_login::",
                1,
            ),
        ] {
            let production = source.split("#[cfg(test)]").next().unwrap();
            let guard = [prefix, "states_equal("].concat();
            assert_eq!(production.matches(&guard).count(), count);
        }
        assert!(states_equal("same", "same"));
        assert!(!states_equal("same", "samp"));
        assert!(!states_equal("same", "same-longer"));
    }
}
