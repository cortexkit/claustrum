//! Browser replies, provider exchanges and deposit sequencing shared by the daemon and the CLI.

use std::{borrow::Cow, net::SocketAddr, path::Path};

use credentials_core::admin_ops::{
    AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2,
};
use credentials_core::catalog::{
    default_provider_ids, ApiKeyProvider, DeviceKind, ExchangeWire, InvalidKeyEvidence,
    KeyValidation, LoginProvider,
};
use credentials_core::credential_id::{parse_credential_id, valid_api_key_service_name};
use credentials_core::device_flow::{
    authorize_device_flow, authorize_openai_device_flow, DeviceAbort, DeviceBodyEncoding,
    DeviceClock, DeviceFlowConfig, DeviceFlowError, DeviceTokens,
};
use credentials_core::google_login::{self, GoogleLoginError, GoogleLoginProvider};
use credentials_core::granted_scopes::MoreAccess;
use credentials_core::oauth::OAuthCredential;
use credentials_core::oauth_login::{
    access_token_expiry_ms, account_id_for_adapter, build_authorize_url,
    build_authorize_url_google, decode_jwt_claims, exchange_authorization_code,
    exchange_authorization_code_form, exchange_authorization_code_google,
    extract_chatgpt_account_id, parse_callback, states_equal, Callback, LoginError, LoginTokens,
    Pkce,
};
use credentials_core::record::{CredentialKind, RecordIdentity, VaultRecord};
use credentials_core::refresh_adapters::{
    github_copilot, kimi, mcp, meta, openai, HttpTransport, RefreshAdapter, RefreshError,
};
use credentials_core::secret::SecretBytes;
use credentials_core::store::{
    validate_deposit_credential_id, RegisteredProvider, SetProvidersMode,
};
use credentials_core::DeviceAuthorization;

/// The label a person adds after a provider's default id to keep a second account
/// apart (`apikey:openai:work`, `antigravity:google:work`). It must be non-empty and
/// hold no `:`, whitespace, control character or `|`: `:` would read as another id
/// segment, whitespace and control characters cannot be typed back reliably, and `|`
/// separates the fields of the audit target that names a grant.
pub fn login_label_is_valid(label: &str) -> bool {
    !label.is_empty()
        && !label.contains([':', '|'])
        && !label.contains(char::is_whitespace)
        && !label.contains(char::is_control)
}

/// Whether `id` is the provider's `default_id` or that id followed by `:` and one
/// label that passes [`login_label_is_valid`]. Every `login.start` mode checks its
/// id with this rule, so no mode stores a label another mode would refuse.
pub fn labelled_login_id_is_valid(default_id: &str, id: &str) -> bool {
    id == default_id
        || id
            .strip_prefix(default_id)
            .and_then(|rest| rest.strip_prefix(':'))
            .is_some_and(login_label_is_valid)
}

pub fn api_key_id(name: &str) -> Result<String, String> {
    let provider = name.split(':').next().unwrap_or_default();
    let id = format!("apikey:{name}");
    credentials_core::catalog::validate_mcp_remote_key_id(&id)?;
    if !valid_api_key_service_name(provider)
        || !labelled_login_id_is_valid(&format!("apikey:{provider}"), &id)
    {
        return Err(
            "use a provider name and optionally one non-empty :label, without spaces".into(),
        );
    }
    validate_deposit_credential_id(&id).map_err(|error| error.to_string())?;
    Ok(id)
}

pub enum CallbackInput {
    Code(Callback),
    Denied,
    Invalid(InvalidCallback),
}

/// A row without an account prompt takes no account id. A row with a prompt
/// requires one in its declared format. The refusal never repeats the value:
/// someone who pasted a token by mistake should not see the token echoed back.
pub fn check_account_id(row: &ApiKeyProvider, account_id: Option<&str>) -> Result<(), String> {
    match (row.account_id_prompt, account_id) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(format!(
            "--account-id does not apply to {}: only providers whose login asks for an \
             account id take one",
            row.display_name
        )),
        (Some(_), None) => Err(format!("{} needs an account id", row.display_name)),
        (Some(prompt), Some(value)) if prompt.format.accepts(value) => Ok(()),
        (Some(prompt), Some(value)) => Err(format!(
            "the {} account id given ({} characters) is not valid: expected {}",
            row.display_name,
            value.chars().count(),
            prompt.format.describe()
        )),
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum ValidationOutcome {
    Valid,
    Invalid(String),
    Warning(String),
    /// No probe was run, by design, for the reason given. Distinct from `Valid` so login
    /// never claims a key was checked when it was not.
    Unchecked(&'static str),
}

impl std::fmt::Debug for ValidationOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Valid => "Valid",
            Self::Invalid(_) => "Invalid([REDACTED])",
            Self::Warning(_) => "Warning([REDACTED])",
            Self::Unchecked(_) => "Unchecked",
        })
    }
}

/// The message Amazon Q returns, with a 403, for a bearer it does not accept. Observed on
/// 2026-10-06 for both a `ksk_`-prefixed and a malformed synthetic key.
const AWS_INVALID_BEARER_MESSAGE: &str = "The bearer token included in the request is invalid.";

/// Check a key with the row's probe. `account_id` is the non-secret account the key
/// acts on, for rows with an `account_id_prompt`; every other row passes `None`.
pub async fn probe_api_key(
    transport: &dyn HttpTransport,
    row: &ApiKeyProvider,
    key: &str,
    account_id: Option<&str>,
) -> ValidationOutcome {
    if let KeyValidation::Unvalidated { reason } = &row.validation {
        return ValidationOutcome::Unchecked(reason);
    }
    // Only a successful probe verifies the key. Other non-auth statuses might
    // describe a missing endpoint or a proxy failure rather than key acceptance.
    let Some(auth) = row.auth else {
        return ValidationOutcome::Warning("key check has no auth descriptor".to_string());
    };
    let key_value = auth.scheme.header_value(key);
    let mut headers = vec![(auth.header, key_value.as_ref())];
    match &row.validation {
        KeyValidation::OpenAiChat { base_url, model } => {
            let url = format!("{}/chat/completions", base_url);
            let body = serde_json::json!({
                "model": model,
                "messages": [{"role": "user", "content": "hi"}],
                "max_tokens": 1
            });
            let Ok(body_bytes) = serde_json::to_vec(&body) else {
                return ValidationOutcome::Warning("could not encode the check request".into());
            };
            match transport
                .post(&url, &headers, "application/json", body_bytes)
                .await
            {
                Ok(resp) => classify_key_reply(row, resp.status, &resp.body),
                Err(e) => ValidationOutcome::Warning(format!("transport error: {}", e)),
            }
        }
        KeyValidation::AnthropicMessages { base_url, model } => {
            let url = format!("{}/v1/messages", base_url);
            headers.push(("anthropic-version", "2023-06-01"));
            let body = serde_json::json!({
                "model": model,
                "messages": [{"role": "user", "content": "hi"}],
                "max_tokens": 1
            });
            let Ok(body_bytes) = serde_json::to_vec(&body) else {
                return ValidationOutcome::Warning("could not encode the check request".into());
            };
            match transport
                .post(&url, &headers, "application/json", body_bytes)
                .await
            {
                Ok(resp) => classify_key_reply(row, resp.status, &resp.body),
                Err(e) => ValidationOutcome::Warning(format!("transport error: {}", e)),
            }
        }
        KeyValidation::AwsApiKeyGet { url } => {
            // Request from decolua/9router src/lib/oauth/services/kiro.js,
            // listAvailableApiKeyModels at a99cf57239ff778b61e434c2786009d5ed1c412c.
            // TokenType makes Amazon Q authenticate the bearer as an API key.
            // Curl with invalid keys returned 403 here but 200 with empty profiles
            // on bearer-only profile listing; the catalog records those observations.
            headers.extend([("TokenType", "API_KEY"), ("Accept", "application/json")]);
            match transport.get(url, &headers).await {
                Ok(resp) if (200..=299).contains(&resp.status) => ValidationOutcome::Valid,
                // Only the refusal actually observed for a bad key counts as Invalid. AWS
                // also answers 403 AccessDenied for reasons that say nothing about the key
                // (no subscription, a policy denial), and refusing a good key blocks the
                // login outright; those 403s fall through to Warning and the key is kept.
                Ok(resp)
                    if resp.status == 403
                        && String::from_utf8_lossy(&resp.body)
                            .contains(AWS_INVALID_BEARER_MESSAGE) =>
                {
                    ValidationOutcome::Invalid("unauthorized (status 403)".to_string())
                }
                Ok(resp) => {
                    ValidationOutcome::Warning(format!("unexpected status {}", resp.status))
                }
                Err(e) => ValidationOutcome::Warning(format!("transport error: {}", e)),
            }
        }
        KeyValidation::FirecrawlCreditUsage { url } => match transport.get(url, &headers).await {
            Ok(resp) if (200..=299).contains(&resp.status) => ValidationOutcome::Valid,
            Ok(resp)
                if resp.status == 401
                    && serde_json::from_slice::<serde_json::Value>(&resp.body)
                        .ok()
                        .and_then(|body| {
                            body.get("error")
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned)
                        })
                        .as_deref()
                        == Some("Unauthorized: Invalid token") =>
            {
                ValidationOutcome::Invalid("unauthorized (status 401)".to_string())
            }
            Ok(resp) => ValidationOutcome::Warning(format!("unexpected status {}", resp.status)),
            Err(e) => ValidationOutcome::Warning(format!("transport error: {}", e)),
        },
        KeyValidation::TinyFishWallet { url } => match transport.get(url, &headers).await {
            Ok(resp) if (200..=299).contains(&resp.status) => ValidationOutcome::Valid,
            Ok(resp)
                if resp.status == 401
                    && serde_json::from_slice::<serde_json::Value>(&resp.body)
                        .ok()
                        .and_then(|body| {
                            body.get("error")
                                .and_then(|error| error.get("code"))
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned)
                        })
                        .as_deref()
                        == Some("INVALID_API_KEY") =>
            {
                ValidationOutcome::Invalid("unauthorized (status 401)".to_string())
            }
            Ok(resp) => ValidationOutcome::Warning(format!("unexpected status {}", resp.status)),
            Err(e) => ValidationOutcome::Warning(format!("transport error: {}", e)),
        },
        KeyValidation::GithubUser { url } => {
            // GitHub refuses any request without a User-Agent.
            headers.extend([
                ("Accept", "application/vnd.github+json"),
                ("X-GitHub-Api-Version", "2026-03-10"),
                ("User-Agent", "cortexkit-claustrum"),
            ]);
            match transport.get(url, &headers).await {
                Ok(resp) if resp.status == 200 => ValidationOutcome::Valid,
                Ok(resp) if resp.status == 401 => {
                    ValidationOutcome::Invalid("unauthorized (status 401)".to_string())
                }
                // A 403 also covers rate limits and a refused User-Agent, so it does not
                // show that the key is bad.
                Ok(resp) => {
                    ValidationOutcome::Warning(format!("unexpected status {}", resp.status))
                }
                Err(e) => ValidationOutcome::Warning(format!("transport error: {}", e)),
            }
        }
        KeyValidation::PostForInvalidKey { url, body } => match transport
            .post(url, &headers, "application/json", body.as_bytes().to_vec())
            .await
        {
            Ok(resp) => {
                let invalid = row
                    .invalid_key
                    .is_some_and(|evidence| matches_invalid_key(evidence, resp.status, &resp.body));
                if invalid {
                    ValidationOutcome::Invalid(format!("unauthorized (status {})", resp.status))
                } else {
                    ValidationOutcome::Warning(format!(
                        "probe did not verify key (status {})",
                        resp.status
                    ))
                }
            }
            Err(e) => ValidationOutcome::Warning(format!("transport error: {}", e)),
        },
        KeyValidation::GetEndpoint { url, extra_headers } => {
            headers.extend_from_slice(extra_headers);
            match transport
                .get_bounded(url, &headers, KEY_CHECK_BODY_BYTES)
                .await
            {
                Ok(resp) => {
                    classify_key_reply(row, resp.status, resp.body.as_deref().unwrap_or_default())
                }
                Err(e) => ValidationOutcome::Warning(format!("transport error: {}", e)),
            }
        }
        KeyValidation::CloudflareWorkersAiModels { api_base } => {
            let Some(account_id) = account_id else {
                // The account is part of the URL, so there is nothing to probe without
                // it. Login always supplies one for this row; refusing here keeps a
                // future caller that forgets from storing an unchecked token silently.
                return ValidationOutcome::Invalid(
                    "no Cloudflare account id was given to check the token against".to_string(),
                );
            };
            let url = format!("{api_base}/accounts/{account_id}/ai/models/search?per_page=1");
            match transport.get(&url, &headers).await {
                Ok(resp) => classify_cloudflare_workers_ai(resp.status, &resp.body, account_id),
                Err(e) => ValidationOutcome::Warning(format!("transport error: {}", e)),
            }
        }
        KeyValidation::Unvalidated { reason } => ValidationOutcome::Unchecked(reason),
    }
}

/// Enough for a refusal's JSON. A list of models can be much longer, and only its
/// status counts.
const KEY_CHECK_BODY_BYTES: usize = 64 * 1024;

/// Whether a reply is the one the provider was seen to give for a made-up key.
fn matches_invalid_key(evidence: InvalidKeyEvidence, status: u16, body: &[u8]) -> bool {
    if status != evidence.status {
        return false;
    }
    let Some((code, pointer)) = evidence.error_code.zip(evidence.error_code_field) else {
        return true;
    };
    serde_json::from_slice::<serde_json::Value>(body)
        .is_ok_and(|body| body.pointer(pointer).and_then(serde_json::Value::as_str) == Some(code))
}

/// Judge a key by the provider's answer to an ordinary request.
///
/// Refusing a good key blocks the sign-in outright, and a key made with only some
/// permissions also gets a 401 or 403 when the check needs one that it lacks. So only
/// the reply recorded for a wrong key refuses it. A provider without a recorded reply
/// refuses on 401, the status that HTTP reserves for missing authentication.
fn classify_key_reply(row: &ApiKeyProvider, status: u16, body: &[u8]) -> ValidationOutcome {
    let wrong_key = match row.invalid_key {
        Some(evidence) => matches_invalid_key(evidence, status, body),
        None => status == 401,
    };
    match status {
        status if wrong_key => {
            ValidationOutcome::Invalid(format!("unauthorized (status {status})"))
        }
        200..=299 => ValidationOutcome::Valid,
        status @ (401 | 403) => ValidationOutcome::Warning(format!(
            "the provider refused the check (status {status}), which also happens to a \
             working key with limited permissions"
        )),
        status => ValidationOutcome::Warning(format!("unexpected status {status}")),
    }
}

/// Cloudflare's error code for a credential header it could not parse at all.
const CLOUDFLARE_MALFORMED_AUTH_CODE: i64 = 9106;

/// Classify Cloudflare's answer to the Workers AI model search.
///
/// Observed on 2026-10-21 by sending the probe with fake credentials (no real token
/// involved) to `/client/v4/accounts/0123456789abcdef0123456789abcdef/ai/models/search?per_page=1`:
/// - a well-formed but unknown Bearer token -> 401,
///   `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],...}`;
/// - a Bearer value Cloudflare cannot parse (contains a space or non-ASCII) -> 400,
///   `{"errors":[{"code":9106,"message":"Authentication failed (status: 400)"}],...}`.
///
/// Both mean the token itself is bad, so the login refuses it. A 403 is what Cloudflare
/// returns for a token it authenticated but that may not act here: the token lacks the
/// Workers AI permission, or the account id is not one the token is scoped to. Wrangler
/// treats Workers AI 403s (codes 10000 and 1031) as missing permissions. That case was
/// not reproduced live, since it needs a real token. It also refuses, because storing
/// such a token would only fail on first use. Anything else (5xx, rate limiting, an
/// unexpected 4xx) says nothing certain about the token and only warns, as other rows do.
///
/// Messages carry Cloudflare's numeric error codes, never the token.
fn classify_cloudflare_workers_ai(status: u16, body: &[u8], account_id: &str) -> ValidationOutcome {
    let codes: Vec<i64> = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|body| {
            body.get("errors")?.as_array().map(|errors| {
                errors
                    .iter()
                    .filter_map(|e| e.get("code")?.as_i64())
                    .collect()
            })
        })
        .unwrap_or_default();
    let code_note = if codes.is_empty() {
        String::new()
    } else {
        let joined: Vec<String> = codes.iter().map(i64::to_string).collect();
        format!(", Cloudflare error code {}", joined.join(", "))
    };
    match status {
        200..=299 => ValidationOutcome::Valid,
        401 => ValidationOutcome::Invalid(format!(
            "Cloudflare rejected the API token (status 401{code_note}); check that it was \
             copied whole and has not been revoked"
        )),
        400 if codes.contains(&CLOUDFLARE_MALFORMED_AUTH_CODE) => {
            ValidationOutcome::Invalid(format!(
                "Cloudflare could not read the API token (status 400{code_note}); it is \
                 malformed"
            ))
        }
        403 => ValidationOutcome::Invalid(format!(
            "Cloudflare accepted the API token but refused Workers AI access on account \
             {account_id} (status 403{code_note}); the token most likely lacks the Workers AI \
             Read and Edit permissions, or the account id is not an account the token is \
             scoped to"
        )),
        _ => ValidationOutcome::Warning(format!("unexpected status {status}{code_note}")),
    }
}

pub enum InvalidCallback {
    StateMismatch,
    Unparseable,
}

/// Classify pasted text or a query already selected by the HTTP listener.
/// Only the listener checks the request method and path.
pub fn classify_callback(raw: &str, expected_state: &str) -> CallbackInput {
    // Keep the legacy parser's precedence for codes, including the code#state form
    // and callbacks with both a code and an error. An empty code is still invalid.
    if let Some(callback) = parse_callback(raw) {
        return if !states_equal(&callback.state, expected_state) {
            CallbackInput::Invalid(InvalidCallback::StateMismatch)
        } else if callback.code.is_empty() {
            CallbackInput::Invalid(InvalidCallback::Unparseable)
        } else {
            CallbackInput::Code(callback)
        };
    }

    let raw = raw.trim();
    let url = match reqwest::Url::parse(raw) {
        Ok(url) => url,
        Err(_) => {
            // Use the same form decoder for bare queries. Escape controls so URL
            // parsing does not discard them from the returned state.
            let query = raw
                .replace('\t', "%09")
                .replace('\r', "%0D")
                .replace('\n', "%0A");
            let Ok(mut url) = reqwest::Url::parse("callback:?") else {
                return CallbackInput::Invalid(InvalidCallback::Unparseable);
            };
            url.set_query(Some(&query));
            url
        }
    };
    if matches_denial(&url, expected_state) {
        return CallbackInput::Denied;
    }
    CallbackInput::Invalid(InvalidCallback::Unparseable)
}

fn matches_denial(url: &reqwest::Url, expected_state: &str) -> bool {
    let mut error = false;
    let mut state = None;
    for (name, value) in url.query_pairs() {
        match name.as_ref() {
            "code" => return false,
            "error" => error = true,
            "state" => state = Some(value),
            _ => {}
        }
    }
    error && state.is_some_and(|state| states_equal(&state, expected_state))
}

/// Keep the redirect sent in the authorize URL and replayed at exchange together.
pub struct LoginWirePlan {
    pub authorize_url: String,
    pub redirect_uri: Cow<'static, str>,
    pub paste_prompt: &'static str,
    registration: Option<mcp::Registration>,
}

pub fn plan_login_wire(
    wire: &LoginProvider,
    listener_bound: bool,
    challenge: &str,
    state: &str,
    extra_authorize_params: &[(&str, &str)],
) -> Result<LoginWirePlan, String> {
    let (redirect_uri, paste_prompt) = resolve_redirect(wire, listener_bound);
    let authorize_url = build_authorize_url(
        wire.authorize_url,
        wire.client_id,
        redirect_uri,
        wire.scopes,
        challenge,
        state,
        extra_authorize_params,
    )
    .map_err(|e| e.to_string())?;
    Ok(LoginWirePlan {
        authorize_url,
        redirect_uri: redirect_uri.into(),
        paste_prompt,
        registration: None,
    })
}

pub fn plan_own_client_login_wire(
    wire: &LoginProvider,
    sign_in: &credentials_core::own_client::SignIn,
    authorize_endpoint: &str,
    redirect_uri: String,
    challenge: &str,
    state: &str,
) -> Result<LoginWirePlan, LoginError> {
    let authorize_url =
        sign_in.authorize_url(authorize_endpoint, &redirect_uri, challenge, state)?;
    Ok(LoginWirePlan {
        authorize_url,
        redirect_uri: redirect_uri.into(),
        paste_prompt: wire.paste_prompt,
        registration: None,
    })
}

pub fn bound_redirect(template: &str, port: u16) -> String {
    format!("http://127.0.0.1:{port}{}", redirect_path(template))
}

/// Plan a Gemini CLI or Antigravity sign-in. Each Google client is registered for
/// one fixed loopback redirect, and Google's installed-app flow authenticates the
/// exchange with the public client secret instead of PKCE, so the authorize URL
/// carries no code challenge.
pub fn plan_google_login_wire(
    provider: GoogleLoginProvider,
    authorize_endpoint: &str,
    redirect_uri: &str,
    state: &str,
) -> Result<LoginWirePlan, String> {
    let authorize_url = build_authorize_url_google(
        authorize_endpoint,
        &provider.client_id(),
        redirect_uri,
        provider.scopes(),
        state,
        google_login::AUTHORIZE_EXTRA_PARAMS,
    )
    .map_err(|error| error.to_string())?;
    Ok(LoginWirePlan {
        authorize_url,
        redirect_uri: redirect_uri.to_owned().into(),
        paste_prompt:
            "Copy the full callback URL from the browser's address bar and paste it here, then Enter:",
        registration: None,
    })
}

/// Why a Google sign-in could not produce a record.
pub enum GoogleSignInError {
    /// The authorization code exchange failed or the callback state did not match.
    Exchange(LoginError),
    /// Antigravity's Code Assist project could not be found or provisioned.
    Discovery(GoogleLoginError),
}

impl std::fmt::Display for GoogleSignInError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exchange(error) => error.fmt(f),
            Self::Discovery(error) => error.fmt(f),
        }
    }
}

/// Finish a Gemini CLI or Antigravity sign-in: exchange the code, discover the
/// Antigravity project, capture the account email, and build the stored record.
/// `token_endpoint` is where the code is exchanged; the record always names
/// Google's real token URL because the refresh adapter calls it later.
pub async fn google_sign_in(
    http: &dyn HttpTransport,
    provider: GoogleLoginProvider,
    token_endpoint: &str,
    plan: &LoginWirePlan,
    callback: &Callback,
    state: &str,
    now_ms: i64,
) -> Result<VaultRecord, GoogleSignInError> {
    let client_id = provider.client_id();
    let tokens = exchange_authorization_code_google(
        http,
        token_endpoint,
        &client_id,
        &provider.client_secret(),
        &plan.redirect_uri,
        callback,
        state,
        now_ms,
    )
    .await
    .map_err(GoogleSignInError::Exchange)?;
    let project = if provider == GoogleLoginProvider::Antigravity {
        Some(
            google_login::discover_antigravity_project(http, &tokens.access_token)
                .await
                .map_err(GoogleSignInError::Discovery)?,
        )
    } else {
        None
    };
    let email = google_login::google_userinfo_email(http, &tokens.access_token).await;
    let refresh_token = match project.as_ref() {
        Some(project) => google_login::pack_antigravity_refresh(&tokens.refresh_token, project),
        None => tokens.refresh_token.clone(),
    };
    let oauth = OAuthCredential {
        access_token: tokens.access_token.clone().into(),
        refresh_token: refresh_token.into(),
        expires_at_ms: tokens.expires_at_ms,
        token_url: google_login::TOKEN_URL.to_string(),
        client_id: Some(client_id),
        client_secret: None,
        mcp_token_auth: None,
        service_resource: None,
        scopes: provider
            .scopes()
            .iter()
            .map(|scope| (*scope).to_string())
            .collect(),
    };
    Ok(VaultRecord::new_oauth(
        "login",
        provider.adapter_name(),
        oauth,
        tokens.access_token.into_bytes(),
    )
    .with_identity(RecordIdentity {
        // The email is the identity, not just a label. The read surface serves
        // `account_id` as the field consumers join on and treats `email` as display
        // metadata, so populating only `email` yields a record that renders a value
        // while resolving no identity -- a consumer labelling per account collapses
        // its accounts into one unlabelled entry and the wire looks unchanged. The
        // read surface states the invariant: email never ships without account_id.
        //
        // Google/antigravity access tokens are opaque rather than JWTs, so there is no
        // claim to parse live and no other stable per-account identifier available.
        account_id: email.clone(),
        email,
        org_name: None,
        ..Default::default()
    }))
}

pub enum McpTarget<'a> {
    Hosted(mcp::Profile),
    /// The server, and what to add to the existing sign-in if it asks for more.
    Generic(&'a mcp::Resource, Option<&'a MoreAccess>),
}

pub async fn plan_mcp_login_wire(
    wire: &LoginProvider,
    target: McpTarget<'_>,
    listener_addr: Option<SocketAddr>,
    challenge: &str,
    state: &str,
    http: &dyn HttpTransport,
) -> Result<LoginWirePlan, mcp::GenericLoginError> {
    // Paste-only approval still needs a loopback redirect, but does not bind a socket.
    let port = listener_addr.map_or(54545, |addr| addr.port());
    let redirect = bound_redirect(wire.redirect_uri, port);
    let registration = match target {
        McpTarget::Hosted(profile) => mcp::register(profile, redirect, http)
            .await
            .map_err(mcp::GenericLoginError::Registration)?,
        McpTarget::Generic(resource, more) => {
            mcp::prepare_generic(resource, more, redirect, http).await?
        }
    };
    let scope: Vec<_> = registration.scope().into_iter().collect();
    let authorize_url = build_authorize_url(
        &registration.authorize_url,
        &registration.client_id,
        &registration.redirect_uri,
        &scope,
        challenge,
        state,
        &[("resource", registration.resource())],
    )
    .map_err(|_| {
        mcp::GenericLoginError::Registration(LoginError::Decode(
            "invalid MCP authorization endpoint".into(),
        ))
    })?;
    Ok(LoginWirePlan {
        authorize_url,
        redirect_uri: registration.redirect_uri.clone().into(),
        paste_prompt: wire.paste_prompt,
        registration: Some(registration),
    })
}

pub fn resolve_redirect(
    wire: &LoginProvider,
    listener_bound: bool,
) -> (&'static str, &'static str) {
    match (
        listener_bound,
        wire.code_redirect_uri,
        wire.code_paste_prompt,
    ) {
        (false, Some(code_redirect), Some(code_prompt)) => (code_redirect, code_prompt),
        _ => (wire.redirect_uri, wire.paste_prompt),
    }
}

/// Bind exactly the numeric loopback address in the redirect; resolve `localhost`
/// to IPv4 so a browser using 127.0.0.1 can reach it.
pub fn loopback_bind_addr(redirect_uri: &str) -> Option<String> {
    let after_scheme = redirect_uri.split_once("://")?.1;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let (host, port_str) = authority.rsplit_once(':')?;
    let port: u16 = port_str.parse().ok()?;
    if host == "localhost" {
        return Some(format!("127.0.0.1:{port}"));
    }
    host.trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .ok()?
        .is_loopback()
        .then(|| format!("{host}:{port}"))
}

pub fn redirect_path(redirect_uri: &str) -> &str {
    let authority_and_path = redirect_uri
        .split_once("://")
        .map_or(redirect_uri, |(_, tail)| tail);
    authority_and_path
        .find('/')
        .map_or("/", |start| &authority_and_path[start..])
        .split(['?', '#'])
        .next()
        .unwrap_or("/")
}

pub async fn read_request_target(stream: &mut tokio::net::TcpStream) -> Option<(String, String)> {
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut request = Vec::new();
        let mut chunk = [0; 1024];
        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            request.extend_from_slice(&chunk[..n]);
            if request.len() > 16 * 1024 {
                return None;
            }
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                let text = std::str::from_utf8(&request).ok()?;
                let mut parts = text.lines().next()?.split_whitespace();
                return Some((parts.next()?.into(), parts.next()?.into()));
            }
        }
    })
    .await
    .ok()
    .flatten()
}

pub mod browser_page {
    const PAGE_START: &str = r#"<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="color-scheme" content="light dark">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CortexKit · sign-in</title>
<style>
:root {
    --background: #f5f6f8; --text: #23252a; --detail: #4b505b;
    --card: #fff; --border: #dde0e5; --mark: #e6f3e7; --mark-text: #286637;
    --refused: #fbeedd; --refused-text: #8a5a00;
}
@media (prefers-color-scheme: dark) {
    :root {
        --background: #101014; --text: #e8e8ea; --detail: #9a9aa2;
        --card: #17171c; --border: #2a2a31; --mark: #1e2b1e; --mark-text: #7fbf7f;
        --refused: #2e2616; --refused-text: #d9b36c;
    }
}
body {
    box-sizing: border-box; margin: 0; padding: 16px; min-height: 100vh;
    display: grid; place-items: center; background: var(--background); color: var(--text);
    font-family: system-ui, sans-serif;
}
.card {
    text-align: center; padding: 40px clamp(24px, 8vw, 56px); border-radius: 12px;
    background: var(--card); border: 1px solid var(--border);
}
.mark {
    width: 64px; height: 64px; line-height: 64px; margin: 0 auto 24px; border-radius: 50%;
    background: var(--mark); color: var(--mark-text); font-size: 32px;
}
.mark.declined { background: var(--border); color: var(--detail); }
.mark.refused { background: var(--refused); color: var(--refused-text); }
h1 { font-size: 22px; font-weight: 600; margin: 0 0 12px; }
p { margin: 0; color: var(--detail); font-size: 15px; }
</style></head><body><main class="card">"#;

    /// How the browser came back.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Return {
        Accepted,
        /// The person said no at the provider, which is no fault to report.
        Declined,
        Refused,
    }

    // Keep the text fixed: never reflect a code, state, or provider error in a browser page.
    // One wording for every caller: the same page ends sign-ins started from the
    // terminal and from the Alfonso app, so it names neither.
    fn message(returned: Return) -> String {
        let (mark, class, heading, detail) = match returned {
            Return::Accepted => (
                "✓",
                "mark",
                "You can close this tab",
                "CortexKit is finishing your sign-in.",
            ),
            Return::Declined => (
                "–",
                "mark declined",
                "Not signed in",
                "You didn't allow it, so CortexKit saved nothing. You can close this tab.",
            ),
            Return::Refused => (
                "!",
                "mark refused",
                "This sign-in didn't come through",
                "Go back to CortexKit and start the sign-in again.",
            ),
        };
        format!(
            r#"<div class="{class}" aria-hidden="true">{mark}</div><h1>{heading}</h1><p>{detail}</p>"#
        )
    }

    pub fn callback(returned: Return) -> (&'static str, String) {
        let status = match returned {
            Return::Accepted => "200 OK",
            Return::Declined => "403 Forbidden",
            Return::Refused => "400 Bad Request",
        };
        (status, page(&message(returned)))
    }

    pub fn response(returned: Return) -> String {
        let (status, body) = callback(returned);
        http_response(status, &body)
    }

    /// The browser posts its fragment to the same loopback listener without putting
    /// the access token in a GET request. The script only reveals fixed messages.
    pub fn fragment_bootstrap_response() -> String {
        let accepted = message(Return::Accepted);
        let declined = message(Return::Declined);
        let refused = message(Return::Refused);
        let content = format!(
            r#"<h1 id="finishing">Finishing sign-in…</h1>
<div id="accepted" hidden>{accepted}</div>
<div id="declined" hidden>{declined}</div>
<div id="refused" hidden>{refused}</div>
<script>
const fields = new URLSearchParams(location.hash.slice(1));
function showResult(id) {{
    document.getElementById('finishing').hidden = true;
    document.getElementById(id).hidden = false;
}}
fetch('/auth/token', {{method: 'POST', headers: {{'Content-Type': 'application/x-www-form-urlencoded'}}, body: fields.toString()}})
    .then(response => showResult(response.ok ? 'accepted' : response.status === 403 ? 'declined' : 'refused'))
    .catch(() => showResult('refused'));
</script>"#
        );
        http_response("200 OK", &page(&content))
    }

    fn page(content: &str) -> String {
        format!("{PAGE_START}{content}</main></body></html>")
    }

    fn http_response(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
             Content-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
            body.len(),
        )
    }
}

pub async fn exchange_code(
    http: &dyn HttpTransport,
    wire: &LoginProvider,
    plan: &LoginWirePlan,
    callback: &Callback,
    state: &str,
    pkce: &Pkce,
    now_ms: i64,
) -> Result<LoginTokens, LoginError> {
    exchange_code_with_pkce(
        http,
        wire,
        plan,
        callback,
        state,
        (&pkce.verifier, &pkce.challenge),
        now_ms,
    )
    .await
}

pub async fn exchange_code_with_pkce(
    http: &dyn HttpTransport,
    wire: &LoginProvider,
    plan: &LoginWirePlan,
    callback: &Callback,
    state: &str,
    (verifier, challenge): (&str, &str),
    now_ms: i64,
) -> Result<LoginTokens, LoginError> {
    match wire.exchange {
        ExchangeWire::AnthropicJson => exchange_authorization_code(
            http,
            wire.token_url,
            wire.client_id,
            &plan.redirect_uri,
            callback,
            state,
            verifier,
            now_ms,
        )
        .await
        .map(|exchange| exchange.tokens),
        ExchangeWire::HostedMcp(_) | ExchangeWire::GenericMcp => {
            let registration = plan
                .registration
                .as_ref()
                .ok_or_else(|| LoginError::Decode("MCP client registration missing".into()))?;
            let tokens = registration
                .exchange_code(http, callback, state, verifier, now_ms)
                .await?;
            // The built-in connectors all give a refresh token. Any other server may leave
            // it out, and then the login lasts until its access token ends.
            let refresh_token_missing = tokens.refresh_token.is_empty()
                && !matches!(wire.exchange, ExchangeWire::GenericMcp);
            if tokens.access_token.trim().is_empty() || refresh_token_missing {
                return Err(LoginError::Decode(
                    "MCP sign-in did not return usable tokens".into(),
                ));
            }
            Ok(tokens)
        }
        ExchangeWire::RfcForm => {
            // xAI echoes the PKCE challenge alongside the verifier; OpenAI does not.
            let extra_body: &[(&str, &str)] = if wire.exchange_echoes_challenge {
                &[
                    ("code_challenge", challenge),
                    ("code_challenge_method", "S256"),
                ]
            } else {
                &[]
            };
            exchange_authorization_code_form(
                http,
                wire.token_url,
                wire.client_id,
                &plan.redirect_uri,
                callback,
                state,
                verifier,
                extra_body,
                now_ms,
            )
            .await
        }
    }
}

pub fn uses_device_login(wire: &LoginProvider, requested_device: bool) -> bool {
    requested_device || (wire.device.is_some() && wire.authorize_url.is_empty())
}

pub enum StartDeviceError {
    Flow(DeviceFlowError),
    KimiDeviceId(std::io::Error),
}

pub async fn authorize_device(
    http: &dyn HttpTransport,
    kind: DeviceKind,
    data_dir: &Path,
    clock: &dyn DeviceClock,
    aborted: &DeviceAbort<'_>,
) -> Result<DeviceAuthorization, StartDeviceError> {
    if aborted() {
        return Err(StartDeviceError::Flow(DeviceFlowError::Cancelled));
    }
    let cfg = match kind {
        DeviceKind::Meta => meta::device_config(),
        DeviceKind::GithubCopilot => {
            let mut cfg = DeviceFlowConfig::new(
                github_copilot::DEVICE_CODE_URL,
                github_copilot::DEVICE_TOKEN_URL,
                github_copilot::CLIENT_ID,
                DeviceBodyEncoding::Json,
            );
            cfg.scope = Some("read:user".into());
            cfg.extra_headers = vec![("Accept".into(), "application/json".into())];
            cfg
        }
        DeviceKind::Kimi => {
            let device_id = kimi::ensure_device_id(&kimi::device_id_path(data_dir))
                .map_err(StartDeviceError::KimiDeviceId)?;
            let mut cfg = DeviceFlowConfig::new(
                kimi::DEVICE_AUTH_URL,
                kimi::TOKEN_URL,
                kimi::CLIENT_ID,
                DeviceBodyEncoding::Form,
            );
            cfg.extra_headers = vec![
                ("Accept".into(), "application/json".into()),
                ("User-Agent".into(), kimi::USER_AGENT.into()),
                ("X-Msh-Platform".into(), kimi::PLATFORM.into()),
                ("X-Msh-Device-Id".into(), device_id),
            ];
            cfg
        }
        DeviceKind::Xai => {
            use credentials_core::refresh_adapters::xai;
            let mut cfg = DeviceFlowConfig::new(
                xai::DEVICE_CODE_URL,
                xai::DEVICE_TOKEN_URL,
                xai::GROK_CLI_CLIENT_ID,
                DeviceBodyEncoding::Form,
            );
            cfg.scope = Some(xai::DEVICE_SCOPE.into());
            cfg.extra_headers = vec![("Accept".into(), "application/json".into())];
            cfg
        }
        DeviceKind::OpenAi => {
            return authorize_openai_device_flow(http, openai::CODEX_CLIENT_ID, clock, aborted)
                .await
                .map_err(StartDeviceError::Flow);
        }
    };
    authorize_device_flow(http, &cfg, clock, aborted)
        .await
        .map_err(StartDeviceError::Flow)
}

pub enum DeviceRecordError {
    Cancelled,
    MissingRefreshToken,
    Meta(RefreshError),
    Copilot(RefreshError),
}

pub struct DeviceRecord {
    pub record: VaultRecord,
    pub reported_identity: Option<RecordIdentity>,
    pub meta_key_expiry_field_present: Option<bool>,
}

pub async fn device_record(
    wire: &LoginProvider,
    kind: DeviceKind,
    tokens: DeviceTokens,
    http: &dyn HttpTransport,
    aborted: &DeviceAbort<'_>,
) -> Result<DeviceRecord, DeviceRecordError> {
    if aborted() {
        return Err(DeviceRecordError::Cancelled);
    }
    let (record, reported_identity, meta_key_expiry_field_present) = match kind {
        DeviceKind::Meta => {
            let minted = meta::login_record(tokens, http).await;
            if aborted() {
                return Err(DeviceRecordError::Cancelled);
            }
            let (record, fields) = minted.map_err(DeviceRecordError::Meta)?;
            (record, None, Some(fields.key_expiry_field_present))
        }
        DeviceKind::GithubCopilot => {
            let github_credential = OAuthCredential {
                access_token: String::new().into(),
                refresh_token: tokens.access_token.into(),
                expires_at_ms: None,
                token_url: github_copilot::TOKEN_URL.into(),
                client_id: Some(github_copilot::CLIENT_ID.into()),
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: vec!["read:user".into()],
            };
            let exchanged = github_copilot::GithubCopilotAdapter::new()
                .refresh(&github_credential, http)
                .await;
            if aborted() {
                return Err(DeviceRecordError::Cancelled);
            }
            let exchanged = exchanged.map_err(DeviceRecordError::Copilot)?;
            let oauth = OAuthCredential {
                access_token: exchanged.access_token,
                refresh_token: exchanged.refresh_token,
                expires_at_ms: exchanged.expires_at_ms,
                ..github_credential
            };
            (
                oauth_record(wire.adapter_name, oauth, RecordIdentity::default()),
                None,
                None,
            )
        }
        _ => {
            let (record, identity) = device_oauth_record_with_identity(wire, tokens)
                .map_err(|_| DeviceRecordError::MissingRefreshToken)?;
            (record, Some(identity), None)
        }
    };
    Ok(DeviceRecord {
        record,
        reported_identity,
        meta_key_expiry_field_present,
    })
}

#[derive(Debug)]
pub struct MissingRefreshToken;

#[cfg(any(test, feature = "test-support"))]
pub fn device_oauth_record(
    wire: &LoginProvider,
    tokens: DeviceTokens,
) -> Result<VaultRecord, MissingRefreshToken> {
    device_oauth_record_with_identity(wire, tokens).map(|(record, _)| record)
}

fn device_oauth_record_with_identity(
    wire: &LoginProvider,
    tokens: DeviceTokens,
) -> Result<(VaultRecord, RecordIdentity), MissingRefreshToken> {
    let tokens = LoginTokens {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token.ok_or(MissingRefreshToken)?,
        expires_at_ms: tokens.expires_at_ms,
        id_token: tokens.id_token,
        account: None,
        organization: None,
        scope: Default::default(),
    };
    let identity = match wire.device {
        Some(DeviceKind::OpenAi | DeviceKind::Xai) => login_identity(wire.key, &tokens),
        _ => RecordIdentity::default(),
    };
    let expires_at_ms = tokens.expires_at_ms;
    Ok((
        wire_oauth_record(wire, None, tokens, expires_at_ms, identity.clone()),
        identity,
    ))
}

pub struct BrowserRecord {
    pub record: VaultRecord,
    /// Display identity from before record normalization.
    pub identity: RecordIdentity,
    pub long_lived_not_granted: bool,
}

pub fn browser_record(
    wire: &LoginProvider,
    plan: &LoginWirePlan,
    tokens: LoginTokens,
) -> BrowserRecord {
    let anthropic = matches!(wire.exchange, ExchangeWire::AnthropicJson);
    // The Anthropic exchange only keeps a refresh token on the fallback path.
    let long_lived_not_granted = anthropic && !tokens.refresh_token.is_empty();
    // OpenAI's browser exchange can omit expires_in; its JWT holds the absolute expiry.
    let expires_at_ms = if anthropic || plan.registration.is_some() {
        tokens.expires_at_ms
    } else {
        tokens
            .expires_at_ms
            .or_else(|| access_token_expiry_ms(&tokens.access_token))
    };
    let identity = if plan.registration.is_some() {
        RecordIdentity::default()
    } else {
        login_identity(wire.key, &tokens)
    };
    BrowserRecord {
        record: wire_oauth_record(
            wire,
            plan.registration.as_ref(),
            tokens,
            expires_at_ms,
            identity.clone(),
        ),
        identity,
        long_lived_not_granted,
    }
}

pub async fn browser_plan_unavailable(
    http: &dyn HttpTransport,
    wire: &LoginProvider,
    record: &mut VaultRecord,
) -> bool {
    wire.adapter_name == "anthropic"
        && credentials_core::plan_detection::detect_login_plan(http, record)
            .await
            .is_err()
}

fn wire_oauth_record(
    wire: &LoginProvider,
    registration: Option<&mcp::Registration>,
    tokens: LoginTokens,
    expires_at_ms: Option<i64>,
    identity: RecordIdentity,
) -> VaultRecord {
    let granted_scopes = registration.and_then(|reg| reg.granted_scopes(&tokens.scope));
    let oauth = OAuthCredential {
        access_token: tokens.access_token.into(),
        refresh_token: tokens.refresh_token.into(),
        expires_at_ms,
        token_url: registration
            .map_or_else(|| wire.token_url.to_owned(), |reg| reg.token_url.clone()),
        client_id: Some(
            registration.map_or_else(|| wire.client_id.to_owned(), |reg| reg.client_id.clone()),
        ),
        client_secret: registration
            .and_then(mcp::Registration::client_secret)
            .cloned(),
        mcp_token_auth: registration
            .filter(|_| matches!(wire.exchange, ExchangeWire::GenericMcp))
            .and_then(mcp::Registration::token_auth_method),
        service_resource: registration
            .and_then(mcp::Registration::service_resource)
            .map(str::to_owned),
        scopes: if matches!(wire.exchange, ExchangeWire::GenericMcp) {
            registration
                .and_then(mcp::Registration::scope)
                .unwrap_or_default()
                .split_ascii_whitespace()
                .map(str::to_owned)
                .collect()
        } else {
            wire.scopes.iter().map(|scope| scope.to_string()).collect()
        },
    };
    let mut record = oauth_record(wire.adapter_name, oauth, identity);
    if matches!(wire.exchange, ExchangeWire::GenericMcp) {
        record.resource = registration.map(|reg| reg.address().to_owned());
    }
    record.issuer = registration.map(|reg| reg.issuer().to_owned());
    record.granted_scopes = granted_scopes;
    record
}

fn oauth_record(adapter: &str, oauth: OAuthCredential, identity: RecordIdentity) -> VaultRecord {
    let payload = SecretBytes::new(oauth.access_token.expose().as_bytes().to_vec());
    VaultRecord::new_oauth("login", adapter, oauth, payload).with_identity(identity)
}

fn login_identity(provider: &str, tokens: &LoginTokens) -> RecordIdentity {
    let account_from_token = if provider == "xai" {
        account_id_for_adapter(provider, &tokens.access_token)
    } else {
        extract_chatgpt_account_id(tokens)
    };
    // Account identity is display metadata. Anthropic sends it inline; OIDC
    // providers include it in the identity token.
    let mut identity = RecordIdentity {
        account_id: tokens
            .account
            .as_ref()
            .and_then(|a| a.uuid.clone())
            .or(account_from_token),
        email: tokens
            .account
            .as_ref()
            .and_then(|a| a.email_address.clone())
            .or_else(|| {
                let claims = decode_jwt_claims(tokens.id_token.as_deref()?)?;
                Some(claims.get("email")?.as_str()?.to_owned())
            }),
        org_name: tokens.organization.as_ref().and_then(|o| o.name.clone()),
        ..Default::default()
    };
    if let Some(claude) = tokens
        .account
        .as_ref()
        .filter(|_| provider == "anthropic")
        .and_then(|account| {
            let org = tokens.organization.as_ref()?.uuid.as_deref()?;
            credentials_core::record::ClaudeOrgIdentity::from_uuids(account.uuid.as_deref()?, org)
        })
    {
        claude.stamp(&mut identity);
    }
    identity
}

pub fn api_key_record(key: String, account_id: Option<String>) -> VaultRecord {
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "login", key.into_bytes(), None);
    match account_id {
        // Consumers of an account-scoped key use its identity to build request URLs.
        Some(account_id) => record.with_identity(RecordIdentity {
            account_id: Some(account_id),
            email: None,
            org_name: None,
            ..Default::default()
        }),
        None => record,
    }
}

pub struct ReservedDefaultProviderId(pub String);

/// An explicit selection wins. On a replacement, keep the existing provider ids
/// unless an explicit selection adds to them. Rows with a gateway service marker
/// leave provider-id changes to the store's atomic gateway check.
pub fn deposit_provider_ids(
    id: &str,
    explicit: Vec<String>,
    registered: impl FnOnce() -> Vec<RegisteredProvider>,
    has_stored_ids: impl FnOnce() -> bool,
) -> Result<Vec<String>, ReservedDefaultProviderId> {
    if parse_credential_id(id).provider.contains("-gw-") {
        return Ok(Vec::new());
    }
    if !explicit.is_empty() {
        return Ok(explicit);
    }
    let registered = registered();
    let defaults = RegisteredProvider::for_id(&registered, id)
        .map(|row| row.provider_ids.clone())
        .unwrap_or_else(|| {
            default_provider_ids(id)
                .iter()
                .map(|id| id.to_string())
                .collect()
        });
    if defaults.is_empty() || has_stored_ids() {
        return Ok(Vec::new());
    }
    if let Some(value) = defaults.iter().find(|id| id.contains("-gw-")) {
        return Err(ReservedDefaultProviderId(value.clone()));
    }
    Ok(defaults)
}

/// Use the identity-policy discriminator so an older daemon refuses a
/// replacement whose identity semantics it cannot preserve.
pub fn store_op(
    id: &str,
    record: VaultRecord,
    audit_op: AdminAuditOp,
    mode: StoreMode,
) -> AdminOpBody {
    match mode {
        StoreMode::ReplaceUnconditional => AdminOpBody::StoreWithIdentityPolicy {
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: id.to_string(),
            record: Box::new(record),
            audit_op,
            clear_identity: false,
            keep_granted_scopes: None,
            replace_account: None,
        },
        mode => AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: id.to_string(),
            record: Box::new(record),
            audit_op,
            mode,
        },
    }
}

/// Make a replacement refuse a sign-in that lost a scope the stored one was granted.
/// The store compares when it writes, so nothing can change the grant in between.
pub fn keep_granted_scopes(mut op: AdminOpBody) -> AdminOpBody {
    if let AdminOpBody::StoreWithIdentityPolicy {
        keep_granted_scopes,
        ..
    } = &mut op
    {
        *keep_granted_scopes = Some(true);
    }
    op
}

/// Let a sign-in take the place of another account: a person said so.
pub fn replace_account(op: &mut AdminOpBody) {
    if let AdminOpBody::StoreWithIdentityPolicy {
        replace_account, ..
    } = op
    {
        *replace_account = Some(true);
    }
}

pub enum DepositError<E> {
    Store(E),
    SetProviders(E),
}

/// Apply both audited ops on the same backend. A daemon caller holds the id lock
/// across resolution and this call, and supplies a lock-free applier.
pub fn commit_deposit<E>(
    op: AdminOpBody,
    id: &str,
    ids: &[String],
    mut apply: impl FnMut(AdminOpBody) -> Result<serde_json::Value, E>,
) -> Result<serde_json::Value, DepositError<E>> {
    let result = apply(op).map_err(DepositError::Store)?;
    set_deposit_providers(id, ids, apply)?;
    Ok(result)
}

pub fn set_deposit_providers<E>(
    id: &str,
    ids: &[String],
    mut apply: impl FnMut(AdminOpBody) -> Result<serde_json::Value, E>,
) -> Result<(), DepositError<E>> {
    if !ids.is_empty() {
        apply(AdminOpBody::SetProviders {
            items: None,
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: id.into(),
            mode: SetProvidersMode::Add,
            provider_ids: ids.to_vec(),
        })
        .map_err(DepositError::SetProviders)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_reply_that_proves_a_wrong_key_refuses_it() {
        let rows = credentials_core::catalog::API_KEY_PROVIDERS;
        let unrecorded = rows.iter().find(|row| row.invalid_key.is_none()).unwrap();
        let verdict = |status| classify_key_reply(unrecorded, status, b"{}");
        assert!(matches!(verdict(401), ValidationOutcome::Invalid(_)));
        // A good key that lacks one permission gets this answer, too.
        assert!(matches!(verdict(403), ValidationOutcome::Warning(_)));
        assert!(matches!(verdict(200), ValidationOutcome::Valid));

        let recorded = rows
            .iter()
            .find(|row| {
                row.invalid_key
                    .is_some_and(|evidence| evidence.error_code.is_some())
            })
            .unwrap();
        let status = recorded.invalid_key.unwrap().status;
        let other = format!(r#"{{"error":{{"code":"another-reason-{status}"}}}}"#);
        assert!(!matches!(
            classify_key_reply(recorded, status, other.as_bytes()),
            ValidationOutcome::Invalid(_)
        ));
    }

    #[test]
    fn classifies_every_callback_form_without_imposing_a_listener_path() {
        for raw in [
            "callback:/elsewhere?code=example%2Bcode&state=current&error=access_denied",
            "code=example%2Bcode&state=current&error=access_denied",
            " example+code#current ",
        ] {
            assert!(matches!(classify_callback(raw, "current"),
                CallbackInput::Code(callback) if callback.code == "example+code"));
        }
        for raw in [
            "callback:/elsewhere?error=access_denied&state=curr%65nt",
            "%65rror=access_denied&state=curr%65nt",
            "error=&state=current",
        ] {
            assert!(matches!(
                classify_callback(raw, "current"),
                CallbackInput::Denied
            ));
        }
        for raw in [
            "callback:/elsewhere?error=access_denied&state=older",
            "callback:/elsewhere&error=access_denied&state=current",
            "error=access_denied&state=older",
            "error=access_denied",
            "state=current",
            "example#older",
            "code=&state=current&error=access_denied",
            "code=&state=older",
            "code=example",
            "not a callback",
        ] {
            assert!(matches!(
                classify_callback(raw, "current"),
                CallbackInput::Invalid(_)
            ));
        }
        assert!(matches!(
            classify_callback("example#older", "current"),
            CallbackInput::Invalid(InvalidCallback::StateMismatch)
        ));
    }

    #[test]
    fn deposit_provider_ids_keeps_existing_ids_and_refuses_reserved_defaults() {
        let id = "apikey:example-test";
        let registered = || {
            vec![RegisteredProvider {
                service: "example-test".into(),
                categories: vec![],
                provider_ids: vec!["example-gw-model".into()],
                created_at_ms: 0,
                hosts: vec![],
                auth_header: None,
                auth_scheme: None,
                fusiform_provider_id: None,
            }]
        };
        assert!(matches!(
            deposit_provider_ids(id, vec![], registered, || false),
            Err(ReservedDefaultProviderId(value)) if value == "example-gw-model"
        ));
        assert!(matches!(
            deposit_provider_ids(id, vec![], registered, || true),
            Ok(ids) if ids.is_empty()
        ));
        assert!(matches!(
            deposit_provider_ids(id, vec!["explicit".into()], || unreachable!(), || unreachable!()),
            Ok(ids) if ids == ["explicit"]
        ));
    }

    #[test]
    fn deposit_adds_provider_ids_only_after_store_succeeds() {
        let id = "apikey:example";
        let ids = ["example-model".to_string()];
        let store = || {
            store_op(
                id,
                api_key_record("fixture".into(), None),
                AdminAuditOp::Put,
                StoreMode::Create,
            )
        };
        let mut applied = Vec::new();
        let result = commit_deposit(store(), id, &ids, |op| {
            applied.push(op);
            Err("store refused")
        });
        assert!(matches!(result, Err(DepositError::Store("store refused"))));
        assert_eq!(applied.len(), 1);
        assert!(
            matches!(&applied[0], AdminOpBody::Store { id: stored, mode: StoreMode::Create, .. } if stored == id)
        );

        applied.clear();
        let result = commit_deposit(store(), id, &ids, |op| {
            applied.push(op);
            if applied.len() == 1 {
                Ok(serde_json::Value::Null)
            } else {
                Err("metadata refused")
            }
        });
        assert!(matches!(
            result,
            Err(DepositError::SetProviders("metadata refused"))
        ));
        assert_eq!(applied.len(), 2);
        assert!(matches!(&applied[0], AdminOpBody::Store { .. }));
        assert!(matches!(&applied[1], AdminOpBody::SetProviders {
            credential_id, mode: SetProvidersMode::Add, provider_ids, ..
        } if credential_id == id && provider_ids == &ids));
    }
}
