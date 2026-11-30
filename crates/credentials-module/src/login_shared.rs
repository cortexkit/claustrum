//! Provider exchanges and deposit sequencing shared by the daemon and the CLI.

use std::path::Path;

use credentials_core::admin_ops::{
    AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2,
};
use credentials_core::catalog::{
    default_provider_ids, ApiKeyProvider, DeviceKind, ExchangeWire, LoginProvider,
};
use credentials_core::credential_id::parse_credential_id;
use credentials_core::device_flow::{
    authorize_device_flow, authorize_openai_device_flow, DeviceAbort, DeviceBodyEncoding,
    DeviceClock, DeviceFlowConfig, DeviceFlowError, DeviceTokens,
};
use credentials_core::oauth::OAuthCredential;
use credentials_core::oauth_login::{
    access_token_expiry_ms, account_id_for_adapter, build_authorize_url, decode_jwt_claims,
    exchange_authorization_code, exchange_authorization_code_form, extract_chatgpt_account_id,
    parse_callback, states_equal, Callback, LoginError, LoginTokens, Pkce,
};
use credentials_core::record::{CredentialKind, RecordIdentity, VaultRecord};
use credentials_core::refresh_adapters::{
    github_copilot, kimi, meta, openai, HttpTransport, RefreshAdapter, RefreshError,
};
use credentials_core::secret::SecretBytes;
use credentials_core::store::{RegisteredProvider, SetProvidersMode};
use credentials_core::DeviceAuthorization;

pub(crate) enum CallbackInput {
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

pub(crate) enum InvalidCallback {
    StateMismatch,
    Unparseable,
}

/// Classify pasted text or a query already selected by the HTTP listener.
/// Only the listener checks the request method and path.
pub(crate) fn classify_callback(raw: &str, expected_state: &str) -> CallbackInput {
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
pub(crate) struct LoginWirePlan {
    pub(crate) authorize_url: String,
    pub(crate) redirect_uri: &'static str,
    pub(crate) paste_prompt: &'static str,
}

pub(crate) fn plan_login_wire(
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
        redirect_uri,
        paste_prompt,
    })
}

pub(crate) fn resolve_redirect(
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

pub(crate) async fn read_request_target(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String)> {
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

pub(crate) async fn exchange_code(
    http: &dyn HttpTransport,
    wire: &LoginProvider,
    plan: &LoginWirePlan,
    callback: &Callback,
    state: &str,
    pkce: &Pkce,
    now_ms: i64,
) -> Result<LoginTokens, LoginError> {
    match wire.exchange {
        ExchangeWire::AnthropicJson => {
            exchange_authorization_code(
                http,
                wire.token_url,
                wire.client_id,
                plan.redirect_uri,
                callback,
                state,
                &pkce.verifier,
                now_ms,
            )
            .await
        }
        ExchangeWire::RfcForm => {
            // xAI echoes the PKCE challenge alongside the verifier; OpenAI does not.
            let extra_body: &[(&str, &str)] = if wire.exchange_echoes_challenge {
                &[
                    ("code_challenge", &pkce.challenge),
                    ("code_challenge_method", "S256"),
                ]
            } else {
                &[]
            };
            exchange_authorization_code_form(
                http,
                wire.token_url,
                wire.client_id,
                plan.redirect_uri,
                callback,
                state,
                &pkce.verifier,
                extra_body,
                now_ms,
            )
            .await
        }
    }
}

pub(crate) fn uses_device_login(wire: &LoginProvider, requested_device: bool) -> bool {
    requested_device || (wire.device.is_some() && wire.authorize_url.is_empty())
}

pub(crate) enum StartDeviceError {
    Flow(DeviceFlowError),
    KimiDeviceId(std::io::Error),
}

pub(crate) async fn authorize_device(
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

pub(crate) enum DeviceRecordError {
    Cancelled,
    MissingRefreshToken,
    Meta(RefreshError),
    Copilot(RefreshError),
}

pub(crate) struct DeviceRecord {
    pub(crate) record: VaultRecord,
    pub(crate) reported_identity: Option<RecordIdentity>,
    pub(crate) meta_key_expiry_field_present: Option<bool>,
}

pub(crate) async fn device_record(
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
pub(crate) struct MissingRefreshToken;

#[cfg(test)]
pub(crate) fn device_oauth_record(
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
    };
    let identity = match wire.device {
        Some(DeviceKind::OpenAi | DeviceKind::Xai) => login_identity(wire.key, &tokens),
        _ => RecordIdentity::default(),
    };
    let expires_at_ms = tokens.expires_at_ms;
    Ok((
        wire_oauth_record(wire, tokens, expires_at_ms, identity.clone()),
        identity,
    ))
}

/// Return the record and the display identity from before record normalization.
pub(crate) fn browser_record(
    wire: &LoginProvider,
    tokens: LoginTokens,
) -> (VaultRecord, RecordIdentity) {
    // OpenAI's browser exchange can omit expires_in; its JWT holds the absolute expiry.
    let expires_at_ms = tokens
        .expires_at_ms
        .or_else(|| access_token_expiry_ms(&tokens.access_token));
    let identity = login_identity(wire.key, &tokens);
    (
        wire_oauth_record(wire, tokens, expires_at_ms, identity.clone()),
        identity,
    )
}

pub(crate) async fn browser_plan_unavailable(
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
    tokens: LoginTokens,
    expires_at_ms: Option<i64>,
    identity: RecordIdentity,
) -> VaultRecord {
    let oauth = OAuthCredential {
        access_token: tokens.access_token.into(),
        refresh_token: tokens.refresh_token.into(),
        expires_at_ms,
        token_url: wire.token_url.to_string(),
        client_id: Some(wire.client_id.to_string()),
        client_secret: None,
        scopes: wire.scopes.iter().map(|scope| scope.to_string()).collect(),
    };
    oauth_record(wire.adapter_name, oauth, identity)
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
    RecordIdentity {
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
    }
}

pub(crate) fn api_key_record(key: String, account_id: Option<String>) -> VaultRecord {
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "login", key.into_bytes(), None);
    match account_id {
        // Consumers of an account-scoped key use its identity to build request URLs.
        Some(account_id) => record.with_identity(RecordIdentity {
            account_id: Some(account_id),
            email: None,
            org_name: None,
        }),
        None => record,
    }
}

pub(crate) struct ReservedDefaultProviderId(pub(crate) String);

/// An explicit selection wins. On a replacement, keep the existing provider ids
/// unless an explicit selection adds to them. Rows with a gateway service marker
/// leave provider-id changes to the store's atomic gateway check.
pub(crate) fn deposit_provider_ids(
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
pub(crate) fn store_op(
    id: &str,
    record: VaultRecord,
    audit_op: AdminAuditOp,
    mode: StoreMode,
) -> AdminOpBody {
    match mode {
        StoreMode::ReplaceUnconditional => AdminOpBody::StoreWithIdentityPolicy {
            v: ADMIN_OP_SCHEMA_V1,
            id: id.to_string(),
            record: Box::new(record),
            audit_op,
            clear_identity: false,
        },
        mode => AdminOpBody::Store {
            v: ADMIN_OP_SCHEMA_V1,
            id: id.to_string(),
            record: Box::new(record),
            audit_op,
            mode,
        },
    }
}

pub(crate) enum DepositError<E> {
    Store(E),
    SetProviders(E),
}

/// Apply both audited ops on the same backend. A daemon caller holds the id lock
/// across resolution and this call, and supplies a lock-free applier.
pub(crate) fn commit_deposit<E>(
    op: AdminOpBody,
    id: &str,
    ids: &[String],
    mut apply: impl FnMut(AdminOpBody) -> Result<serde_json::Value, E>,
) -> Result<serde_json::Value, DepositError<E>> {
    let result = apply(op).map_err(DepositError::Store)?;
    if !ids.is_empty() {
        apply(AdminOpBody::SetProviders {
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: id.into(),
            mode: SetProvidersMode::Add,
            provider_ids: ids.to_vec(),
        })
        .map_err(DepositError::SetProviders)?;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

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
