//! RFC 8628 device authorization flows shared by vault-native login providers.
//!
//! The engine owns the polling policy and response vocabulary. Provider drivers only
//! supply the endpoint, encoding, and headers, so a headless login cannot accidentally
//! drift from the same pending/slow-down/expiry behavior.

use std::fmt;
use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

use claustrum_model::secret::SecretString;
use serde::Deserialize;

use crate::refresh_adapters::{form_urlencode, HttpResponse, HttpTransport, RefreshError};

/// A terminal device-flow result, without raw provider text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceFlowError {
    ProviderDenied,
    Expired(DeviceExpiry),
    ProviderError(DeviceProviderError),
    Cancelled,
}

/// The two expiry sources share an outcome, but have different CLI diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceExpiry {
    Deadline,
    ProviderToken,
}

/// Safe details for the CLI's existing diagnostics. Session callers can map
/// every variant to the same provider-error outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceProviderError {
    Transport,
    Http,
    AuthorizationStatus(u16),
    AuthorizationDecode,
    LifetimeOutOfRange,
    PollTransport,
    PollStatus(u16),
    Unsupported,
    ExchangeTimeout,
    ExchangeStatus(u16),
    ExchangeDecode,
}

impl From<DeviceProviderError> for DeviceFlowError {
    fn from(error: DeviceProviderError) -> Self {
        Self::ProviderError(error)
    }
}

/// Time sources for device authorization and polling. `now`, `sleep`, and
/// `sleep_until` must use the same monotonic timeline; wall time is only for
/// a token's absolute expiry.
#[async_trait::async_trait]
pub trait DeviceClock: Sync {
    fn now(&self) -> Instant;
    fn now_ms(&self) -> i64;
    async fn sleep(&self, duration: Duration);
    async fn sleep_until(&self, deadline: Instant);
}

pub struct SystemDeviceClock;

#[async_trait::async_trait]
impl DeviceClock for SystemDeviceClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as i64)
            .unwrap_or(0)
    }

    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }

    async fn sleep_until(&self, deadline: Instant) {
        tokio::time::sleep_until(deadline).await;
    }
}

/// Returns true once the caller no longer wants provider work for this flow.
pub type DeviceAbort<'a> = dyn Fn() -> bool + Sync + 'a;

pub fn check_device_abort(aborted: &DeviceAbort<'_>) -> Result<(), DeviceFlowError> {
    if aborted() {
        Err(DeviceFlowError::Cancelled)
    } else {
        Ok(())
    }
}

/// The body encoding used by a device authorization provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceBodyEncoding {
    Json,
    Form,
}

/// Provider-specific inputs for an RFC 8628 device flow.
#[derive(Debug, Clone)]
pub struct DeviceFlowConfig {
    pub device_code_url: String,
    pub token_url: String,
    pub client_id: String,
    pub scope: Option<String>,
    pub grant_type: String,
    pub body_encoding: DeviceBodyEncoding,
    pub extra_headers: Vec<(String, String)>,
    /// The minimum interval between token polls. A provider-returned interval may
    /// increase this floor, but never shortens it.
    pub poll_floor: Duration,
}

impl DeviceFlowConfig {
    /// Construct a standard device-flow configuration with the RFC grant type.
    pub fn new(
        device_code_url: impl Into<String>,
        token_url: impl Into<String>,
        client_id: impl Into<String>,
        body_encoding: DeviceBodyEncoding,
    ) -> Self {
        Self {
            device_code_url: device_code_url.into(),
            token_url: token_url.into(),
            client_id: client_id.into(),
            scope: None,
            grant_type: "urn:ietf:params:oauth:grant-type:device_code".to_string(),
            body_encoding,
            extra_headers: Vec::new(),
            poll_floor: Duration::from_secs(5),
        }
    }
}

/// A device authorization with the instructions to present to the user and the
/// private state consumed by polling.
pub struct DeviceAuthorization {
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_in: Option<u64>,
    pub interval: Option<u64>,
    device_code: SecretString,
    deadline: Instant,
    driver: DeviceDriver,
}

enum DeviceDriver {
    Standard(DeviceFlowConfig),
    OpenAi { client_id: String },
}

impl fmt::Debug for DeviceAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthorization")
            .field("user_code", &self.user_code)
            .field("device_code", &self.device_code)
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &self.verification_uri_complete)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

impl DeviceAuthorization {
    /// The absolute deadline is fixed when the authorization response arrives,
    /// not when the caller starts polling.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub async fn poll(
        self,
        http: &dyn HttpTransport,
        clock: &dyn DeviceClock,
        aborted: &DeviceAbort<'_>,
    ) -> Result<DeviceTokens, DeviceFlowError> {
        match &self.driver {
            DeviceDriver::Standard(cfg) => poll_device_flow(http, cfg, &self, clock, aborted).await,
            DeviceDriver::OpenAi { client_id } => {
                poll_openai_device_flow(http, client_id, &self, clock, aborted).await
            }
        }
    }
}

/// Tokens returned by a successful device token poll.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceTokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// The OIDC token is used to read display identity, not stored in the vault.
    pub id_token: Option<String>,
    pub expires_at_ms: Option<i64>,
    /// Whether the token response supplied a non-null expiry field, not a JWT fallback.
    pub expiry_field_present: bool,
}

impl fmt::Debug for DeviceTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceTokens")
            .field("expires_at_ms", &self.expires_at_ms)
            .field("expiry_field_present", &self.expiry_field_present)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct DeviceAuthorizationResponse {
    user_code: String,
    device_code: SecretString,
    #[serde(alias = "verification_url")]
    verification_uri: Option<String>,
    #[serde(default)]
    verification_uri_complete: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct DeviceTokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default, deserialize_with = "crate::oauth_login::read_expires_in")]
    expires_in: Option<i64>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    interval: Option<u64>,
}

/// Poll-loop decisions shared by the standard and OpenAI's pinned device wires.
enum PollDecision<T = DeviceTokens> {
    Pending {
        slow_down: bool,
        returned_interval: Option<u64>,
    },
    Success(T),
    Terminal(DeviceFlowError),
    Failure(u16),
}

/// Run a standard RFC 8628 device flow. The sink is called once after device
/// authorization succeeds, before the first poll, so a CLI can print instructions.
pub async fn run_device_flow<F>(
    http: &dyn HttpTransport,
    cfg: &DeviceFlowConfig,
    sink: F,
) -> Result<DeviceTokens, DeviceFlowError>
where
    F: Fn(&DeviceAuthorization) + Send + Sync,
{
    let auth = authorize_device_flow(http, cfg, &SystemDeviceClock, &|| false).await?;
    sink(&auth);
    auth.poll(http, &SystemDeviceClock, &|| false).await
}

/// Request an RFC 8628 device code without polling for approval.
pub async fn authorize_device_flow(
    http: &dyn HttpTransport,
    cfg: &DeviceFlowConfig,
    clock: &dyn DeviceClock,
    aborted: &DeviceAbort<'_>,
) -> Result<DeviceAuthorization, DeviceFlowError> {
    let headers = header_refs(&cfg.extra_headers);
    let (content_type, body) = encode_device_request(
        cfg.body_encoding,
        &cfg.client_id,
        cfg.scope.as_deref(),
        None,
        &cfg.grant_type,
    );
    check_device_abort(aborted)?;
    let response = http
        .post(&cfg.device_code_url, &headers, content_type, body)
        .await;
    let authorized_at = clock.now();
    let auth: DeviceAuthorizationResponse = decode_authorization(response, aborted)?;
    Ok(DeviceAuthorization {
        user_code: auth.user_code,
        device_code: auth.device_code,
        verification_uri: auth.verification_uri.unwrap_or_default(),
        verification_uri_complete: auth.verification_uri_complete,
        expires_in: auth.expires_in,
        interval: auth.interval,
        deadline: polling_deadline(authorized_at, auth.expires_in.unwrap_or(900))?,
        driver: DeviceDriver::Standard(cfg.clone()),
    })
}

async fn poll_device_flow(
    http: &dyn HttpTransport,
    cfg: &DeviceFlowConfig,
    auth: &DeviceAuthorization,
    clock: &dyn DeviceClock,
    aborted: &DeviceAbort<'_>,
) -> Result<DeviceTokens, DeviceFlowError> {
    let initial_interval = auth.interval.unwrap_or(5);
    let interval = max_duration(Duration::from_secs(initial_interval), cfg.poll_floor);
    let poll_headers = header_refs(&cfg.extra_headers);
    let request = || async {
        let (_, body) = encode_device_request(
            cfg.body_encoding,
            &cfg.client_id,
            None,
            Some(auth.device_code.expose()),
            &cfg.grant_type,
        );
        http.post(
            &cfg.token_url,
            &poll_headers,
            content_type_for(cfg.body_encoding),
            body,
        )
        .await
    };

    run_poll_loop(request, interval, auth.deadline, clock, aborted, |poll| {
        parse_token_response(poll, clock)
    })
    .await
}

/// The OpenAI account device wire uses `device_auth_id` and `user_code` instead of
/// RFC 8628's `device_code`. Keeping this small driver separate preserves the exact
/// pinned request shape while reusing the standard closed error vocabulary.
pub async fn run_openai_device_flow<F>(
    http: &dyn HttpTransport,
    client_id: &str,
    sink: F,
) -> Result<DeviceTokens, DeviceFlowError>
where
    F: Fn(&DeviceAuthorization) + Send + Sync,
{
    let auth = authorize_openai_device_flow(http, client_id, &SystemDeviceClock, &|| false).await?;
    sink(&auth);
    auth.poll(http, &SystemDeviceClock, &|| false).await
}

/// Request an OpenAI device code without polling for approval.
pub async fn authorize_openai_device_flow(
    http: &dyn HttpTransport,
    client_id: &str,
    clock: &dyn DeviceClock,
    aborted: &DeviceAbort<'_>,
) -> Result<DeviceAuthorization, DeviceFlowError> {
    let body = serde_json::to_vec(&serde_json::json!({ "client_id": client_id }))
        .expect("serializing a fixed-shape JSON body never fails");
    check_device_abort(aborted)?;
    let response = http
        .post(
            "https://auth.openai.com/api/accounts/deviceauth/usercode",
            &[],
            "application/json",
            body,
        )
        .await;
    let authorized_at = clock.now();
    let auth: OpenAiDeviceAuthorizationResponse = decode_authorization(response, aborted)?;
    Ok(DeviceAuthorization {
        user_code: auth.user_code,
        device_code: auth.device_auth_id,
        verification_uri: "https://auth.openai.com/codex/device".into(),
        verification_uri_complete: None,
        expires_in: auth.expires_in,
        interval: auth.interval,
        deadline: polling_deadline(authorized_at, auth.expires_in.unwrap_or(900))?,
        driver: DeviceDriver::OpenAi {
            client_id: client_id.to_owned(),
        },
    })
}

fn decode_authorization<T: serde::de::DeserializeOwned>(
    response: Result<HttpResponse, RefreshError>,
    aborted: &DeviceAbort<'_>,
) -> Result<T, DeviceFlowError> {
    check_device_abort(aborted)?;
    let response = response.map_err(device_transport_error)?;
    if !(200..300).contains(&response.status) {
        return Err(DeviceProviderError::AuthorizationStatus(response.status).into());
    }
    serde_json::from_slice(&response.body)
        .map_err(|_| DeviceProviderError::AuthorizationDecode.into())
}

async fn poll_openai_device_flow(
    http: &dyn HttpTransport,
    client_id: &str,
    auth: &DeviceAuthorization,
    clock: &dyn DeviceClock,
    aborted: &DeviceAbort<'_>,
) -> Result<DeviceTokens, DeviceFlowError> {
    let interval = Duration::from_secs(auth.interval.unwrap_or(5).max(5));
    let request = || async {
        let body = serde_json::to_vec(&serde_json::json!({
            "device_auth_id": auth.device_code.expose(),
            "user_code": auth.user_code,
        }))
        .expect("serializing a fixed-shape JSON body never fails");
        let poll = http
            .post(
                "https://auth.openai.com/api/accounts/deviceauth/token",
                &[],
                "application/json",
                body,
            )
            .await?;
        // Codex reports an unapproved device as 403/404 without requiring a JSON
        // error body. Normalize that pinned response to the shared pending error.
        if poll.status == 403 || poll.status == 404 {
            return Ok(HttpResponse {
                status: 400,
                body: br#"{"error":"authorization_pending"}"#.to_vec(),
            });
        }
        Ok(poll)
    };
    match run_poll_loop(request, interval, auth.deadline, clock, aborted, |poll| {
        parse_openai_poll_response(poll, clock)
    })
    .await?
    {
        OpenAiPollSuccess::Tokens(tokens) => Ok(tokens),
        OpenAiPollSuccess::Approved {
            authorization_code,
            code_verifier,
        } => {
            exchange_openai_device_code(
                http,
                client_id,
                authorization_code.expose(),
                code_verifier.expose(),
                clock,
                aborted,
            )
            .await
        }
    }
}

enum OpenAiPollSuccess {
    Tokens(DeviceTokens),
    Approved {
        authorization_code: SecretString,
        code_verifier: SecretString,
    },
}

fn parse_openai_poll_response(
    poll: HttpResponse,
    clock: &dyn DeviceClock,
) -> PollDecision<OpenAiPollSuccess> {
    let approval = (200..300)
        .contains(&poll.status)
        .then(|| serde_json::from_slice(&poll.body).ok())
        .flatten();
    if let Some(OpenAiDevicePollResponse {
        access_token: None,
        authorization_code: Some(authorization_code),
        code_verifier: Some(code_verifier),
    }) = approval
    {
        return PollDecision::Success(OpenAiPollSuccess::Approved {
            authorization_code,
            code_verifier,
        });
    }
    match parse_token_response(poll, clock) {
        PollDecision::Success(tokens) => PollDecision::Success(OpenAiPollSuccess::Tokens(tokens)),
        PollDecision::Pending {
            slow_down,
            returned_interval,
        } => PollDecision::Pending {
            slow_down,
            returned_interval,
        },
        PollDecision::Failure(status) => PollDecision::Failure(status),
        PollDecision::Terminal(error) => PollDecision::Terminal(error),
    }
}

async fn exchange_openai_device_code(
    http: &dyn HttpTransport,
    client_id: &str,
    authorization_code: &str,
    code_verifier: &str,
    clock: &dyn DeviceClock,
    aborted: &DeviceAbort<'_>,
) -> Result<DeviceTokens, DeviceFlowError> {
    let fields = [
        ("grant_type", "authorization_code"),
        ("code", authorization_code),
        (
            "redirect_uri",
            "https://auth.openai.com/deviceauth/callback",
        ),
        ("client_id", client_id),
        ("code_verifier", code_verifier),
    ];
    // Approval was received before expiry. Redeeming its one-time code has the
    // same independent request budget as the browser OAuth token exchange.
    let deadline = clock.now() + crate::http::REQUEST_TIMEOUT;
    check_device_abort(aborted)?;
    let response = timeout_at(
        clock,
        deadline,
        http.post(
            "https://auth.openai.com/oauth/token",
            &[],
            "application/x-www-form-urlencoded",
            form_urlencode(&fields).into_bytes(),
        ),
    )
    .await;
    check_device_abort(aborted)?;
    let response = response
        .ok_or(DeviceProviderError::ExchangeTimeout)?
        .map_err(device_transport_error)?;
    let status = response.status;
    match parse_token_response(response, clock) {
        PollDecision::Success(tokens) => Ok(tokens),
        PollDecision::Terminal(error) => Err(error),
        _ if !(200..300).contains(&status) => {
            Err(DeviceProviderError::ExchangeStatus(status).into())
        }
        _ => Err(DeviceProviderError::ExchangeDecode.into()),
    }
}

#[derive(Deserialize)]
struct OpenAiDeviceAuthorizationResponse {
    #[serde(alias = "usercode")]
    user_code: String,
    device_auth_id: SecretString,
    #[serde(default, deserialize_with = "deserialize_optional_u64")]
    expires_in: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_optional_u64")]
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct OpenAiDevicePollResponse {
    #[serde(default)]
    authorization_code: Option<SecretString>,
    #[serde(default)]
    code_verifier: Option<SecretString>,
    #[serde(default)]
    access_token: Option<SecretString>,
}

fn deserialize_optional_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| serde::de::Error::custom("expected an unsigned integer"))
            .map(Some),
        serde_json::Value::String(string) => string
            .parse::<u64>()
            .map(Some)
            .map_err(|_| serde::de::Error::custom("expected an unsigned integer string")),
        _ => Err(serde::de::Error::custom("expected an unsigned integer")),
    }
}

async fn run_poll_loop<R, RequestFut, T>(
    mut request: R,
    mut interval: Duration,
    deadline: Instant,
    clock: &dyn DeviceClock,
    aborted: &DeviceAbort<'_>,
    mut parse: impl FnMut(HttpResponse) -> PollDecision<T>,
) -> Result<T, DeviceFlowError>
where
    R: FnMut() -> RequestFut,
    RequestFut: Future<Output = Result<HttpResponse, RefreshError>>,
{
    let expired = DeviceFlowError::Expired(DeviceExpiry::Deadline);
    let mut consecutive_failures = 0u8;
    loop {
        check_device_abort(aborted)?;
        let remaining = deadline.saturating_duration_since(clock.now());
        if remaining.is_zero() {
            return Err(expired);
        }
        clock.sleep(interval.min(remaining)).await;
        if clock.now() >= deadline {
            return Err(expired);
        }
        check_device_abort(aborted)?;
        let result = timeout_at(clock, deadline, request()).await;
        check_device_abort(aborted)?;
        let result = result.ok_or(expired)?;
        // A future that becomes ready on the deadline can win over the timer.
        if clock.now() >= deadline {
            return Err(expired);
        }
        let response = match result {
            Ok(response) => response,
            Err(_) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures >= 3 {
                    return Err(DeviceProviderError::PollTransport.into());
                }
                continue;
            }
        };
        match parse(response) {
            PollDecision::Success(tokens) => return Ok(tokens),
            PollDecision::Pending {
                slow_down,
                returned_interval,
            } => {
                consecutive_failures = 0;
                if slow_down {
                    // RFC 8628 increases the current interval once, independent of response hints.
                    interval = interval.saturating_add(Duration::from_secs(5));
                } else if let Some(seconds) = returned_interval {
                    interval = max_duration(interval, Duration::from_secs(seconds));
                }
            }
            PollDecision::Terminal(error) => return Err(error),
            PollDecision::Failure(status) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures >= 3 {
                    return Err(DeviceProviderError::PollStatus(status).into());
                }
            }
        }
    }
}

async fn timeout_at<F: Future>(
    clock: &dyn DeviceClock,
    deadline: Instant,
    request: F,
) -> Option<F::Output> {
    tokio::select! {
        biased;
        result = request => Some(result),
        () = clock.sleep_until(deadline) => None,
    }
}

fn polling_deadline(authorized_at: Instant, seconds: u64) -> Result<Instant, DeviceFlowError> {
    authorized_at
        .checked_add(Duration::from_secs(seconds.max(1)))
        .ok_or_else(|| DeviceProviderError::LifetimeOutOfRange.into())
}

fn parse_token_response(response: HttpResponse, clock: &dyn DeviceClock) -> PollDecision {
    let status = response.status;
    if status == 429 || (500..600).contains(&status) {
        return PollDecision::Failure(status);
    }
    let parsed = match serde_json::from_slice::<DeviceTokenResponse>(&response.body) {
        Ok(parsed) => parsed,
        Err(_) => return PollDecision::Failure(status),
    };
    if let Some(error) = parsed.error.as_deref() {
        return match error {
            "authorization_pending" => PollDecision::Pending {
                slow_down: false,
                returned_interval: parsed.interval,
            },
            "slow_down" => PollDecision::Pending {
                slow_down: true,
                returned_interval: parsed.interval,
            },
            "expired_token" => {
                PollDecision::Terminal(DeviceFlowError::Expired(DeviceExpiry::ProviderToken))
            }
            "access_denied" => PollDecision::Terminal(DeviceFlowError::ProviderDenied),
            _ => PollDecision::Terminal(DeviceProviderError::Unsupported.into()),
        };
    }
    if !(200..300).contains(&status) {
        return PollDecision::Failure(status);
    }
    let Some(access_token) = parsed.access_token else {
        return PollDecision::Failure(status);
    };
    let expires_at_ms = crate::oauth_login::relative_expiry_ms(clock.now_ms(), parsed.expires_in)
        .or_else(|| {
            parsed
                .expires_in
                .is_none()
                .then(|| crate::oauth_login::access_token_expiry_ms(&access_token))
                .flatten()
        });
    PollDecision::Success(DeviceTokens {
        access_token,
        refresh_token: parsed.refresh_token,
        id_token: parsed.id_token,
        expires_at_ms,
        expiry_field_present: parsed.expires_in.is_some(),
    })
}

fn encode_device_request(
    encoding: DeviceBodyEncoding,
    client_id: &str,
    scope: Option<&str>,
    device_code: Option<&str>,
    grant_type: &str,
) -> (&'static str, Vec<u8>) {
    match encoding {
        DeviceBodyEncoding::Json => {
            let mut body = serde_json::json!({
                "client_id": client_id,
            });
            if let Some(scope) = scope {
                body["scope"] = serde_json::Value::String(scope.to_string());
            }
            if let Some(device_code) = device_code {
                body["device_code"] = serde_json::Value::String(device_code.to_string());
                body["grant_type"] = serde_json::Value::String(grant_type.to_string());
            }
            (
                "application/json",
                serde_json::to_vec(&body).expect("serializing a fixed-shape JSON body never fails"),
            )
        }
        DeviceBodyEncoding::Form => {
            let mut pairs = vec![("client_id", client_id)];
            if let Some(scope) = scope {
                pairs.push(("scope", scope));
            }
            if let Some(device_code) = device_code {
                pairs.push(("device_code", device_code));
                pairs.push(("grant_type", grant_type));
            }
            (
                "application/x-www-form-urlencoded",
                form_urlencode(&pairs).into_bytes(),
            )
        }
    }
}

fn content_type_for(encoding: DeviceBodyEncoding) -> &'static str {
    match encoding {
        DeviceBodyEncoding::Json => "application/json",
        DeviceBodyEncoding::Form => "application/x-www-form-urlencoded",
    }
}

fn header_refs(headers: &[(String, String)]) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

fn max_duration(left: Duration, right: Duration) -> Duration {
    if left >= right {
        left
    } else {
        right
    }
}

fn device_transport_error(error: RefreshError) -> DeviceProviderError {
    match error {
        RefreshError::Transport(_) => DeviceProviderError::Transport,
        _ => DeviceProviderError::Http,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh_adapters::fixture::FixtureTransport;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    const STANDARD_AUTH: &str =
        r#"{"user_code":"FIXTURE","device_code":"private-device-sentinel"}"#;
    const OPENAI_AUTH: &str =
        r#"{"user_code":"FIXTURE","device_auth_id":"private-device-sentinel"}"#;

    fn response(status: u16, body: &str) -> Result<HttpResponse, RefreshError> {
        Ok(HttpResponse {
            status,
            body: body.as_bytes().to_vec(),
        })
    }

    async fn authorize_fixture(
        openai: bool,
        http: &dyn HttpTransport,
        clock: &dyn DeviceClock,
        aborted: &DeviceAbort<'_>,
    ) -> Result<DeviceAuthorization, DeviceFlowError> {
        if openai {
            authorize_openai_device_flow(http, "fixture-client", clock, aborted).await
        } else {
            authorize_device_flow(http, &config(), clock, aborted).await
        }
    }

    struct Sleeper<S>(S);

    #[async_trait::async_trait]
    impl<S, F> DeviceClock for Sleeper<S>
    where
        S: Fn(Duration) -> F + Sync,
        F: Future<Output = ()> + Send,
    {
        fn now(&self) -> Instant {
            SystemDeviceClock.now()
        }

        fn now_ms(&self) -> i64 {
            1_000_000
        }

        async fn sleep(&self, duration: Duration) {
            (self.0)(duration).await;
        }

        async fn sleep_until(&self, deadline: Instant) {
            SystemDeviceClock.sleep_until(deadline).await;
        }
    }

    async fn run_device_flow_with_sleeper<S, F>(
        http: &dyn HttpTransport,
        cfg: &DeviceFlowConfig,
        sink: &dyn Fn(&DeviceAuthorization),
        sleep: S,
    ) -> Result<DeviceTokens, DeviceFlowError>
    where
        S: Fn(Duration) -> F + Sync,
        F: Future<Output = ()> + Send,
    {
        let clock = Sleeper(sleep);
        let auth = authorize_device_flow(http, cfg, &clock, &|| false).await?;
        sink(&auth);
        auth.poll(http, &clock, &|| false).await
    }

    async fn run_openai_device_flow_with_sleeper<S, F>(
        http: &dyn HttpTransport,
        client_id: &str,
        sink: &dyn Fn(&DeviceAuthorization),
        sleep: S,
    ) -> Result<DeviceTokens, DeviceFlowError>
    where
        S: Fn(Duration) -> F + Sync,
        F: Future<Output = ()> + Send,
    {
        let clock = Sleeper(sleep);
        let auth = authorize_openai_device_flow(http, client_id, &clock, &|| false).await?;
        sink(&auth);
        auth.poll(http, &clock, &|| false).await
    }

    #[tokio::test(start_paused = true)]
    async fn device_authorization_debug_redacts_private_code_and_preserves_public_url() {
        for (openai, body, url) in [
            (false, STANDARD_AUTH, ""),
            (true, OPENAI_AUTH, "https://auth.openai.com/codex/device"),
        ] {
            let http = FixtureTransport::new(vec![response(200, body)]);
            let auth = authorize_fixture(openai, &http, &SystemDeviceClock, &|| false)
                .await
                .unwrap();
            assert_eq!(
                http.requests().len(),
                1,
                "authorization alone does not poll"
            );
            assert_eq!(auth.verification_uri, url);
            let rendered = format!("{auth:?}");
            assert!(rendered.contains("FIXTURE"));
            assert!(
                !rendered.contains("private-device-sentinel"),
                "Debug exposed the private device code"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn both_drivers_use_injected_sleep_intervals_and_wall_expiry() {
        for (openai, auth) in [(false, STANDARD_AUTH), (true, OPENAI_AUTH)] {
            let mut replies = vec![response(200, auth)];
            if openai {
                replies.extend([response(403, ""), response(404, "")]);
            }
            replies.extend([
                response(400, r#"{"error":"authorization_pending","interval":11}"#),
                response(400, r#"{"error":"slow_down"}"#),
                response(200, r#"{"access_token":"fixture","expires_in":42}"#),
            ]);
            let http = FixtureTransport::new(replies);
            let waits = Mutex::new(Vec::new());
            let clock = Sleeper(|duration: Duration| {
                waits.lock().unwrap().push(duration.as_secs());
                async {}
            });
            let auth = authorize_fixture(openai, &http, &clock, &|| false)
                .await
                .unwrap();
            let tokens = auth.poll(&http, &clock, &|| false).await.unwrap();
            let expected: &[u64] = if openai {
                &[5, 5, 5, 11, 16]
            } else {
                &[5, 11, 16]
            };
            assert_eq!(waits.into_inner().unwrap(), expected);
            assert_eq!(tokens.expires_at_ms, Some(1_042_000));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn device_failures_are_typed_without_provider_text() {
        for (status, body, expected) in [
            (
                400,
                r#"{"error":"expired_token"}"#,
                DeviceFlowError::Expired(DeviceExpiry::ProviderToken),
            ),
            (
                400,
                r#"{"error":"provider-secret-sentinel"}"#,
                DeviceProviderError::Unsupported.into(),
            ),
        ] {
            let http =
                FixtureTransport::new(vec![response(200, STANDARD_AUTH), response(status, body)]);
            let result =
                run_device_flow_with_sleeper(&http, &config(), &|_| {}, |_| async {}).await;
            assert_eq!(result, Err(expected));
            assert_eq!(http.requests().len(), 2);
        }
        for (status, expected) in [
            (401, DeviceProviderError::AuthorizationStatus(401)),
            (200, DeviceProviderError::AuthorizationDecode),
        ] {
            let http = FixtureTransport::new(vec![response(status, "not-json")]);
            let err = authorize_device_flow(&http, &config(), &SystemDeviceClock, &|| false)
                .await
                .unwrap_err();
            assert_eq!(err, expected.into());
            assert_eq!(http.requests().len(), 1);
        }
        let http = FixtureTransport::new(vec![
            response(200, STANDARD_AUTH),
            Err(RefreshError::Transport("provider-secret-sentinel".into())),
            Err(RefreshError::Transport("provider-secret-sentinel".into())),
            Err(RefreshError::Transport("provider-secret-sentinel".into())),
        ]);
        let result = run_device_flow_with_sleeper(&http, &config(), &|_| {}, |_| async {}).await;
        assert_eq!(result, Err(DeviceProviderError::PollTransport.into()));
        assert_eq!(http.requests().len(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn abort_during_poll_wait_prevents_the_request_in_both_drivers() {
        for (openai, body) in [(false, STANDARD_AUTH), (true, OPENAI_AUTH)] {
            let http = FixtureTransport::new(vec![response(200, body)]);
            let abort = AtomicBool::new(false);
            let clock = Sleeper(|_| {
                abort.store(true, Ordering::SeqCst);
                async {}
            });
            let aborted = || abort.load(Ordering::SeqCst);
            let auth = authorize_fixture(openai, &http, &clock, &aborted)
                .await
                .unwrap();
            assert_eq!(
                auth.poll(&http, &clock, &aborted).await,
                Err(DeviceFlowError::Cancelled)
            );
            assert_eq!(http.requests().len(), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn abort_while_openai_poll_is_in_flight_discards_approval_without_an_exchange() {
        struct AbortOnPoll(FixtureTransport, AtomicBool);
        #[async_trait::async_trait]
        impl HttpTransport for AbortOnPoll {
            async fn post(
                &self,
                url: &str,
                headers: &[(&str, &str)],
                content_type: &str,
                body: Vec<u8>,
            ) -> Result<HttpResponse, RefreshError> {
                let result = self.0.post(url, headers, content_type, body).await;
                if self.0.requests().len() == 2 {
                    self.1.store(true, Ordering::SeqCst);
                }
                result
            }
        }

        let http = AbortOnPoll(
            FixtureTransport::new(vec![
                response(200, OPENAI_AUTH),
                response(
                    200,
                    r#"{"authorization_code":"fixture-code","code_verifier":"fixture-verifier"}"#,
                ),
            ]),
            AtomicBool::new(false),
        );
        let aborted = || http.1.load(Ordering::SeqCst);
        let auth =
            authorize_openai_device_flow(&http, "fixture-client", &SystemDeviceClock, &aborted)
                .await
                .unwrap();
        assert_eq!(
            auth.poll(&http, &SystemDeviceClock, &aborted).await,
            Err(DeviceFlowError::Cancelled)
        );
        assert_eq!(http.0.requests().len(), 2);
    }

    #[tokio::test]
    async fn meta_device_pending_slow_down_success_reuses_rfc8628_without_scope() {
        use crate::refresh_adapters::meta::{device_config, fixtures};
        for (body, optional) in [
            (fixtures::DEVICE_TOKEN, false),
            (fixtures::DEVICE_TOKEN_OPTIONALS, true),
        ] {
            let http = FixtureTransport::new(
                [
                    (200, fixtures::DEVICE_AUTH),
                    (400, fixtures::PENDING),
                    (400, fixtures::SLOW_DOWN),
                    (200, body),
                ]
                .into_iter()
                .map(|(status, body)| {
                    Ok(HttpResponse {
                        status,
                        body: body.as_bytes().to_vec(),
                    })
                })
                .collect(),
            );
            let waits = Arc::new(Mutex::new(Vec::new()));
            let seen = waits.clone();
            let tokens = run_device_flow_with_sleeper(
                &http,
                &device_config(),
                &|auth| {
                    assert_eq!(auth.user_code, "ABCD-EFGH");
                    assert_eq!(auth.verification_uri, "https://auth.meta.com/device");
                },
                move |duration| {
                    seen.lock().unwrap().push(duration);
                    async {}
                },
            )
            .await
            .unwrap();
            assert_eq!(tokens.access_token, "meta-identity-token");
            assert_eq!(
                tokens.refresh_token.as_deref(),
                optional.then_some("meta-refresh-token")
            );
            assert_eq!(tokens.expiry_field_present, optional);
            assert_eq!(
                *waits.lock().unwrap(),
                [
                    Duration::from_secs(5),
                    Duration::from_secs(5),
                    Duration::from_secs(10)
                ]
            );
            let requests = http.requests();
            assert_eq!(requests.len(), 4);
            assert_eq!(
                requests[0].url,
                "https://auth.meta.com/oidc/device/authorization/"
            );
            assert_eq!(requests[0].body, b"client_id=1031625952748946");
            // auth.meta.com redirects a request without a User-Agent to its
            // unsupported-browser page, so every Meta call must carry these headers.
            let meta_headers: Vec<(String, String)> = vec![
                (
                    "User-Agent".into(),
                    crate::refresh_adapters::meta::USER_AGENT.into(),
                ),
                ("Accept".into(), "application/json".into()),
                ("x-api-version".into(), "1.0.0".into()),
            ];
            for request in &requests {
                assert_eq!(request.headers, meta_headers);
            }
            for request in &requests[1..] {
                assert_eq!(request.url, "https://auth.meta.com/oidc/device/token/");
                assert_eq!(request.content_type, "application/x-www-form-urlencoded");
                let pairs: std::collections::BTreeMap<_, _> =
                    url::form_urlencoded::parse(&request.body)
                        .into_owned()
                        .collect();
                assert_eq!(
                    pairs,
                    std::collections::BTreeMap::from([
                        ("client_id".to_string(), "1031625952748946".to_string()),
                        ("device_code".to_string(), "meta-device".to_string()),
                        (
                            "grant_type".to_string(),
                            "urn:ietf:params:oauth:grant-type:device_code".to_string()
                        ),
                    ])
                );
            }
        }
    }

    fn config() -> DeviceFlowConfig {
        let mut config = DeviceFlowConfig::new(
            "https://issuer.test/device",
            "https://issuer.test/token",
            "client-123",
            DeviceBodyEncoding::Json,
        );
        config.scope = Some("read:user".into());
        config.extra_headers = vec![("Accept".into(), "application/json".into())];
        config.poll_floor = Duration::from_millis(1);
        config
    }

    #[tokio::test]
    async fn pending_then_slow_down_then_success_uses_exact_requests_and_grows_wait() {
        let http = FixtureTransport::new(vec![
            Ok(HttpResponse {
                status: 200,
                body: br#"{"user_code":"ABCD-EFGH","device_code":"device-1","verification_uri":"https://issuer.test/verify","expires_in":120,"interval":1}"#.to_vec(),
            }),
            Ok(HttpResponse {
                status: 400,
                body: br#"{"error":"authorization_pending"}"#.to_vec(),
            }),
            Ok(HttpResponse {
                status: 400,
                body: br#"{"error":"slow_down","interval":2}"#.to_vec(),
            }),
            Ok(HttpResponse {
                status: 200,
                body: br#"{"access_token":"access-1","token_type":"bearer","scope":"read:user"}"#.to_vec(),
            }),
        ]);
        let waits = Arc::new(Mutex::new(Vec::new()));
        let seen_waits = Arc::clone(&waits);
        let mut cfg = config();
        cfg.device_code_url = "https://github.com/login/device/code".into();
        cfg.token_url = "https://github.com/login/oauth/access_token".into();
        cfg.client_id = "Ov23li8tweQw6odWQebz".into();
        cfg.poll_floor = Duration::from_secs(1);
        let shown = Arc::new(Mutex::new(None));
        let shown_sink = Arc::clone(&shown);
        let sink = move |auth: &DeviceAuthorization| {
            *shown_sink.lock().unwrap() = Some(auth.user_code.clone());
        };
        let tokens = run_device_flow_with_sleeper(&http, &cfg, &sink, move |duration| {
            seen_waits.lock().unwrap().push(duration);
            async {}
        })
        .await
        .unwrap();

        assert_eq!(tokens.access_token, "access-1");
        assert_eq!(tokens.refresh_token, None);
        assert_eq!(shown.lock().unwrap().as_deref(), Some("ABCD-EFGH"));

        let requests = http.requests();
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[0].url, "https://github.com/login/device/code");
        assert_eq!(requests[0].content_type, "application/json");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&requests[0].body).unwrap(),
            serde_json::json!({"client_id":"Ov23li8tweQw6odWQebz","scope":"read:user"})
        );
        assert_eq!(
            requests[1].url,
            "https://github.com/login/oauth/access_token"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&requests[1].body).unwrap(),
            serde_json::json!({"client_id":"Ov23li8tweQw6odWQebz","device_code":"device-1","grant_type":"urn:ietf:params:oauth:grant-type:device_code"})
        );
        assert_eq!(
            requests[1].headers,
            vec![("Accept".into(), "application/json".into())]
        );
        assert_eq!(
            waits.lock().unwrap().as_slice(),
            &[
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(6)
            ]
        );
    }

    #[tokio::test]
    async fn provider_form_wire_uses_auth_scope_then_exact_poll_body() {
        let http = FixtureTransport::new(vec![
            Ok(HttpResponse {
                status: 200,
                body: br#"{"user_code":"KIMI-CODE","device_code":"kimi-device","verification_uri":"https://auth.kimi.com/verify","expires_in":60,"interval":0}"#.to_vec(),
            }),
            Ok(HttpResponse {
                status: 200,
                body: br#"{"access_token":"kimi-access","refresh_token":"kimi-refresh","expires_in":3600}"#.to_vec(),
            }),
        ]);
        let mut cfg = DeviceFlowConfig::new(
            "https://auth.kimi.com/api/oauth/device_authorization",
            "https://auth.kimi.com/api/oauth/token",
            "17e5f671-d194-4dfb-9706-5516cb48c098",
            DeviceBodyEncoding::Form,
        );
        cfg.extra_headers = vec![
            ("Accept".into(), "application/json".into()),
            ("User-Agent".into(), "cortexkit-credentials/0.1.0".into()),
            ("X-Msh-Platform".into(), "kimi_cli".into()),
            (
                "X-Msh-Device-Id".into(),
                "0123456789abcdef0123456789abcdef".into(),
            ),
        ];
        let waits = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&waits);
        run_device_flow_with_sleeper(&http, &cfg, &|_| {}, move |duration| {
            seen.lock().unwrap().push(duration);
            async {}
        })
        .await
        .unwrap();
        let requests = http.requests();
        assert_eq!(
            String::from_utf8(requests[0].body.clone()).unwrap(),
            "client_id=17e5f671-d194-4dfb-9706-5516cb48c098"
        );
        assert_eq!(
            String::from_utf8(requests[1].body.clone()).unwrap(),
            "client_id=17e5f671-d194-4dfb-9706-5516cb48c098&device_code=kimi-device&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code"
        );
        assert_eq!(requests[0].headers, requests[1].headers);
        assert_eq!(waits.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn xai_form_wire_uses_device_scope_and_grant() {
        let http = FixtureTransport::new(vec![
            Ok(HttpResponse {
                status: 200,
                body: br#"{"user_code":"XAI-CODE","device_code":"xai-device","verification_uri":"https://auth.x.ai/verify","expires_in":60,"interval":0}"#.to_vec(),
            }),
            Ok(HttpResponse {
                status: 200,
                body: br#"{"access_token":"xai-access","refresh_token":"xai-refresh","expires_in":3600}"#.to_vec(),
            }),
        ]);
        let mut cfg = DeviceFlowConfig::new(
            "https://auth.x.ai/oauth2/device/code",
            "https://auth.x.ai/oauth2/token",
            "b1a00492-073a-47ea-816f-4c329264a828",
            DeviceBodyEncoding::Form,
        );
        cfg.scope = Some("openid profile email offline_access grok-cli:access api:access".into());
        cfg.extra_headers = vec![("Accept".into(), "application/json".into())];
        cfg.poll_floor = Duration::ZERO;
        run_device_flow_with_sleeper(&http, &cfg, &|_| {}, |_| async {})
            .await
            .unwrap();
        let requests = http.requests();
        assert_eq!(
            String::from_utf8(requests[0].body.clone()).unwrap(),
            "client_id=b1a00492-073a-47ea-816f-4c329264a828&scope=openid+profile+email+offline_access+grok-cli%3Aaccess+api%3Aaccess"
        );
        assert_eq!(
            String::from_utf8(requests[1].body.clone()).unwrap(),
            "client_id=b1a00492-073a-47ea-816f-4c329264a828&device_code=xai-device&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code"
        );
        assert_eq!(requests[0].headers, requests[1].headers);
    }

    #[tokio::test]
    async fn openai_pinned_wire_polls_then_exchanges_authorization_code() {
        let http = FixtureTransport::new(vec![
            Ok(HttpResponse {
                status: 200,
                body: br#"{"device_auth_id":"auth-id","user_code":"ABCD-1234","interval":"0"}"#.to_vec(),
            }),
            Ok(HttpResponse {
                status: 200,
                body: br#"{"authorization_code":"authorization-code","code_challenge":"challenge","code_verifier":"verifier"}"#.to_vec(),
            }),
            Ok(HttpResponse {
                status: 200,
                body: br#"{"access_token":"openai-access","refresh_token":"openai-refresh"}"#.to_vec(),
            }),
        ]);
        let tokens = run_openai_device_flow_with_sleeper(
            &http,
            "app_EMoamEEZ73f0CkXaXp7hrann",
            &|_| {},
            |duration| {
                assert_eq!(
                    duration,
                    Duration::from_secs(5),
                    "OpenAI polling must have a floor"
                );
                async {}
            },
        )
        .await
        .unwrap();
        assert_eq!(tokens.access_token, "openai-access");
        assert_eq!(tokens.refresh_token.as_deref(), Some("openai-refresh"));
        let requests = http.requests();
        assert_eq!(
            requests[0].url,
            "https://auth.openai.com/api/accounts/deviceauth/usercode"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&requests[0].body).unwrap(),
            serde_json::json!({"client_id":"app_EMoamEEZ73f0CkXaXp7hrann"})
        );
        assert_eq!(
            requests[1].url,
            "https://auth.openai.com/api/accounts/deviceauth/token"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&requests[1].body).unwrap(),
            serde_json::json!({"device_auth_id":"auth-id","user_code":"ABCD-1234"})
        );
        assert_eq!(requests[2].url, "https://auth.openai.com/oauth/token");
        assert_eq!(
            requests[2].content_type,
            "application/x-www-form-urlencoded"
        );
        assert_eq!(
            String::from_utf8(requests[2].body.clone()).unwrap(),
            "grant_type=authorization_code&code=authorization-code&redirect_uri=https%3A%2F%2Fauth.openai.com%2Fdeviceauth%2Fcallback&client_id=app_EMoamEEZ73f0CkXaXp7hrann&code_verifier=verifier"
        );
    }

    #[tokio::test]
    async fn json_throttle_and_unavailable_responses_keep_polling() {
        for status in [429, 503] {
            let http = FixtureTransport::new(vec![
                Ok(HttpResponse {
                    status: 200,
                    body: br#"{"user_code":"CODE","device_code":"DEVICE","expires_in":120}"#
                        .to_vec(),
                }),
                Ok(HttpResponse {
                    status,
                    body: br#"{"error":"temporarily_unavailable"}"#.to_vec(),
                }),
                Ok(HttpResponse {
                    status: 200,
                    body: br#"{"access_token":"new"}"#.to_vec(),
                }),
            ]);
            let tokens = run_device_flow_with_sleeper(&http, &config(), &|_| {}, |_| async {})
                .await
                .unwrap();
            assert!(tokens.access_token == "new");
            assert_eq!(http.requests().len(), 3);
        }
        let http = FixtureTransport::new(vec![
            Ok(HttpResponse {
                status: 200,
                body: br#"{"user_code":"CODE","device_code":"DEVICE","expires_in":120}"#.to_vec(),
            }),
            Ok(HttpResponse {
                status: 400,
                body: br#"{"error":"access_denied"}"#.to_vec(),
            }),
        ]);
        let result = run_device_flow_with_sleeper(&http, &config(), &|_| {}, |_| async {}).await;
        assert_eq!(result, Err(DeviceFlowError::ProviderDenied));
        assert_eq!(http.requests().len(), 2);
    }

    #[tokio::test]
    async fn three_invalid_poll_responses_are_terminal() {
        let http = FixtureTransport::new(vec![
            Ok(HttpResponse {
                status: 200,
                body: br#"{"user_code":"CODE","device_code":"DEVICE","verification_uri":"https://issuer.test/verify","expires_in":120}"#.to_vec(),
            }),
            Ok(HttpResponse { status: 500, body: b"no-json".to_vec() }),
            Ok(HttpResponse { status: 500, body: b"no-json".to_vec() }),
            Ok(HttpResponse { status: 500, body: b"no-json".to_vec() }),
        ]);
        let mut cfg = config();
        cfg.poll_floor = Duration::ZERO;
        let err = run_device_flow_with_sleeper(&http, &cfg, &|_| {}, |_| async {})
            .await
            .unwrap_err();
        assert_eq!(
            err,
            DeviceFlowError::ProviderError(DeviceProviderError::PollStatus(500))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn openai_redeems_timely_approval_with_a_separate_bounded_exchange() {
        struct DelayedExchange(FixtureTransport, Duration);
        #[async_trait::async_trait]
        impl HttpTransport for DelayedExchange {
            async fn post(
                &self,
                url: &str,
                headers: &[(&str, &str)],
                content_type: &str,
                body: Vec<u8>,
            ) -> Result<HttpResponse, RefreshError> {
                if url == crate::refresh_adapters::openai::TOKEN_URL {
                    tokio::time::sleep(self.1).await;
                }
                self.0.post(url, headers, content_type, body).await
            }
        }
        for (delay, accepted) in [(3, true), (31, false)] {
            let response = |body: &[u8]| {
                Ok(HttpResponse {
                    status: 200,
                    body: body.to_vec(),
                })
            };
            let http = DelayedExchange(FixtureTransport::new(vec![
                response(br#"{"device_auth_id":"auth-id","user_code":"ABCD","expires_in":7}"#),
                response(br#"{"authorization_code":"fixture-code","code_verifier":"fixture-verifier"}"#),
                response(br#"{"access_token":"fixture-token"}"#),
            ]), Duration::from_secs(delay));
            let result = run_openai_device_flow(&http, "fixture-client", |_| {}).await;
            if accepted {
                assert!(result.is_ok(), "approval before expiry may finish after it");
            } else {
                assert_eq!(result, Err(DeviceProviderError::ExchangeTimeout.into()));
            }
        }
    }
}

#[cfg(test)]
mod expiry_rules {
    use super::*;

    // Use a different epoch so direct Tokio reads and timers cannot accidentally
    // satisfy these tests instead of the injected clock.
    struct ShiftedClock;

    impl ShiftedClock {
        const SHIFT: Duration = Duration::from_secs(3600);
    }

    #[async_trait::async_trait]
    impl DeviceClock for ShiftedClock {
        fn now(&self) -> Instant {
            Instant::now() + Self::SHIFT
        }

        fn now_ms(&self) -> i64 {
            2_000_000
        }

        async fn sleep(&self, duration: Duration) {
            tokio::time::sleep(duration).await;
        }

        async fn sleep_until(&self, deadline: Instant) {
            tokio::time::sleep_until(deadline - Self::SHIFT).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn split_device_flow_keeps_authorization_deadline_during_a_held_poll() {
        struct HeldPoll(tokio::sync::Notify);
        #[async_trait::async_trait]
        impl HttpTransport for HeldPoll {
            async fn post(
                &self,
                url: &str,
                _: &[(&str, &str)],
                _: &str,
                _: Vec<u8>,
            ) -> Result<HttpResponse, RefreshError> {
                if url.ends_with("/device") {
                    return Ok(HttpResponse {
                        status: 200,
                        body: br#"{"user_code":"FIXTURE","device_code":"private","expires_in":9}"#
                            .to_vec(),
                    });
                }
                self.0.notify_one();
                std::future::pending().await
            }
        }
        let http = HeldPoll(tokio::sync::Notify::new());
        let cfg = DeviceFlowConfig::new(
            "https://issuer.test/device",
            "https://issuer.test/token",
            "fixture-client",
            DeviceBodyEncoding::Form,
        );
        let started = ShiftedClock.now();
        let auth = authorize_device_flow(&http, &cfg, &ShiftedClock, &|| false)
            .await
            .unwrap();
        assert_eq!(auth.deadline(), started + Duration::from_secs(9));
        tokio::time::advance(Duration::from_secs(2)).await;
        let (result, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(auth.poll(&http, &ShiftedClock, &|| false), async {
                http.0.notified().await;
                tokio::time::advance(Duration::from_secs(3)).await;
            })
        })
        .await
        .expect("the held poll must start and then end at the authorization deadline");
        assert_eq!(
            result,
            Err(DeviceFlowError::Expired(DeviceExpiry::Deadline))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn device_authorization_deadline_cancels_an_in_flight_poll() {
        let mut polls = 0;
        let request = || {
            polls += 1;
            async {
                tokio::time::sleep(Duration::from_secs(3)).await;
                Ok(HttpResponse {
                    status: 200,
                    body: br#"{"access_token":"late"}"#.to_vec(),
                })
            }
        };
        let lifetime = Duration::from_secs(7);
        let result = tokio::time::timeout(
            lifetime + Duration::from_millis(1),
            run_poll_loop(
                request,
                Duration::from_secs(5),
                Instant::now() + lifetime,
                &SystemDeviceClock,
                &|| false,
                |poll| parse_token_response(poll, &SystemDeviceClock),
            ),
        )
        .await
        .expect("an in-flight poll must not postpone expiry");
        assert_eq!(
            result,
            Err(DeviceFlowError::Expired(DeviceExpiry::Deadline))
        );
        assert_eq!(polls, 1);
    }

    #[test]
    fn token_poll_keeps_the_account_identity_token() {
        let body = br#"{"access_token":"new","id_token":"identity-jwt"}"#.to_vec();
        match parse_token_response(HttpResponse { status: 200, body }, &SystemDeviceClock) {
            PollDecision::Success(tokens) => {
                assert!(tokens.id_token.as_deref() == Some("identity-jwt"))
            }
            _ => panic!("expected device tokens"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn device_poll_wait_is_clamped_after_slow_down() {
        let mut polls = 0;
        let request = || {
            polls += 1;
            std::future::ready(Ok(HttpResponse {
                status: 400,
                body: br#"{"error":"slow_down"}"#.to_vec(),
            }))
        };
        let lifetime = Duration::from_secs(7);
        let result = tokio::time::timeout(
            lifetime + Duration::from_millis(1),
            run_poll_loop(
                request,
                Duration::from_secs(5),
                Instant::now() + lifetime,
                &SystemDeviceClock,
                &|| false,
                |poll| parse_token_response(poll, &SystemDeviceClock),
            ),
        )
        .await
        .expect("device flow must return at expiry even after slow_down");
        assert_eq!(
            result,
            Err(DeviceFlowError::Expired(DeviceExpiry::Deadline))
        );
        assert_eq!(polls, 1, "must not poll again after expiry");
    }

    #[test]
    fn device_tokens_without_lifetime_use_access_jwt_expiry() {
        let jwt = format!(
            "e30.{}.sig",
            crate::encoding::base64url(br#"{"exp":2000000000}"#)
        );
        let body = serde_json::to_vec(&serde_json::json!({"access_token":jwt})).unwrap();
        match parse_token_response(HttpResponse { status: 200, body }, &SystemDeviceClock) {
            PollDecision::Success(tokens) => {
                assert_eq!(tokens.expires_at_ms, Some(2_000_000_000_000))
            }
            _ => panic!("expected tokens"),
        }
    }
    #[test]
    fn unrepresentable_device_deadline_is_an_error_not_a_panic() {
        assert!(polling_deadline(Instant::now(), u64::MAX).is_err());
        assert!(polling_deadline(Instant::now(), 900).is_ok());
    }
}
