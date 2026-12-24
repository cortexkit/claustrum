//! Cursor browser-poll login and refresh support.
//!
//! Cursor's CLI login is deliberately not a localhost callback: the browser is
//! sent to a deep-control page and the CLI polls a short-lived challenge. The
//! refresh endpoint uses the returned refresh token as a bearer credential and
//! may rotate it.

use async_trait::async_trait;
use serde::Deserialize;
use url::Url;

use super::{HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens};
use crate::oauth::OAuthCredential;
use crate::oauth_login::{decode_jwt_claims, LoginTokens, Pkce};

pub const ADAPTER_NAME: &str = "cursor";
pub const DEFAULT_ID: &str = "oauth:cursor";
pub const LOGIN_URL: &str = "https://cursor.com/loginDeepControl";
pub const POLL_URL: &str = "https://api2.cursor.sh/auth/poll";
pub const TOKEN_URL: &str = "https://api2.cursor.sh/auth/exchange_user_api_key";
pub const LOGIN_MODE: &str = "login";
pub const REDIRECT_TARGET: &str = "cli";
const MAX_ATTEMPTS: usize = 150;
const MAX_BACKOFF_MS: u64 = 10_000;
const INITIAL_BACKOFF_MS: u64 = 1_000;
/// Cursor's response normally carries a JWT expiry; this keeps a malformed token
/// from being treated as permanently fresh while still allowing a short retry window.
pub const FALLBACK_ACCESS_TTL_MS: i64 = 5 * 60 * 1000;

/// The data needed to present a Cursor browser-poll login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorLoginStart {
    pub uuid: String,
    pub authorize_url: String,
    pub verifier: String,
}

/// Start a Cursor login from a generated PKCE pair.
pub fn start_login(pkce: &Pkce) -> Result<CursorLoginStart, url::ParseError> {
    let uuid = generate_uuid_v4().map_err(|_| url::ParseError::EmptyHost)?;
    let authorize_url = authorize_url(pkce, &uuid)?;
    Ok(CursorLoginStart {
        uuid,
        authorize_url,
        verifier: pkce.verifier.clone(),
    })
}

/// Build Cursor's exact deep-control URL. The verifier is never placed in this URL.
pub fn authorize_url(pkce: &Pkce, uuid: &str) -> Result<String, url::ParseError> {
    let mut url = Url::parse(LOGIN_URL)?;
    url.query_pairs_mut()
        .append_pair("challenge", &pkce.challenge)
        .append_pair("uuid", uuid)
        .append_pair("mode", LOGIN_MODE)
        .append_pair("redirectTarget", REDIRECT_TARGET);
    Ok(url.to_string())
}

fn generate_uuid_v4() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorPollResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub enum CursorPollError {
    Transport(String),
    Decode(String),
    TerminalStatus(u16),
    TerminalTransport,
    AttemptLimit,
}

impl std::fmt::Display for CursorPollError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(_) => f.write_str("Cursor login poll transport failed"),
            Self::Decode(_) => f.write_str("Cursor login poll response was invalid"),
            Self::TerminalStatus(status) => write!(f, "Cursor login poll returned status {status}"),
            Self::TerminalTransport => f.write_str("Cursor login poll transport failed repeatedly"),
            Self::AttemptLimit => f.write_str("Cursor login poll timed out"),
        }
    }
}

impl std::error::Error for CursorPollError {}

/// The small GET seam keeps the browser-poll logic deterministic in conformance tests.
#[async_trait]
pub trait CursorPollTransport: Send + Sync {
    async fn get(&self, url: &str) -> Result<CursorPollResponse, CursorPollError>;
}

/// A production GET transport for Cursor's poll endpoint.
pub struct ReqwestCursorPollTransport {
    transport: crate::http::ReqwestTransport,
}

impl ReqwestCursorPollTransport {
    pub fn new() -> Result<Self, CursorPollError> {
        let transport = crate::http::ReqwestTransport::new()
            .map_err(|e| CursorPollError::Transport(e.to_string()))?;
        Ok(Self { transport })
    }
}

#[async_trait]
impl CursorPollTransport for ReqwestCursorPollTransport {
    async fn get(&self, url: &str) -> Result<CursorPollResponse, CursorPollError> {
        let response = self
            .transport
            .get(url, &[])
            .await
            .map_err(|e| CursorPollError::Transport(e.to_string()))?;
        Ok(CursorPollResponse {
            status: response.status,
            body: response.body,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PollBody {
    access_token: String,
    refresh_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorTokens {
    pub access_token: String,
    pub refresh_token: String,
}

/// Run the bounded browser-poll flow. A 404 means that the browser has not finished;
/// every other non-200 response counts toward the three-error terminal threshold.
pub async fn run_cursor_login<T: CursorPollTransport + ?Sized>(
    transport: &T,
    uuid: &str,
    verifier: &str,
) -> Result<LoginTokens, CursorPollError> {
    let tokens = poll_for_tokens(transport, uuid, verifier).await?;
    let now = now_ms();
    Ok(LoginTokens {
        access_token: tokens.access_token.clone(),
        refresh_token: tokens.refresh_token,
        expires_at_ms: Some(access_token_expiry_ms(&tokens.access_token, now)),
        id_token: None,
        account: None,
        organization: None,
        scope: Default::default(),
    })
}

pub async fn poll_for_tokens<T: CursorPollTransport + ?Sized>(
    transport: &T,
    uuid: &str,
    verifier: &str,
) -> Result<CursorTokens, CursorPollError> {
    poll_for_tokens_with_sleep(transport, uuid, verifier, |delay_ms| {
        tokio::time::sleep(std::time::Duration::from_millis(delay_ms))
    })
    .await
}

/// The poll loop with its backoff wait injected. Production waits on the tokio timer;
/// tests pass a sleeper that records each requested delay and returns at once, so the
/// attempt limit and the backoff ceiling can be driven to their exact boundaries
/// without minutes of real waiting.
async fn poll_for_tokens_with_sleep<T, S, F>(
    transport: &T,
    uuid: &str,
    verifier: &str,
    sleep: S,
) -> Result<CursorTokens, CursorPollError>
where
    T: CursorPollTransport + ?Sized,
    S: Fn(u64) -> F,
    F: std::future::Future<Output = ()>,
{
    let mut delay_ms = INITIAL_BACKOFF_MS;
    let mut consecutive_errors = 0usize;
    for attempt in 0..MAX_ATTEMPTS {
        let url = poll_url(uuid, verifier).map_err(|e| CursorPollError::Decode(e.to_string()))?;
        let response = match transport.get(&url).await {
            Ok(response) => response,
            Err(error) => {
                consecutive_errors += 1;
                if consecutive_errors >= 3 {
                    return Err(CursorPollError::TerminalTransport);
                }
                sleep(delay_ms).await;
                delay_ms = ((delay_ms as f64) * 1.2).ceil() as u64;
                delay_ms = delay_ms.min(MAX_BACKOFF_MS);
                let _ = error;
                continue;
            }
        };
        match response.status {
            200 => {
                return serde_json::from_slice::<PollBody>(&response.body)
                    .map(|body| CursorTokens {
                        access_token: body.access_token,
                        refresh_token: body.refresh_token,
                    })
                    .map_err(|e| CursorPollError::Decode(e.to_string()));
            }
            404 => {
                consecutive_errors = 0;
                if attempt + 1 == MAX_ATTEMPTS {
                    return Err(CursorPollError::AttemptLimit);
                }
            }
            status => {
                consecutive_errors += 1;
                if consecutive_errors >= 3 {
                    return Err(CursorPollError::TerminalStatus(status));
                }
            }
        }
        sleep(delay_ms).await;
        delay_ms = ((delay_ms as f64) * 1.2).ceil() as u64;
        delay_ms = delay_ms.min(MAX_BACKOFF_MS);
    }
    Err(CursorPollError::AttemptLimit)
}

pub fn poll_url(uuid: &str, verifier: &str) -> Result<String, url::ParseError> {
    let mut url = Url::parse(POLL_URL)?;
    url.query_pairs_mut()
        .append_pair("uuid", uuid)
        .append_pair("verifier", verifier);
    Ok(url.to_string())
}

/// Decode Cursor's JWT expiry, falling back to a short fixed lifetime for opaque or
/// malformed access tokens.
pub fn access_token_expiry_ms(token: &str, now_ms: i64) -> i64 {
    decode_jwt_claims(token)
        .and_then(|claims| claims.get("exp")?.as_i64())
        .map(|seconds| seconds.saturating_mul(1000))
        .unwrap_or_else(|| now_ms.saturating_add(FALLBACK_ACCESS_TTL_MS))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshResponseBody {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Debug, Default)]
pub struct CursorAdapter;

impl CursorAdapter {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl RefreshAdapter for CursorAdapter {
    fn name(&self) -> &str {
        ADAPTER_NAME
    }

    async fn refresh(
        &self,
        cred: &OAuthCredential,
        http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        let authorization = format!("Bearer {}", cred.refresh_token.expose());
        let response = http
            .post(
                if cred.token_url.is_empty() {
                    TOKEN_URL
                } else {
                    &cred.token_url
                },
                &[("Authorization", authorization.as_str())],
                "application/json",
                b"{}".to_vec(),
            )
            .await?;
        match response.status {
            200 => {
                let parsed: RefreshResponseBody = serde_json::from_slice(&response.body)
                    .map_err(|e| RefreshError::Decode(e.to_string()))?;
                Ok(RefreshedTokens {
                    expires_at_ms: Some(access_token_expiry_ms(&parsed.access_token, now_ms())),
                    refresh_token: parsed
                        .refresh_token
                        .filter(|token| !token.is_empty())
                        .map(Into::into)
                        .unwrap_or_else(|| cred.refresh_token.clone()),
                    access_token: parsed.access_token.into(),
                    github_app_permissions: None,
                    scope: Default::default(),
                })
            }
            // A 403 can also be a rate limit or a blocked network, and then the stored
            // token still works.
            401 if !response.is_html_page() => Err(RefreshError::InvalidGrant(
                "Cursor refresh token was rejected".to_string(),
            )),
            status => Err(RefreshError::Status(
                status,
                "Cursor refresh failed".to_string(),
            )),
        }
    }
}

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh_adapters::fixture::FixtureTransport;
    use std::sync::Mutex;

    struct PollFixture {
        responses: Mutex<Vec<CursorPollResponse>>,
        urls: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl CursorPollTransport for PollFixture {
        async fn get(&self, url: &str) -> Result<CursorPollResponse, CursorPollError> {
            self.urls.lock().unwrap().push(url.to_string());
            Ok(self.responses.lock().unwrap().remove(0))
        }
    }

    fn cred() -> OAuthCredential {
        OAuthCredential {
            access_token: "old".to_string().into(),
            refresh_token: "old-refresh".to_string().into(),
            expires_at_ms: Some(0),
            token_url: TOKEN_URL.into(),
            client_id: None,
            client_secret: None,
            service_resource: None,
            scopes: vec![],
        }
    }

    async fn poll_response_limit(chunked: bool) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let transport = ReqwestCursorPollTransport::new().unwrap();
        for status in [200, 503] {
            for size in [1_048_576, 1_048_577] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let server = tokio::spawn(async move {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut request = Vec::new();
                    let mut byte = [0];
                    while !request.ends_with(b"\r\n\r\n") {
                        socket.read_exact(&mut byte).await.unwrap();
                        request.push(byte[0]);
                    }
                    let framing = if chunked {
                        "Transfer-Encoding: chunked".to_owned()
                    } else {
                        format!("Content-Length: {size}")
                    };
                    socket
                        .write_all(
                            format!(
                                "HTTP/1.1 {status} Test\r\n{framing}\r\nConnection: close\r\n\r\n"
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                    let bytes = [b'x'; 8192];
                    let mut remaining = size;
                    while remaining > 0 {
                        let len = remaining.min(bytes.len());
                        if chunked
                            && socket
                                .write_all(format!("{len:x}\r\n").as_bytes())
                                .await
                                .is_err()
                        {
                            return;
                        }
                        if socket.write_all(&bytes[..len]).await.is_err() {
                            return;
                        }
                        if chunked && socket.write_all(b"\r\n").await.is_err() {
                            return;
                        }
                        remaining -= len;
                    }
                    if chunked {
                        let _ = socket.write_all(b"0\r\n\r\n").await;
                    }
                });
                let response = transport.get(&format!("http://{address}/poll")).await;
                server.await.unwrap();
                if size == 1_048_576 {
                    let response = response.unwrap();
                    assert_eq!(response.status, status);
                    assert_eq!(response.body, vec![b'x'; size]);
                } else {
                    assert!(
                        matches!(response, Err(CursorPollError::Transport(ref why)) if why.contains("provider response body exceeds one MiB")),
                        "oversized poll reply accepted: chunked={chunked}, status={status}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn cursor_poll_fixed_length_response_limit() {
        poll_response_limit(false).await;
    }

    #[tokio::test]
    async fn cursor_poll_chunked_response_limit() {
        poll_response_limit(true).await;
    }

    #[test]
    fn authorize_url_has_cursor_deep_control_parameters() {
        let pkce = Pkce {
            verifier: "verifier".into(),
            challenge: "challenge".into(),
        };
        let parsed = Url::parse(&authorize_url(&pkce, "uuid-123").unwrap()).unwrap();
        let params: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(params.get("challenge").unwrap(), "challenge");
        assert_eq!(params.get("uuid").unwrap(), "uuid-123");
        assert_eq!(params.get("mode").unwrap(), LOGIN_MODE);
        assert_eq!(params.get("redirectTarget").unwrap(), REDIRECT_TARGET);
    }

    #[tokio::test]
    async fn poll_shape_and_response_are_conformant() {
        let fixture = PollFixture {
            responses: Mutex::new(vec![CursorPollResponse {
                status: 200,
                body: br#"{"accessToken":"new-access","refreshToken":"new-refresh"}"#.to_vec(),
            }]),
            urls: Mutex::new(Vec::new()),
        };
        let tokens = poll_for_tokens(&fixture, "uuid-123", "verifier-xyz")
            .await
            .unwrap();
        assert_eq!(tokens.access_token, "new-access");
        assert_eq!(tokens.refresh_token, "new-refresh");
        assert_eq!(
            fixture.urls.lock().unwrap()[0],
            format!("{POLL_URL}?uuid=uuid-123&verifier=verifier-xyz")
        );
    }

    #[tokio::test]
    async fn poll_404_then_success_resets_pending_state() {
        let fixture = PollFixture {
            responses: Mutex::new(vec![
                CursorPollResponse {
                    status: 404,
                    body: Vec::new(),
                },
                CursorPollResponse {
                    status: 200,
                    body: br#"{"accessToken":"a","refreshToken":"r"}"#.to_vec(),
                },
            ]),
            urls: Mutex::new(Vec::new()),
        };
        let tokens = poll_for_tokens(&fixture, "u", "v").await.unwrap();
        assert_eq!(tokens.access_token, "a");
    }

    fn not_yet() -> CursorPollResponse {
        CursorPollResponse {
            status: 404,
            body: Vec::new(),
        }
    }

    fn finished() -> CursorPollResponse {
        CursorPollResponse {
            status: 200,
            body: br#"{"accessToken":"late-access","refreshToken":"late-refresh"}"#.to_vec(),
        }
    }

    /// `pending` not-yet-finished answers followed by a finished login.
    fn pending_then_finished(pending: usize) -> PollFixture {
        let mut responses: Vec<_> = (0..pending).map(|_| not_yet()).collect();
        responses.push(finished());
        PollFixture {
            responses: Mutex::new(responses),
            urls: Mutex::new(Vec::new()),
        }
    }

    /// The poll loop gets exactly `MAX_ATTEMPTS` polls. A login the browser finishes
    /// on the last allowed poll is accepted; one that would finish only on the poll
    /// after it times out without that poll ever being made.
    #[tokio::test]
    async fn poll_accepts_the_last_allowed_attempt_and_never_makes_one_more() {
        let no_wait = |_| std::future::ready(());

        let at_limit = pending_then_finished(MAX_ATTEMPTS - 1);
        let tokens = poll_for_tokens_with_sleep(&at_limit, "u", "v", no_wait)
            .await
            .expect("a login finished on the last allowed poll is accepted");
        assert_eq!(tokens.access_token, "late-access");
        assert_eq!(at_limit.urls.lock().unwrap().len(), MAX_ATTEMPTS);

        let past_limit = pending_then_finished(MAX_ATTEMPTS);
        let err = poll_for_tokens_with_sleep(&past_limit, "u", "v", no_wait)
            .await
            .unwrap_err();
        assert!(matches!(err, CursorPollError::AttemptLimit), "{err:?}");
        assert_eq!(
            past_limit.urls.lock().unwrap().len(),
            MAX_ATTEMPTS,
            "no poll is made after the last allowed attempt"
        );
        assert_eq!(
            past_limit.responses.lock().unwrap().len(),
            1,
            "the finished login queued after the limit is never fetched"
        );

        // The limit bounds the loop itself, not only the not-yet-finished answer: when
        // the last allowed poll gets a retryable error instead, there is still no
        // further poll.
        let error_last = pending_then_finished(MAX_ATTEMPTS - 1);
        error_last.responses.lock().unwrap().insert(
            MAX_ATTEMPTS - 1,
            CursorPollResponse {
                status: 500,
                body: Vec::new(),
            },
        );
        let err = poll_for_tokens_with_sleep(&error_last, "u", "v", no_wait)
            .await
            .unwrap_err();
        assert!(matches!(err, CursorPollError::AttemptLimit), "{err:?}");
        assert_eq!(error_last.urls.lock().unwrap().len(), MAX_ATTEMPTS);
    }

    /// The backoff grows until it reaches `MAX_BACKOFF_MS` exactly and then holds
    /// there: every wait is at or below the ceiling, the ceiling itself is reached,
    /// and a wait that would have grown past it is clamped onto it.
    #[tokio::test]
    async fn backoff_reaches_the_ceiling_exactly_and_never_passes_it() {
        let delays = Mutex::new(Vec::new());
        let record = |delay_ms| {
            delays.lock().unwrap().push(delay_ms);
            std::future::ready(())
        };
        let fixture = pending_then_finished(MAX_ATTEMPTS);
        let _ = poll_for_tokens_with_sleep(&fixture, "u", "v", record).await;
        let delays = delays.into_inner().unwrap();

        assert_eq!(delays.first(), Some(&INITIAL_BACKOFF_MS));
        assert!(
            delays.iter().all(|delay| *delay <= MAX_BACKOFF_MS),
            "a wait passed the ceiling: {delays:?}"
        );
        let first_capped = delays
            .iter()
            .position(|delay| *delay == MAX_BACKOFF_MS)
            .unwrap_or_else(|| panic!("the ceiling was never reached: {delays:?}"));
        assert!(
            delays[..first_capped].windows(2).all(|w| w[0] < w[1]),
            "waits grow until the ceiling: {delays:?}"
        );
        assert!(
            delays[first_capped..]
                .iter()
                .all(|delay| *delay == MAX_BACKOFF_MS),
            "once at the ceiling, every later wait stays on it: {delays:?}"
        );
        // Enough waits followed the first capped one that the uncapped growth would
        // have passed the ceiling, so the clamp itself was exercised.
        assert!(delays.len() > first_capped + 1, "{delays:?}");
    }

    #[tokio::test]
    async fn refresh_posts_bearer_and_empty_json() {
        let http = FixtureTransport::ok(
            200,
            br#"{"accessToken":"new-access","refreshToken":"new-refresh"}"#.to_vec(),
        );
        let tokens = CursorAdapter::new().refresh(&cred(), &http).await.unwrap();
        assert_eq!(tokens.refresh_token.expose(), "new-refresh");
        let request = &http.requests()[0];
        assert_eq!(request.url, TOKEN_URL);
        assert_eq!(request.content_type, "application/json");
        assert_eq!(request.body, b"{}");
        assert_eq!(
            request.headers,
            vec![("Authorization".into(), "Bearer old-refresh".into())]
        );
    }

    #[tokio::test]
    async fn empty_refresh_rotation_preserves_cursor_grant() {
        let cred = cred();
        let http = FixtureTransport::ok(200, r#"{"accessToken":"new-access","refreshToken":""}"#);
        let tokens = CursorAdapter::new().refresh(&cred, &http).await.unwrap();
        assert!(tokens.refresh_token == cred.refresh_token);
        assert!(tokens.access_token.expose() == "new-access");
    }

    #[tokio::test]
    async fn refresh_without_rotation_reuses_refresh_token() {
        let http = FixtureTransport::ok(200, br#"{"accessToken":"new-access"}"#.to_vec());
        let tokens = CursorAdapter::new().refresh(&cred(), &http).await.unwrap();
        assert_eq!(tokens.refresh_token.expose(), "old-refresh");
    }

    #[tokio::test]
    async fn refresh_401_ends_the_login_and_403_is_tried_again() {
        let http = FixtureTransport::ok(401, b"rejected".to_vec());
        assert!(matches!(
            CursorAdapter::new().refresh(&cred(), &http).await,
            Err(RefreshError::InvalidGrant(_))
        ));
        let http = FixtureTransport::ok(403, b"rejected".to_vec());
        assert!(matches!(
            CursorAdapter::new().refresh(&cred(), &http).await,
            Err(RefreshError::Status(403, _))
        ));
    }

    #[test]
    fn jwt_expiry_is_read_in_milliseconds() {
        let payload = crate::encoding::base64url(br#"{"exp":1234}"#);
        assert_eq!(
            access_token_expiry_ms(&format!("header.{payload}.sig"), 0),
            1_234_000
        );
    }

    #[test]
    fn malformed_jwt_uses_short_expiry() {
        let now = 10_000;
        assert_eq!(
            access_token_expiry_ms("opaque", now),
            now + FALLBACK_ACCESS_TTL_MS
        );
    }
}
