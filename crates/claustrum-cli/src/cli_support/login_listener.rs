//! A one-shot localhost callback listener for the interactive login flow.
//!
//! For a provider whose OAuth redirect is a loopback URL (OpenAI `localhost:1455`,
//! xAI `127.0.0.1:56121`), the CLI can bind that exact address and capture the
//! authorization-code redirect directly — so the operator just approves in the
//! browser and the flow completes, no copy-paste.
//!
//! Boundaries:
//! - CLI-PROCESS-ONLY. The daemon never runs a listener; this lives in the CLI, the
//!   same process that owns the interactive half of login. The vault stays headless
//!   and zero-inbound.
//! - The redirect STRING sent to the provider is UNCHANGED — we bind the exact
//!   host:port the registered redirect already uses, so the provider's exact-match
//!   still holds. We do not invent a new redirect.
//! - It closes after accepting one valid callback or reaching its deadline.
//! - Paste-back remains available while listening. A browser on another device
//!   cannot reach this socket, so the listener is a convenience, not a requirement.
//! - State is checked before acknowledging receipt. The terminal reports the
//!   outcome of the exchange and the deposit.

use super::login_shared::browser_page::{self, Return};
use super::login_shared::{classify_callback, read_request_target, CallbackInput, InvalidCallback};
pub use super::login_shared::{loopback_bind_addr, redirect_path as callback_path};
use credentials_core::oauth_login::Callback;
use credentials_core::oauth_login::LoginTokens;
use credentials_core::refresh_adapters::digitalocean;
use std::net::TcpListener;
use std::time::Duration;

/// How long to keep the browser callback socket open. Pasting need not wait for it.
pub const LISTEN_TIMEOUT: Duration = Duration::from_secs(300);

/// Bind the redirect's loopback address. `None` tells the caller to fall back to paste.
///
/// `bind_addr` comes from [`loopback_bind_addr`]. This binds BEFORE the browser is
/// opened (the caller sequences it that way), so the redirect can never race a
/// not-yet-listening socket.
pub fn capture_callback(bind_addr: &str) -> Option<CallbackListener> {
    TcpListener::bind(bind_addr).ok().map(CallbackListener)
}

/// Why an answer from the browser or a paste doesn't complete the sign-in.
#[derive(Debug, PartialEq, Eq)]
pub enum CallbackRefusal {
    /// The answer to this sign-in was no, so waiting on can't help.
    Declined,
    /// Not an answer to this sign-in. The text says what to paste instead.
    Unusable(&'static str),
}

pub fn port_in_use_message(redirect_uri: &str) -> String {
    format!(
        "callback port is in use or unavailable ({redirect_uri}); retry after freeing the port or choose another device (--approve-on other, paste-only with no local listener)"
    )
}

/// Bind an ephemeral numeric loopback port for providers that register a random
/// callback port. The caller reads [`CallbackListener::local_addr`] before opening
/// the browser.
pub fn capture_dynamic_callback() -> Option<CallbackListener> {
    capture_callback("127.0.0.1:0")
}

/// A bound listener, handed back so the caller can open the browser and THEN wait for
/// the redirect (bind-before-open removes the race).
pub struct CallbackListener(TcpListener);

impl CallbackListener {
    /// Convert the listener for cancellation-safe concurrent callback input.
    /// Dropping the async listener closes the socket without waiting for a browser.
    pub fn into_async(self) -> std::io::Result<tokio::net::TcpListener> {
        self.0.set_nonblocking(true)?;
        tokio::net::TcpListener::from_std(self.0)
    }

    /// Return the actual bound address, including an ephemeral port when requested.
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.0.local_addr()
    }
}

/// Receive and validate one callback without blocking pasted input.
pub async fn receive_code(
    listener: &tokio::net::TcpListener,
    path: &str,
    expected_state: &str,
) -> Result<Option<Callback>, CallbackRefusal> {
    let Ok((mut stream, _)) = listener.accept().await else {
        return Ok(None);
    };
    let query = read_request_target(&mut stream)
        .await
        .and_then(|(method, target)| {
            callback_query(&method, &target, path)
                .map(|query| validated_callback(query, expected_state))
        })
        .transpose();
    write_response_async(
        &mut stream,
        &browser_response(match &query {
            Ok(Some(_)) => Return::Accepted,
            Err(CallbackRefusal::Declined) => Return::Declined,
            _ => Return::Refused,
        }),
    )
    .await;
    query
}

async fn write_response_async(stream: &mut tokio::net::TcpStream, response: &str) {
    use tokio::io::AsyncWriteExt;
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        stream.write_all(response.as_bytes()),
    )
    .await;
}

const MANIFEST_CALLBACK_PATH: &str = "/auth/github-app/callback";

/// A loopback server for the manifest form and its one GitHub callback.
pub(super) struct ManifestListener(CallbackListener);

impl ManifestListener {
    pub(super) fn bind() -> Option<Self> {
        capture_dynamic_callback().map(Self)
    }

    pub(super) fn start_url(&self) -> std::io::Result<String> {
        Ok(format!("http://{}/start", self.0.local_addr()?))
    }

    pub(super) fn redirect_url(&self) -> std::io::Result<String> {
        Ok(format!(
            "http://{}{MANIFEST_CALLBACK_PATH}",
            self.0.local_addr()?
        ))
    }

    pub(super) async fn wait(
        self,
        action: &str,
        manifest: &serde_json::Value,
        expected_state: &str,
        mut pasted: super::browser_login::PastedLines,
    ) -> Result<String, &'static str> {
        let listener = self
            .0
            .into_async()
            .map_err(|_| "Could not start the loopback listener.")?;
        let page = manifest_page(action, manifest);
        let receive = async {
            loop {
                let (mut stream, _) = listener
                    .accept()
                    .await
                    .map_err(|_| "Could not accept the loopback callback.")?;
                // Browsers can open a connection before GitHub redirects. A timeout
                // on that idle socket is not a request for an unknown page. Never
                // leave a 404 for the browser to read as the callback's response.
                let Some((method, target)) = read_request_target(&mut stream).await else {
                    continue;
                };
                let target = if method == "GET" { &target[..] } else { "" };
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                match path {
                    "/start" => write_response_async(&mut stream, &page).await,
                    MANIFEST_CALLBACK_PATH => {
                        let result = manifest_callback_code(query, expected_state);
                        let (status, body) = browser_page::callback(if result.is_ok() {
                            Return::Accepted
                        } else {
                            Return::Refused
                        });
                        write_response_async(&mut stream, &manifest_http_response(status, &body))
                            .await;
                        return result;
                    }
                    _ => {
                        write_response_async(
                            &mut stream,
                            &manifest_http_response("404 Not Found", "Not found"),
                        )
                        .await
                    }
                }
            }
        };
        let browser = tokio::time::timeout(LISTEN_TIMEOUT, receive);
        tokio::pin!(browser);
        tokio::select! {
            result = &mut browser => result.map_err(|_| "Timed out waiting for the GitHub App callback.")?,
            line = pasted.recv() => match line {
                Some(Ok(line)) => manifest_callback_code(&line, expected_state),
                Some(Err(_)) => Err("Could not read the pasted GitHub App callback."),
                None => browser.await.map_err(|_| "Timed out waiting for the GitHub App callback.")?,
            },
        }
    }
}

fn manifest_callback_code(input: &str, expected_state: &str) -> Result<String, &'static str> {
    let callback = credentials_core::oauth_login::parse_callback(input)
        .ok_or("The GitHub App callback did not contain a code and state.")?;
    if callback.state != expected_state {
        return Err("The GitHub App callback state did not match. No code was exchanged.");
    }
    Ok(callback.code)
}

fn manifest_page(action: &str, manifest: &serde_json::Value) -> String {
    fn escape(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>Create a GitHub App</title>\
         <form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"manifest\" value=\"{}\">\
         <button type=\"submit\">Continue to GitHub</button></form>\
         <script>document.forms[0].submit();</script>",
        escape(action),
        escape(&manifest.to_string()),
    );
    manifest_http_response("200 OK", &body)
}

fn manifest_http_response(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
        Connection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
        X-Frame-Options: DENY\r\n\r\n{body}",
        body.len()
    )
}

/// Receive one connection of a sign-in whose answer is in the URL fragment, which a
/// browser never sends. The first GET gets a page that reads `location.hash`, and that
/// page posts the fields back. Plain code callbacks never go through here, so a
/// fragment is never taken for a credential by accident.
pub async fn receive_fragment(
    listener: &tokio::net::TcpListener,
    path: &str,
    expected_state: &str,
    now_ms: i64,
) -> Result<Option<LoginTokens>, CallbackRefusal> {
    let Ok((mut stream, _)) = listener.accept().await else {
        return Ok(None);
    };
    let Some((method, target, body)) = read_request(&mut stream).await else {
        return Ok(None);
    };
    if method == "GET" && target.split(['?', '#']).next() == Some(path) {
        let declined = callback_query(&method, &target, path).is_some_and(|query| {
            validated_callback(query, expected_state) == Err(CallbackRefusal::Declined)
        });
        if declined {
            write_response_async(&mut stream, &browser_response(Return::Declined)).await;
            return Err(CallbackRefusal::Declined);
        }
        write_response_async(&mut stream, &browser_page::fragment_bootstrap_response()).await;
        return Ok(None);
    }
    let answer = (method == "POST" && target == "/auth/token")
        .then(|| String::from_utf8(body).ok())
        .flatten()
        .map(|form| validated_fragment(&form, expected_state, now_ms));
    write_response_async(
        &mut stream,
        &browser_response(match &answer {
            Some(Ok(_)) => Return::Accepted,
            Some(Err(CallbackRefusal::Declined)) => Return::Declined,
            _ => Return::Refused,
        }),
    )
    .await;
    match answer {
        Some(Ok(tokens)) => Ok(Some(tokens)),
        Some(Err(CallbackRefusal::Declined)) => Err(CallbackRefusal::Declined),
        // Another page on this computer can post here, so this is no message for
        // the person.
        Some(Err(CallbackRefusal::Unusable(_))) | None => Ok(None),
    }
}

/// Check a fragment callback from the browser page or from a paste of the whole URL.
pub fn validated_fragment(
    raw: &str,
    expected_state: &str,
    now_ms: i64,
) -> Result<LoginTokens, CallbackRefusal> {
    if let Ok(tokens) = digitalocean::parse_fragment_capture(raw, expected_state, now_ms) {
        return Ok(tokens);
    }
    let raw = raw.trim();
    let fragment = raw.split_once('#').map_or(raw, |(_, fragment)| fragment);
    for part in [fragment, raw] {
        if validated_callback(part, expected_state) == Err(CallbackRefusal::Declined) {
            return Err(CallbackRefusal::Declined);
        }
    }
    Err(CallbackRefusal::Unusable(
        "Could not read the login callback. Paste the complete callback URL, with the part after #.",
    ))
}

const MAX_REQUEST_PART_BYTES: usize = 16 * 1024;

/// Read a bounded HTTP request, including a form body when Content-Length is present.
async fn read_request(stream: &mut tokio::net::TcpStream) -> Option<(String, String, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut request = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let mut body: Option<(String, String, usize, usize)> = None;
        loop {
            if let Some((method, target, start, length)) = &body {
                if request.len() - start >= *length {
                    return Some((
                        method.clone(),
                        target.clone(),
                        request[*start..start + length].to_vec(),
                    ));
                }
            }
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            request.extend_from_slice(&chunk[..n]);
            if body.is_some() {
                continue;
            }
            let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                if request.len() > MAX_REQUEST_PART_BYTES {
                    return None;
                }
                continue;
            };
            let headers = std::str::from_utf8(&request[..end]).ok()?;
            let mut first = headers.lines().next()?.split_whitespace();
            let (method, target) = (first.next()?.to_owned(), first.next()?.to_owned());
            let length = headers
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if length > MAX_REQUEST_PART_BYTES {
                return None;
            }
            body = Some((method, target, end + 4, length));
        }
    })
    .await
    .ok()
    .flatten()
}

fn callback_query<'a>(method: &str, target: &'a str, path: &str) -> Option<&'a str> {
    let (request_path, query) = target.split_once('?').unwrap_or((target, ""));
    (method == "GET" && request_path == path).then_some(query)
}

pub fn validated_callback(raw: &str, expected_state: &str) -> Result<Callback, CallbackRefusal> {
    match classify_callback(raw, expected_state) {
        CallbackInput::Code(callback) => Ok(callback),
        CallbackInput::Denied => Err(CallbackRefusal::Declined),
        CallbackInput::Invalid(InvalidCallback::StateMismatch) => Err(CallbackRefusal::Unusable("The callback state does not match this login. Paste the callback from the URL above.")),
        CallbackInput::Invalid(InvalidCallback::Unparseable) => Err(CallbackRefusal::Unusable("Could not parse the login callback. Paste the complete callback URL or code and state.")),
    }
}

fn browser_response(returned: Return) -> String {
    browser_page::response(returned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn html_body<'a>(response: &'a str, status: &str) -> &'a str {
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            headers.lines().next().unwrap(),
            format!("HTTP/1.1 {status}")
        );
        assert!(headers
            .lines()
            .any(|h| h == "Content-Type: text/html; charset=utf-8"));
        assert!(headers.lines().any(|h| h == "Connection: close"));
        assert!(headers.lines().any(|h| h == "Cache-Control: no-store"));
        let length = headers
            .lines()
            .find_map(|h| h.strip_prefix("Content-Length: "))
            .unwrap();
        assert_eq!(length.parse::<usize>().unwrap(), body.len());
        body
    }

    #[test]
    fn browser_callback_page_has_light_and_dark_palettes_and_no_external_loads() {
        let response = browser_response(Return::Accepted);
        let body = html_body(&response, "200 OK");
        let (default_style, dark_style) = body
            .split_once("@media (prefers-color-scheme: dark)")
            .unwrap();
        assert!(default_style.contains("--background: #f5f6f8"));
        assert!(dark_style.contains("--background: #101014"));
        assert!(body.contains(r#"<meta name="color-scheme" content="light dark">"#));
        assert!(body.contains(r#"<meta name="viewport""#));
        assert!(body.contains("<title>CortexKit · sign-in</title>"));
        assert!(!body.contains("http://"));
        assert!(!body.contains("https://"));
        assert!(!body.contains("<script"));
    }

    #[test]
    fn loopback_redirects_bind_the_redirect_host() {
        assert_eq!(
            loopback_bind_addr("http://localhost:1455/auth/callback").as_deref(),
            Some("127.0.0.1:1455"),
            "localhost must bind the numeric address, not whatever the resolver picks"
        );
        assert_eq!(
            loopback_bind_addr("http://127.0.0.1:56121/callback").as_deref(),
            Some("127.0.0.1:56121")
        );
    }

    #[test]
    fn remote_redirect_is_not_bindable() {
        // Anthropic's real callback is remote — must stay paste-only.
        assert_eq!(
            loopback_bind_addr("https://platform.claude.com/oauth/code/callback"),
            None
        );
        // A public host is never bound even if it parses.
        assert_eq!(loopback_bind_addr("http://93.184.216.34:80/cb"), None);
    }

    #[test]
    fn redirect_without_port_is_not_bindable() {
        assert_eq!(loopback_bind_addr("http://localhost/callback"), None);
    }

    async fn request(addr: std::net::SocketAddr, request: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut browser = tokio::net::TcpStream::connect(addr).await.unwrap();
        browser.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        browser.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn captures_a_loopback_redirect_after_an_unrelated_connection() {
        let listener = capture_callback("127.0.0.1:0")
            .unwrap()
            .into_async()
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (callback, response) = tokio::join!(
            async {
                loop {
                    let received = receive_code(&listener, "/auth/callback", "xyz789").await;
                    if let Some(callback) = received.unwrap() {
                        return callback;
                    }
                }
            },
            async {
                request(addr, "GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
                request(
                    addr,
                    "GET /auth/callback?code=abc123&state=xyz789 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                )
                .await
            }
        );
        assert_eq!(callback.code, "abc123");
        let body = html_body(&response, "200 OK");
        assert!(body.contains("<h1>You can close this tab</h1>"));
        assert!(body.contains("CortexKit is finishing your sign-in."));
        assert!(!body.contains("abc123"));
        assert!(!body.contains("xyz789"));
    }

    #[tokio::test]
    async fn stale_callback_does_not_claim_sign_in_and_valid_callback_only_acknowledges_receipt() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = capture_callback("127.0.0.1:0")
            .unwrap()
            .into_async()
            .unwrap();
        for (query, accepted) in [
            ("code=inert-code&state=stale-state", false),
            ("error=inert-provider-error&state=stale-state", false),
            ("code=inert-code&state=current-state", true),
        ] {
            let mut browser = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            browser
                .write_all(
                    format!("GET /auth/callback?{query} HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let result = receive_code(&listener, "/auth/callback", "current-state").await;
            let mut page = String::new();
            browser.read_to_string(&mut page).await.unwrap();
            assert!(!page.contains("Authentication successful"));
            assert_eq!(matches!(result, Ok(Some(_))), accepted);
            let body = html_body(
                &page,
                if accepted {
                    "200 OK"
                } else {
                    "400 Bad Request"
                },
            );
            assert_eq!(body.contains("<h1>You can close this tab</h1>"), accepted);
            assert_eq!(
                body.contains("<h1>This sign-in didn't come through</h1>"),
                !accepted
            );
            assert_eq!(
                body.contains("Go back to CortexKit and start the sign-in again."),
                !accepted
            );
            for (_, value) in query.split('&').map(|pair| pair.split_once('=').unwrap()) {
                assert!(!body.contains(value));
            }
        }
    }

    #[tokio::test]
    async fn a_persons_no_is_acknowledged_and_not_shown_as_a_failure() {
        let listener = capture_callback("127.0.0.1:0")
            .unwrap()
            .into_async()
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (received, response) = tokio::join!(
            receive_code(&listener, "/auth/callback", "state"),
            request(
                addr,
                "GET /auth/callback?error=access_denied&state=state HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
        );
        assert!(matches!(received, Err(CallbackRefusal::Declined)));
        let page = html_body(&response, "403 Forbidden");
        assert!(page.contains("<h1>Not signed in</h1>"));
        assert!(page
            .contains("You didn't allow it, so CortexKit saved nothing. You can close this tab."));
        assert!(!page.contains("access_denied"));
    }

    #[tokio::test]
    async fn fragment_mode_serves_javascript_and_accepts_token_post() {
        let listener = capture_callback("127.0.0.1:0")
            .unwrap()
            .into_async()
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let post = |body: &str| {
            format!(
                "POST /auth/token HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n{body}",
                body.len(),
            )
        };
        let accepted = post("access_token=secret&expires_in=3600&state=state");
        let foreign = post("access_token=secret&expires_in=3600&state=other");
        let browser = async {
            let response = request(
                addr,
                "GET /auth/callback#access_token=secret HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await;
            let page = html_body(&response, "200 OK");
            assert!(page.contains("location.hash"));
            assert!(page.contains("/auth/token"));
            assert!(page.contains(r#"<h1 id="finishing">Finishing sign-in…</h1>"#));
            assert!(page.contains(r#"<div id="accepted" hidden>"#));
            assert!(page.contains(r#"<div id="declined" hidden>"#));
            assert!(page.contains(r#"<div id="refused" hidden>"#));
            assert!(page.contains("<h1>You can close this tab</h1>"));
            assert!(page.contains("Go back to CortexKit and start the sign-in again."));
            assert!(!page.contains("secret"));

            for refused in [
                "GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n",
                &foreign,
            ] {
                html_body(&request(addr, refused).await, "400 Bad Request");
            }
            let response = request(addr, &accepted).await;
            let page = html_body(&response, "200 OK");
            assert!(page.contains("<h1>You can close this tab</h1>"));
            assert!(!page.contains("secret"));
        };
        let received = async {
            loop {
                let received = receive_fragment(&listener, "/auth/callback", "state", 0).await;
                if let Some(tokens) = received.unwrap() {
                    return tokens;
                }
            }
        };
        let (tokens, ()) = tokio::join!(received, browser);
        assert!(tokens.access_token == "secret");
        assert_eq!(tokens.expires_at_ms, Some(3_600_000));

        // The service puts a refusal in the fragment or in the query.
        for declined in [
            post("error=access_denied&state=state"),
            "GET /auth/callback?error=access_denied&state=state HTTP/1.1\r\nHost: localhost\r\n\r\n"
                .to_owned(),
        ] {
            let (received, response) = tokio::join!(
                receive_fragment(&listener, "/auth/callback", "state", 0),
                request(addr, &declined)
            );
            assert!(matches!(received, Err(CallbackRefusal::Declined)));
            let page = html_body(&response, "403 Forbidden");
            assert!(page.contains("so CortexKit saved nothing."));
        }
    }

    #[tokio::test]
    async fn a_posted_fragment_may_have_16384_bytes_and_not_16385() {
        let listener = capture_callback("127.0.0.1:0")
            .unwrap()
            .into_async()
            .unwrap();
        let addr = listener.local_addr().unwrap();
        for (length, accepted) in [(16_384, true), (16_385, false)] {
            let post = format!(
                "POST /auth/token HTTP/1.1\r\ncontent-length: {length}\r\n\r\n{}",
                "a".repeat(length)
            );
            let read = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                read_request(&mut stream).await
            };
            let send = async {
                use tokio::io::AsyncWriteExt;
                let mut browser = tokio::net::TcpStream::connect(addr).await.unwrap();
                // The reader may close the connection before it has all the bytes.
                let _ = browser.write_all(post.as_bytes()).await;
            };
            let (request, ()) = tokio::join!(read, send);
            assert_eq!(request.is_some_and(|r| r.2.len() == length), accepted);
        }
    }

    #[test]
    fn a_pasted_fragment_is_accepted_declined_or_asked_for_again() {
        let paste = |raw: &str| validated_fragment(raw, "state", 0);
        let url = "http://localhost:1/auth/callback";
        assert!(paste(&format!("{url}#access_token=a&expires_in=1&state=state")).is_ok());
        for declined in [
            "#error=access_denied&state=state",
            "?error=access_denied&state=state",
        ] {
            assert!(matches!(
                paste(&format!("{url}{declined}")),
                Err(CallbackRefusal::Declined)
            ));
        }
        for unusable in [
            "#error=access_denied&state=other",
            "",
            "#access_token=a&state=state",
        ] {
            assert!(matches!(
                paste(&format!("{url}{unusable}")),
                Err(CallbackRefusal::Unusable(_))
            ));
        }
    }

    #[tokio::test]
    async fn manifest_listener_sends_no_response_before_a_request() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = ManifestListener::bind().unwrap();
        let addr = listener.0.local_addr().unwrap();
        let (_paster, pasted) = tokio::sync::mpsc::channel(1);
        let manifest = serde_json::Value::Null;
        let browser = async {
            // End an unused connection without sending any HTTP request.
            let mut idle = tokio::net::TcpStream::connect(addr).await.unwrap();
            idle.shutdown().await.unwrap();
            let mut response = Vec::new();
            idle.read_to_end(&mut response).await.unwrap();
            assert!(response.is_empty(), "received an unsolicited HTTP response");

            let mut page = tokio::net::TcpStream::connect(addr).await.unwrap();
            page.write_all(b"GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut missing = String::new();
            page.read_to_string(&mut missing).await.unwrap();
            assert_eq!(html_body(&missing, "404 Not Found"), "Not found");

            let mut redirect = tokio::net::TcpStream::connect(addr).await.unwrap();
            redirect.write_all(format!("GET {MANIFEST_CALLBACK_PATH}?code=fixture&state=expected HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes()).await.unwrap();
            let mut answer = String::new();
            redirect.read_to_string(&mut answer).await.unwrap();
            html_body(&answer, "200 OK");
        };
        let (result, ()) = tokio::join!(
            listener.wait("unused", &manifest, "expected", pasted.into()),
            browser
        );
        assert_eq!(result.unwrap(), "fixture");
    }

    #[tokio::test]
    async fn manifest_callback_page_sends_a_refused_browser_back_to_restart() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for (state, accepted) in [("current-state", true), ("stale-state", false)] {
            let manifest_listener = ManifestListener::bind().unwrap();
            let addr = manifest_listener.0.local_addr().unwrap();
            let (_paster, pasted) = tokio::sync::mpsc::channel(1);
            let manifest = serde_json::Value::Null;
            let (result, response) = tokio::join!(
                manifest_listener.wait("unused", &manifest, "current-state", pasted.into()),
                async {
                    let mut browser = tokio::net::TcpStream::connect(addr).await.unwrap();
                    browser.write_all(format!("GET {MANIFEST_CALLBACK_PATH}?code=inert-code&state={state} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes()).await.unwrap();
                    let mut response = String::new();
                    browser.read_to_string(&mut response).await.unwrap();
                    response
                }
            );
            assert_eq!(result.is_ok(), accepted);
            let body = html_body(
                &response,
                if accepted {
                    "200 OK"
                } else {
                    "400 Bad Request"
                },
            );
            assert_eq!(body.contains("<h1>You can close this tab</h1>"), accepted);
            assert_eq!(
                body.contains("<h1>This sign-in didn't come through</h1>"),
                !accepted
            );
            assert_eq!(
                body.contains("Go back to CortexKit and start the sign-in again."),
                !accepted
            );
            assert!(!body.contains("paste"));
            assert!(!body.contains("inert-code"));
            assert!(!body.contains(state));
        }
    }
}

#[cfg(test)]
mod streaming_tests {
    use super::*;

    #[test]
    fn loopback_binding_keeps_ipv6_and_alternate_ipv4_hosts() {
        assert_eq!(
            loopback_bind_addr("http://[::1]:1234/cb").as_deref(),
            Some("[::1]:1234")
        );
        assert_eq!(
            loopback_bind_addr("http://127.0.0.2:1234/cb").as_deref(),
            Some("127.0.0.2:1234")
        );
    }

    #[tokio::test]
    async fn callback_capture_reads_fragmented_headers_to_completion() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = capture_callback("127.0.0.1:0")
            .unwrap()
            .into_async()
            .unwrap();
        let mut browser = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        browser.write_all(b"GET /cb?code=").await.unwrap();
        let (callback, ()) = tokio::join!(receive_code(&listener, "/cb", "xyz"), async {
            // Split the request across TCP writes to require a complete-header read.
            tokio::task::yield_now().await;
            browser
                .write_all(b"abc&state=xyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut response = String::new();
            let _ = browser.read_to_string(&mut response).await;
        });
        assert_eq!(callback.unwrap().unwrap().code, "abc");
    }
}
