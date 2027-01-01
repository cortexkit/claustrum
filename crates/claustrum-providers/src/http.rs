//! The production HTTP transport for refresh adapters: a thin reqwest-backed
//! implementation of [`HttpTransport`].
//!
//! Adapters are wire-agnostic and test against a recorded-fixture transport; this
//! is the real one the daemon wires in. rustls only (no native-tls), matching the
//! workspace's reqwest features, with [`cortexkit_tls`] checking certificates
//! (built-in roots first, then the computer's own list for an unknown issuer).

use std::sync::Arc;

use async_trait::async_trait;
use cortexkit_tls::Fault;

use crate::refresh_adapters::{
    BoundedHttpResponse, HttpProbeResponse, HttpResponse, HttpTransport, OAuthDiscoveryResponse,
    RefreshError, MCP_PROBE_HEADERS,
};

// Token/profile replies are small JSON objects; GitHub installation discovery is
// the larger, list-shaped reply. One MiB leaves headroom for token strings and
// installation metadata, not downloads, and also bounds error and chunked bodies.
pub const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

/// The total timeout for a single provider HTTP request.
pub const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Reqwest's no-provider feature needs a process-default rustls provider.
/// Installing AWS-LC is idempotent, so startup and client constructors can both call this.
pub fn ensure_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Builds rustls client settings for ordinary internet connections from
/// [`cortexkit_tls`], using the AWS-LC crypto provider (`prefer-post-quantum`) and
/// setting `alpn_protocols` in preference order.
///
/// `cortexkit_tls::client_config` sets no ALPN and reqwest's `use_preconfigured_tls`
/// keeps the settings as given, so callers pass the ALPN their client offers:
/// `&["http/1.1"]` for HTTP/1.1-only clients and `&["h2", "http/1.1"]` for clients
/// that offer HTTP/2.
pub fn tls_client_config(alpn_protocols: &[&str]) -> Result<rustls::ClientConfig, rustls::Error> {
    ensure_tls_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = cortexkit_tls::client_config(provider)?;
    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|protocol| protocol.as_bytes().to_vec())
        .collect();
    Ok(config)
}

/// The proxy that a connection has to go through on this computer, looked up again for
/// each new one: from the variables first, then from the macOS or Windows settings. This
/// computer and private addresses are always reached directly, and a proxy that doesn't
/// answer is an error, never a reason to go around it.
///
/// Without this, reqwest would read only the variables.
fn computer_proxy() -> reqwest::Proxy {
    reqwest::Proxy::custom(|url| {
        let proxy = cortexkit_tls::proxy::for_target(
            url.scheme(),
            url.host_str()?,
            url.port_or_known_default()?,
        )?;
        Some(proxy.url())
    })
}

/// Whether `error` or any error in its source chain is rustls refusing an
/// unknown certificate issuer (`InvalidCertificate(UnknownIssuer)`), checked by
/// error type rather than by parsing error text.
///
/// Walks `Error::source`, and for `std::io::Error` wrappers (which hyper-rustls and
/// reqwest put around TLS errors) reads the inner error through `get_ref` too:
/// `io::Error::source` can return `None` for a custom inner error.
pub fn is_unknown_issuer(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(err) = current {
        if let Some(tls_error) = err.downcast_ref::<rustls::Error>() {
            if matches!(
                tls_error,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            ) {
                return true;
            }
        }
        current = match err.downcast_ref::<std::io::Error>() {
            Some(io_error) => io_error
                .get_ref()
                .map(|inner| inner as &(dyn std::error::Error + 'static)),
            None => err.source(),
        };
    }
    false
}

/// Human-readable text for a reqwest transport failure, keeping other errors'
/// messages unchanged. Only the inner text of `RefreshError::Transport` changes,
/// so variants, error kinds and wire classes stay what callers already match on.
pub(crate) fn transport_error_text(error: &reqwest::Error) -> String {
    if is_unknown_issuer(error) {
        if let Some(host) = error.url().and_then(|url| url.host_str()) {
            return format!("This computer doesn't trust the certificate of {host}.");
        }
    }
    let host = || {
        let host = error.url().and_then(|url| url.host_str());
        host.unwrap_or("the server").to_owned()
    };
    match cortexkit_tls::fault(error) {
        Fault::ProxyUnreachable => {
            "The proxy in this computer's network settings doesn't answer.".into()
        }
        Fault::ProxyRefused => format!(
            "The proxy in this computer's network settings doesn't connect to {}.",
            host()
        ),
        Fault::ProxyWantsSignIn => {
            "The proxy in this computer's network settings wants a sign-in.".into()
        }
        _ => error.to_string(),
    }
}

/// A reqwest-backed [`HttpTransport`]. Holds one shared client (connection pooling).
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    /// Build a transport with a default client and a sane request timeout.
    ///
    /// HTTP/1.1 is pinned rather than left to negotiation, and the reason is about
    /// how the alternative would arrive rather than about which protocol is better.
    ///
    /// This workspace enables reqwest's `http2` feature for an unrelated caller, and
    /// cargo unions features across the graph, so without this line the client offers
    /// h2 here too. When the pin was added, every provider token endpoint the probe
    /// then covered accepted h2 (re-measure with `cargo run -p credentials-core
    /// --example negotiated_protocol`, which probes each refresh adapter's endpoint),
    /// so the next release build would have moved every
    /// credential refresh in the vault onto a different transport as a side effect of
    /// a feature added for something else. Nobody would have decided that.
    ///
    /// The pin is not a claim that h2 is worse. It is very likely fine, and moving to
    /// it may well be an improvement. The point is that the currently deployed daemon
    /// refreshes over 1.1 and has done so for the vault's whole operating history, so
    /// that is the behaviour with evidence behind it — and a change to the
    /// credential-serving path should be a commit that says so, testable on its own,
    /// rather than an invisible consequence of a dependency edit.
    ///
    /// TO MOVE TO h2 DELIBERATELY: delete this call. The risk that argues for doing so
    /// eventually is the mirror of the one it guards: a provider that someday drops
    /// HTTP/1.1 would break refresh while this pin stands.
    pub fn new() -> Result<Self, RefreshError> {
        ensure_tls_provider();
        let tls =
            tls_client_config(&["http/1.1"]).map_err(|e| RefreshError::Transport(e.to_string()))?;
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .proxy(computer_proxy())
            .timeout(REQUEST_TIMEOUT)
            // Token-exchange bodies contain secrets; redirects must be surfaced, never followed.
            .redirect(reqwest::redirect::Policy::none())
            .http1_only()
            // A connection that was kept while the computer slept is dead, but looks young,
            // because the pool's clock stands still then. A renewal sent on it would end with
            // nobody knowing whether it arrived. Requests here are hours apart anyway.
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|e| RefreshError::Transport(e.to_string()))?;
        Ok(ReqwestTransport { client })
    }

    async fn send_body(
        &self,
        method: reqwest::Method,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, RefreshError> {
        let mut req = self
            .client
            .request(method, url)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(body);
        for (k, v) in headers {
            if k.eq_ignore_ascii_case(reqwest::header::AUTHORIZATION.as_str()) {
                if let Ok(mut value) = reqwest::header::HeaderValue::from_str(v) {
                    value.set_sensitive(true);
                    req = req.header(reqwest::header::AUTHORIZATION, value);
                    continue;
                }
            }
            req = req.header(*k, *v);
        }
        req.send()
            .await
            .map_err(|e| RefreshError::Transport(transport_error_text(&e)))
    }

    async fn send_get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<reqwest::Response, RefreshError> {
        self.send_without_body(reqwest::Method::GET, url, headers)
            .await
    }

    async fn send_without_body(
        &self,
        method: reqwest::Method,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<reqwest::Response, RefreshError> {
        let mut req = self.client.request(method, url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        req.send()
            .await
            .map_err(|e| RefreshError::Transport(transport_error_text(&e)))
    }
}

#[async_trait]
impl HttpTransport for ReqwestTransport {
    async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        read_response(
            self.send_body(reqwest::Method::POST, url, headers, content_type, body)
                .await?,
        )
        .await
    }

    async fn post_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        read_bounded_response(
            self.send_body(reqwest::Method::POST, url, headers, content_type, body)
                .await?,
            max,
        )
        .await
    }

    async fn put(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        read_response(
            self.send_body(reqwest::Method::PUT, url, headers, content_type, body)
                .await?,
        )
        .await
    }

    async fn put_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        read_bounded_response(
            self.send_body(reqwest::Method::PUT, url, headers, content_type, body)
                .await?,
            max,
        )
        .await
    }

    async fn patch(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        read_response(
            self.send_body(reqwest::Method::PATCH, url, headers, content_type, body)
                .await?,
        )
        .await
    }

    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        read_response(self.send_get(url, headers).await?).await
    }

    async fn get_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        read_bounded_response(self.send_get(url, headers).await?, max).await
    }

    async fn delete_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        read_bounded_response(
            self.send_without_body(reqwest::Method::DELETE, url, headers)
                .await?,
            max,
        )
        .await
    }

    async fn oauth_discovery(
        &self,
        url: &str,
        probe: bool,
    ) -> Result<OAuthDiscoveryResponse, RefreshError> {
        let response = if probe {
            self.send_body(
                reqwest::Method::POST,
                url,
                MCP_PROBE_HEADERS,
                "application/json",
                b"{}".to_vec(),
            )
            .await?
        } else {
            self.send_get(url, crate::refresh_adapters::mcp::MCP_JSON_HEADERS)
                .await?
        };
        let collect = |name| {
            response
                .headers()
                .get_all(name)
                .iter()
                .map(|value| value.as_bytes().to_vec())
                .collect()
        };
        let status = response.status().as_u16();
        let authenticate = collect(reqwest::header::WWW_AUTHENTICATE);
        let location = collect(reqwest::header::LOCATION);
        // The MCP probe may return an open event stream. Only metadata success
        // needs a body; inspect challenge and redirect headers without waiting for it.
        let response = if !probe && status == 200 {
            read_bounded_response(response, MAX_RESPONSE_BODY_BYTES).await?
        } else {
            BoundedHttpResponse::from_response(
                HttpResponse {
                    status,
                    body: Vec::new(),
                },
                MAX_RESPONSE_BODY_BYTES,
            )
        };
        Ok(OAuthDiscoveryResponse {
            authenticate,
            location,
            response,
        })
    }

    async fn probe_get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        response_header: Option<&str>,
    ) -> Result<HttpProbeResponse, RefreshError> {
        let response = self.send_get(url, headers).await?;
        let Some(name) = response_header else {
            return Ok(HttpProbeResponse {
                status: read_response(response).await?.status,
                header: None,
            });
        };
        let status = response.status().as_u16();
        let header = if (200..=299).contains(&status) {
            let values = response.headers().get_all(name);
            let mut values = values.iter();
            // Multiple values do not identify a single organization.
            values.next().map(|first| {
                if values.next().is_none() {
                    first.as_bytes().to_vec()
                } else {
                    Vec::new()
                }
            })
        } else {
            None
        };
        Ok(HttpProbeResponse { status, header })
    }
}

async fn read_response(response: reqwest::Response) -> Result<HttpResponse, RefreshError> {
    let reply = read_bounded_response(response, MAX_RESPONSE_BODY_BYTES).await?;
    let body = reply
        .body
        .ok_or_else(|| RefreshError::Transport("provider response body exceeds one MiB".into()))?;
    Ok(HttpResponse {
        status: reply.status,
        body,
    })
}

async fn read_bounded_response(
    mut response: reqwest::Response,
    max: usize,
) -> Result<BoundedHttpResponse, RefreshError> {
    let status = response.status().as_u16();
    let forbidden_rate_limited = status == 403
        && (response
            .headers()
            .contains_key(reqwest::header::RETRY_AFTER)
            || response
                .headers()
                .get("x-ratelimit-remaining")
                .is_some_and(|value| value == "0"));
    let retry_after_ms = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| retry_after_ms(value, chrono::Utc::now()));
    let reply = |body| BoundedHttpResponse {
        status,
        body,
        forbidden_rate_limited,
        retry_after_ms,
    };
    let max = max.min(MAX_RESPONSE_BODY_BYTES);
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| RefreshError::Transport(transport_error_text(&e)))?
    {
        if chunk.len() > max - body.len() {
            return Ok(reply(None));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(reply(Some(body)))
}

fn retry_after_ms(value: &str, now: chrono::DateTime<chrono::Utc>) -> Option<u64> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse::<u64>().ok()?.checked_mul(1000);
    }
    let deadline = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    u64::try_from((deadline.to_utc() - now).num_milliseconds().max(0)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_preserves_seconds_and_http_dates() {
        let now = chrono::DateTime::parse_from_rfc3339("2015-10-21T07:27:58Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(retry_after_ms("37", now), Some(37_000));
        assert_eq!(
            retry_after_ms("Wed, 21 Oct 2015 07:28:00 GMT", now),
            Some(2000)
        );
        assert_eq!(
            retry_after_ms("Wed, 21 Oct 2015 07:27:00 GMT", now),
            Some(0)
        );
        assert_eq!(retry_after_ms("-1", now), None);
        assert_eq!(retry_after_ms("18446744073709551615", now), None);
    }

    #[test]
    fn public_check_prefers_hybrid_tls_with_x25519_fallback() {
        let _transport = ReqwestTransport::new().expect("build the vault's HTTP transport");
        let provider = rustls::crypto::CryptoProvider::get_default()
            .expect("the vault HTTP transport installs a TLS provider");
        let groups = &provider.kx_groups;
        assert_eq!(
            groups.first().map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768),
        );
        assert!(groups
            .iter()
            .any(|group| group.name() == rustls::NamedGroup::X25519));
    }

    #[tokio::test]
    async fn probe_get_captures_only_the_named_header_without_reading_the_body() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let transport = ReqwestTransport::new().unwrap();
        for (status, headers, expected) in [
            (
                200,
                "X-Wanted: org-id\r\nX-Ignored: other\r\n",
                Some(b"org-id".as_slice()),
            ),
            (200, "X-Ignored: other\r\n", None),
            (
                200,
                "X-Wanted: one\r\nX-Wanted: two\r\n",
                Some(b"".as_slice()),
            ),
            (401, "X-Wanted: org-id\r\n", None),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut request = BufReader::new(&mut stream);
                let mut line = String::new();
                loop {
                    line.clear();
                    assert!(request.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                // EOF immediately after the headers would fail a body read.
                write!(stream, "HTTP/1.1 {status} Fixture\r\n{headers}Content-Length: 20\r\nConnection: close\r\n\r\n").unwrap();
            });
            let url = format!("http://{address}/probe");
            let response = transport
                .probe_get(&url, &[], Some("x-wanted"))
                .await
                .unwrap();
            server.join().unwrap();
            assert_eq!(response.status, status);
            assert_eq!(response.header.as_deref(), expected);
        }
    }

    /// The HTTP/1.1 pin is present in the shipped transport.
    ///
    /// Asserted against this file's own source, which is unusual and is the only
    /// option available: `reqwest::ClientBuilder` offers the pin as a setter with no
    /// corresponding getter, and a built `Client` exposes nothing about its protocol
    /// policy. A constructed client cannot be interrogated, and the alternative -- a
    /// live request against a server that offers h2 -- would put a network dependency
    /// in the unit suite and fail for reasons unrelated to the pin.
    ///
    /// Without this, removing the call is a SILENT no-op: every test still passes,
    /// the behaviour changes only against servers that offer h2, and nothing reports
    /// it until someone reads the negotiated protocol on a live connection.
    ///
    /// The same silence is how this module gained the h2 capability to begin with. It
    /// was never edited: another crate in the workspace enabled reqwest's `http2`
    /// feature for its own use, cargo unions features across the graph, and this
    /// transport acquired the capability without any change to the file.
    #[test]
    fn the_transport_pins_http1() {
        let source = include_str!("http.rs");

        // The needle is built rather than written literally, so this assertion cannot
        // be satisfied by the needle's own appearance in a comment or message inside
        // the same file. A substring test that can match its own text proves nothing.
        let needle = format!(".{}{}()", "http1", "_only");
        assert!(
            source.contains(&needle),
            "the production transport must pin HTTP/1.1. The workspace enables \
             reqwest's h2 feature for an unrelated caller, and without the pin every \
             provider token refresh moves to a different transport with nothing \
             reporting it. If the pin was removed deliberately, remove this test in \
             the same commit so the decision appears in review."
        );
    }
}

#[cfg(test)]
mod redirect_rules {
    use super::*;

    #[tokio::test]
    async fn relay_delete_is_bodyless_does_not_redirect_and_bounds_the_reply() {
        use std::{
            io::{BufRead, BufReader, Write},
            net::TcpListener,
        };

        let transport = ReqwestTransport::new().unwrap();
        for (status, size) in [(307, 0), (200, 8), (200, 9)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                drop(listener);
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(
                    line,
                    "DELETE /v1/relay/github/credentials/fixture HTTP/1.1\r\n"
                );
                let mut authorized = false;
                loop {
                    line.clear();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    let header = line.to_ascii_lowercase();
                    authorized |= line.eq_ignore_ascii_case("authorization: Bearer fixture\r\n");
                    assert!(
                        !header.starts_with("content-type:")
                            && !header.starts_with("transfer-encoding:")
                    );
                    assert!(
                        !header.starts_with("content-length:")
                            || header.trim_end() == "content-length: 0"
                    );
                }
                assert!(authorized && reader.buffer().is_empty());
                write!(stream, "HTTP/1.1 {status} Fixture\r\nLocation: http://{address}/target\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n").unwrap();
                stream.write_all(&vec![b'x'; size]).unwrap();
            });
            let response = transport
                .delete_bounded(
                    &format!("http://{address}/v1/relay/github/credentials/fixture"),
                    &[("Authorization", "Bearer fixture")],
                    8,
                )
                .await
                .unwrap();
            server.join().unwrap();
            assert_eq!(response.status, status);
            assert_eq!(response.body, (size <= 8).then(|| vec![b'x'; size]));
        }
    }

    #[tokio::test]
    async fn put_and_patch_send_their_body_and_do_not_follow_redirects() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;

        let transport = ReqwestTransport::new().unwrap();
        for method in ["PUT", "PATCH"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut request = BufReader::new(&mut stream);
                let mut line = String::new();
                request.read_line(&mut line).unwrap();
                assert_eq!(line, format!("{method} /request HTTP/1.1\r\n"));
                let mut authorized = false;
                loop {
                    line.clear();
                    assert!(request.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    authorized |= line.eq_ignore_ascii_case("authorization: Bearer fixture\r\n");
                }
                assert!(authorized);
                let mut data = [0; 7];
                request.read_exact(&mut data).unwrap();
                assert_eq!(&data, b"fixture");
                drop(listener);
                write!(stream, "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{address}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            });
            let url = format!("http://{address}/request");
            let headers = [("Authorization", "Bearer fixture")];
            let body = b"fixture".to_vec();
            let response = match method {
                "PUT" => {
                    transport
                        .put(&url, &headers, "application/json", body)
                        .await
                }
                _ => {
                    transport
                        .patch(&url, &headers, "application/json", body)
                        .await
                }
            };
            server.join().unwrap();
            assert_eq!(response.unwrap().status, 307);
        }
    }

    #[tokio::test]
    async fn token_post_surfaces_redirect_without_forwarding_body() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut buffer = [0; 4096];
            let _ = stream.read(&mut buffer).unwrap();
            write!(stream, "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{address}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            drop(stream);
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
            while std::time::Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut forwarded, _)) => {
                        // macOS hands the listener's non-blocking mode to the accepted
                        // socket; reading it needs blocking mode with a timeout.
                        forwarded.set_nonblocking(false).unwrap();
                        forwarded
                            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                            .unwrap();
                        let _ = forwarded.read(&mut buffer).unwrap();
                        forwarded.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                        return true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5))
                    }
                    Err(e) => panic!("accept failed: {e}"),
                }
            }
            false
        });
        let response = ReqwestTransport::new()
            .unwrap()
            .post(
                &format!("http://{address}/token"),
                &[],
                "application/json",
                b"refresh-token-fixture".to_vec(),
            )
            .await
            .unwrap();
        let forwarded = server.join().unwrap();
        assert_eq!(response.status, 307);
        assert!(
            !forwarded,
            "a token body must never reach a redirect target"
        );
    }
}

#[cfg(test)]
mod response_limits {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn response_body_accepts_one_mib_and_refuses_one_byte_more() {
        assert_eq!(MAX_RESPONSE_BODY_BYTES, 1_048_576);
        let transport = ReqwestTransport::new().unwrap();
        for post in [false, true] {
            for chunked in [false, true] {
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
                            let head = format!(
                                "HTTP/1.1 {status} Test\r\n{framing}\r\nConnection: close\r\n\r\n"
                            );
                            socket.write_all(head.as_bytes()).await.unwrap();
                            // Separate chunks make the cumulative limit matter, not
                            // just the length of any one chunk or a declared length.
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
                        let url = format!("http://{address}/provider");
                        let response = if post {
                            transport
                                .post(&url, &[], "application/json", Vec::new())
                                .await
                        } else {
                            transport.get(&url, &[]).await
                        };
                        server.await.unwrap();
                        if size == 1_048_576 {
                            let response = response.unwrap();
                            assert_eq!(response.status, status);
                            assert_eq!(response.body, vec![b'x'; size]);
                        } else {
                            assert!(matches!(response, Err(RefreshError::Transport(ref why)) if why == "provider response body exceeds one MiB"), "oversized reply must be retryable for post={post}, chunked={chunked}, status={status}");
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tls_trust {
    use super::{is_unknown_issuer, tls_client_config, ReqwestTransport};
    use crate::refresh_adapters::{HttpTransport, RefreshError};
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use rustls::NamedGroup;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    // A test-only CA and server leaf for 127.0.0.1 (SAN IP 127.0.0.1, DNS localhost)
    // generated solely for these tests. Neither certificate is on the computer's
    // trust list, so the computer's list cannot rescue this server either.
    const TEST_CA_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x6f, 0x30, 0x82, 0x01, 0x16, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x09,
        0x00, 0xc7, 0x10, 0x35, 0xcb, 0x27, 0x24, 0xf6, 0x46, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x2b, 0x31, 0x29, 0x30, 0x27, 0x06, 0x03, 0x55,
        0x04, 0x03, 0x0c, 0x20, 0x43, 0x6f, 0x72, 0x74, 0x65, 0x78, 0x4b, 0x69, 0x74, 0x20, 0x54,
        0x65, 0x73, 0x74, 0x20, 0x55, 0x6e, 0x6b, 0x6e, 0x6f, 0x77, 0x6e, 0x20, 0x49, 0x73, 0x73,
        0x75, 0x65, 0x72, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x32,
        0x34, 0x31, 0x32, 0x31, 0x34, 0x32, 0x31, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x31, 0x32, 0x32,
        0x31, 0x31, 0x32, 0x31, 0x34, 0x32, 0x31, 0x5a, 0x30, 0x2b, 0x31, 0x29, 0x30, 0x27, 0x06,
        0x03, 0x55, 0x04, 0x03, 0x0c, 0x20, 0x43, 0x6f, 0x72, 0x74, 0x65, 0x78, 0x4b, 0x69, 0x74,
        0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x55, 0x6e, 0x6b, 0x6e, 0x6f, 0x77, 0x6e, 0x20, 0x49,
        0x73, 0x73, 0x75, 0x65, 0x72, 0x20, 0x43, 0x41, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01,
        0x07, 0x03, 0x42, 0x00, 0x04, 0xac, 0x2a, 0x75, 0x9b, 0x5d, 0xf7, 0xfa, 0x42, 0xf9, 0xb1,
        0xdf, 0x35, 0x63, 0x0e, 0x39, 0x9c, 0x2e, 0xb5, 0xe4, 0xc7, 0x89, 0x4b, 0x17, 0x14, 0x27,
        0xd1, 0x0c, 0x8f, 0xb1, 0x55, 0xc8, 0x30, 0x77, 0xfc, 0x5a, 0xb3, 0xcd, 0x53, 0x0e, 0x67,
        0x59, 0x8e, 0xce, 0xb1, 0xa3, 0xff, 0xb1, 0xb1, 0xfa, 0x3d, 0x3a, 0xe1, 0x00, 0x0f, 0x57,
        0x65, 0x97, 0x2e, 0x7f, 0x58, 0xbf, 0xbe, 0xa6, 0x31, 0xa3, 0x23, 0x30, 0x21, 0x30, 0x0f,
        0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff,
        0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01,
        0x06, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47,
        0x00, 0x30, 0x44, 0x02, 0x20, 0x52, 0xf1, 0xd8, 0x76, 0xdd, 0xc1, 0x81, 0x46, 0x8d, 0xac,
        0x20, 0xb0, 0x86, 0x4c, 0x8a, 0xdd, 0x6f, 0x75, 0xe3, 0x7c, 0xe9, 0xef, 0x67, 0xd6, 0x5d,
        0xd3, 0xe3, 0xa3, 0x2d, 0x41, 0xda, 0x10, 0x02, 0x20, 0x68, 0xee, 0xa2, 0xe5, 0x73, 0xf9,
        0x77, 0x77, 0xee, 0x74, 0x7b, 0xb8, 0xde, 0x4b, 0x38, 0x88, 0xb1, 0xd9, 0xe6, 0xa0, 0x55,
        0x2f, 0xf0, 0x3a, 0x99, 0x0d, 0xc2, 0x30, 0xa1, 0xe8, 0x22, 0x00,
    ];

    const TEST_SERVER_CERT_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x86, 0x30, 0x82, 0x01, 0x2d, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x09,
        0x00, 0x97, 0xce, 0xcd, 0xd2, 0x5f, 0xd6, 0x96, 0x41, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x2b, 0x31, 0x29, 0x30, 0x27, 0x06, 0x03, 0x55,
        0x04, 0x03, 0x0c, 0x20, 0x43, 0x6f, 0x72, 0x74, 0x65, 0x78, 0x4b, 0x69, 0x74, 0x20, 0x54,
        0x65, 0x73, 0x74, 0x20, 0x55, 0x6e, 0x6b, 0x6e, 0x6f, 0x77, 0x6e, 0x20, 0x49, 0x73, 0x73,
        0x75, 0x65, 0x72, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x32,
        0x34, 0x31, 0x32, 0x31, 0x34, 0x32, 0x31, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x31, 0x32, 0x32,
        0x31, 0x31, 0x32, 0x31, 0x34, 0x32, 0x31, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06,
        0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x31, 0x32, 0x37, 0x2e, 0x30, 0x2e, 0x30, 0x2e, 0x31,
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xb5, 0x40, 0xe6,
        0xc6, 0xb1, 0x59, 0xb8, 0xfa, 0x7a, 0x81, 0x34, 0x0d, 0x8b, 0xe8, 0x65, 0xa8, 0x97, 0xcd,
        0x19, 0x5d, 0xa4, 0x9f, 0xbd, 0x9c, 0x88, 0x65, 0x61, 0x13, 0x2c, 0xca, 0x02, 0x51, 0xf3,
        0xef, 0x50, 0x8c, 0xbc, 0xb0, 0xf8, 0xad, 0x77, 0xd7, 0xe6, 0x03, 0x3b, 0xcd, 0xb7, 0xcf,
        0xe7, 0x6e, 0x91, 0xcb, 0xa2, 0xf1, 0x1d, 0x88, 0x84, 0xdc, 0x55, 0xc4, 0xbd, 0xf0, 0x25,
        0xa8, 0xa3, 0x51, 0x30, 0x4f, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff,
        0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04,
        0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30,
        0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x30, 0x1a, 0x06, 0x03,
        0x55, 0x1d, 0x11, 0x04, 0x13, 0x30, 0x11, 0x87, 0x04, 0x7f, 0x00, 0x00, 0x01, 0x82, 0x09,
        0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x2f, 0xf0,
        0x92, 0xd4, 0xd0, 0x5f, 0xd6, 0xd7, 0xb0, 0xcd, 0xab, 0x4c, 0x0b, 0xb6, 0x12, 0x97, 0x1f,
        0x9d, 0x32, 0x88, 0x0a, 0x65, 0x99, 0x6d, 0xa3, 0xef, 0xe3, 0x0b, 0x23, 0x0a, 0x79, 0x49,
        0x02, 0x20, 0x6f, 0xa1, 0x6a, 0xb3, 0xc1, 0xa1, 0x97, 0x2f, 0x6d, 0x13, 0x0c, 0x64, 0xab,
        0x46, 0x37, 0x58, 0xfc, 0xc8, 0x1c, 0x66, 0x26, 0x8e, 0xac, 0x7a, 0x53, 0x1b, 0xc2, 0xbb,
        0x45, 0x78, 0x3d, 0x26,
    ];

    const TEST_SERVER_KEY_DER: &[u8] = &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20, 0xcc, 0xa3, 0x12, 0xe4, 0x39, 0xec, 0x59, 0x7d, 0x6d,
        0xff, 0x7e, 0x6d, 0x40, 0x03, 0x03, 0xe1, 0x56, 0x48, 0x3e, 0xf9, 0x31, 0x34, 0xc9, 0x57,
        0x5f, 0x61, 0x7d, 0xee, 0xd6, 0xa9, 0xf5, 0x29, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0xb5,
        0x40, 0xe6, 0xc6, 0xb1, 0x59, 0xb8, 0xfa, 0x7a, 0x81, 0x34, 0x0d, 0x8b, 0xe8, 0x65, 0xa8,
        0x97, 0xcd, 0x19, 0x5d, 0xa4, 0x9f, 0xbd, 0x9c, 0x88, 0x65, 0x61, 0x13, 0x2c, 0xca, 0x02,
        0x51, 0xf3, 0xef, 0x50, 0x8c, 0xbc, 0xb0, 0xf8, 0xad, 0x77, 0xd7, 0xe6, 0x03, 0x3b, 0xcd,
        0xb7, 0xcf, 0xe7, 0x6e, 0x91, 0xcb, 0xa2, 0xf1, 0x1d, 0x88, 0x84, 0xdc, 0x55, 0xc4, 0xbd,
        0xf0, 0x25, 0xa8,
    ];

    struct RecordingTcp {
        stream: TcpStream,
        received: Vec<u8>,
    }

    impl Read for RecordingTcp {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let read = self.stream.read(buf)?;
            let room = 65_536usize.saturating_sub(self.received.len());
            if room > 0 {
                self.received.extend_from_slice(&buf[..read.min(room)]);
            }
            Ok(read)
        }
    }

    impl Write for RecordingTcp {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.stream.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.stream.flush()
        }
    }

    #[tokio::test]
    async fn unknown_authority_certificate_is_refused_and_nothing_is_sent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut stream = RecordingTcp {
                stream,
                received: Vec::new(),
            };

            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let certs = vec![
                CertificateDer::from(TEST_SERVER_CERT_DER.to_vec()),
                CertificateDer::from(TEST_CA_DER.to_vec()),
            ];
            let key = PrivatePkcs8KeyDer::from(TEST_SERVER_KEY_DER.to_vec()).into();
            let server_config = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
            let mut conn = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();

            let mut handshake_failed = false;
            while conn.is_handshaking() {
                if conn.complete_io(&mut stream).is_err() {
                    handshake_failed = true;
                    break;
                }
            }
            let handshake_completed = !conn.is_handshaking();
            let mut app_buf = [0u8; 256];
            let app_bytes_read = conn.reader().read(&mut app_buf).unwrap_or(0);

            let raw = &stream.received[..];
            let contains_marker = |needle: &[u8]| raw.windows(needle.len()).any(|w| w == needle);
            let plaintext_request_seen =
                contains_marker(b"POST ") || contains_marker(b"unknown-ca-sentinel-token");

            (
                handshake_failed,
                handshake_completed,
                app_bytes_read,
                plaintext_request_seen,
            )
        });

        let transport = ReqwestTransport::new().unwrap();
        let url = format!("https://{address}/token");
        let result = transport
            .post(
                &url,
                &[],
                "application/json",
                b"{\"refresh_token\":\"unknown-ca-sentinel-token\"}".to_vec(),
            )
            .await;

        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("a server certificate from an unknown authority was accepted"),
        };
        let RefreshError::Transport(message) = &error else {
            panic!(
                "expected RefreshError::Transport, got {}",
                error.variant_name()
            );
        };
        assert_eq!(
            message, "This computer doesn't trust the certificate of 127.0.0.1.",
            "message for UnknownIssuer"
        );
        assert_eq!(error.variant_name(), "transport");
        assert_eq!(error.provider_status(), None);
        assert_eq!(
            error.to_string(),
            "refresh transport error: This computer doesn't trust the certificate of 127.0.0.1."
        );

        let (handshake_failed, handshake_completed, app_bytes_read, plaintext_request_seen) =
            server.join().unwrap();
        assert!(handshake_failed, "server must see the aborted handshake");
        assert!(!handshake_completed, "TLS handshake must never complete");
        assert_eq!(app_bytes_read, 0, "no TLS application data may be read");
        assert!(
            !plaintext_request_seen,
            "no HTTP request bytes may reach the socket"
        );
    }

    #[tokio::test]
    async fn non_certificate_connection_failure_keeps_its_transport_message() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            drop(stream);
            drop(listener);
        });

        let transport = ReqwestTransport::new().unwrap();
        let result = transport
            .get(&format!("https://{address}/probe"), &[])
            .await;
        server.join().unwrap();

        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("a dropped TCP connection must fail the request"),
        };
        let RefreshError::Transport(message) = &error else {
            panic!(
                "expected RefreshError::Transport, got {}",
                error.variant_name()
            );
        };
        assert!(
            !message.contains("This computer doesn't trust the certificate"),
            "non-issuer failures must keep their original message: {message}"
        );
        assert_eq!(error.variant_name(), "transport");
    }

    struct Cursor<'a>(&'a [u8]);

    impl<'a> Cursor<'a> {
        fn is_empty(&self) -> bool {
            self.0.is_empty()
        }

        fn take(&mut self, len: usize) -> &'a [u8] {
            assert!(
                self.0.len() >= len,
                "ClientHello field exceeds remaining bytes"
            );
            let (head, tail) = self.0.split_at(len);
            self.0 = tail;
            head
        }

        fn u8(&mut self) -> u8 {
            self.take(1)[0]
        }

        fn u16(&mut self) -> u16 {
            let bytes = self.take(2);
            u16::from_be_bytes([bytes[0], bytes[1]])
        }

        fn u24(&mut self) -> usize {
            let bytes = self.take(3);
            ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | bytes[2] as usize
        }

        fn vector_u16(&mut self) -> Self {
            let len = self.u16() as usize;
            Self(self.take(len))
        }
    }

    struct OfferedTls {
        alpn: Vec<String>,
        groups: Vec<NamedGroup>,
        key_shares: Vec<NamedGroup>,
        versions: Vec<u16>,
    }

    fn parse_client_hello(body: &[u8]) -> OfferedTls {
        let mut cursor = Cursor(body);
        cursor.u16(); // legacy_version
        cursor.take(32); // random
        let session_id_len = cursor.u8() as usize;
        cursor.take(session_id_len);
        cursor.vector_u16(); // cipher_suites
        let compression_len = cursor.u8() as usize;
        cursor.take(compression_len);
        let mut extensions = cursor.vector_u16();

        let mut alpn = Vec::new();
        let mut groups = Vec::new();
        let mut key_shares = Vec::new();
        let mut versions = Vec::new();

        while !extensions.is_empty() {
            let ext_type = extensions.u16();
            let mut ext = extensions.vector_u16();
            match ext_type {
                // supported_groups (RFC 7919)
                10 => {
                    let mut list = ext.vector_u16();
                    while !list.is_empty() {
                        groups.push(NamedGroup::from(list.u16()));
                    }
                }
                // application_layer_protocol_negotiation (RFC 7301)
                16 => {
                    let mut list = ext.vector_u16();
                    while !list.is_empty() {
                        let len = list.u8() as usize;
                        alpn.push(String::from_utf8(list.take(len).to_vec()).unwrap());
                    }
                }
                // supported_versions (RFC 8446)
                43 => {
                    let len = ext.u8() as usize;
                    let mut list = Cursor(ext.take(len));
                    while !list.is_empty() {
                        versions.push(list.u16());
                    }
                }
                // key_share (RFC 8446)
                51 => {
                    let mut list = ext.vector_u16();
                    while !list.is_empty() {
                        let group = NamedGroup::from(list.u16());
                        let key_len = list.u16() as usize;
                        list.take(key_len);
                        key_shares.push(group);
                    }
                }
                _ => {}
            }
        }

        OfferedTls {
            alpn,
            groups,
            key_shares,
            versions,
        }
    }

    fn capture_client_hello(listener: TcpListener) -> std::thread::JoinHandle<OfferedTls> {
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut handshake = Vec::new();
            loop {
                let mut record_header = [0u8; 5];
                stream.read_exact(&mut record_header).unwrap();
                assert_eq!(record_header[0], 0x16, "expected a TLS handshake record");
                let record_len = u16::from_be_bytes([record_header[3], record_header[4]]) as usize;
                let mut payload = vec![0u8; record_len];
                stream.read_exact(&mut payload).unwrap();
                handshake.extend_from_slice(&payload);
                if handshake.len() >= 4 {
                    let mut cursor = Cursor(&handshake);
                    assert_eq!(
                        cursor.u8(),
                        0x01,
                        "expected a ClientHello handshake message"
                    );
                    let body_len = cursor.u24();
                    if handshake.len() >= 4 + body_len {
                        break;
                    }
                }
            }
            // Send a fatal handshake_failure alert so the client stops promptly.
            let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
            parse_client_hello(&handshake[4..])
        })
    }

    fn pre_change_key_exchange_groups() -> Vec<NamedGroup> {
        // aws_lc_rs::DEFAULT_KX_GROUPS in the locked rustls 0.23.49 with the
        // workspace's rustls features (including `prefer-post-quantum`), which
        // the production client used before `cortexkit-tls` was introduced.
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp384r1,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
        ]
    }

    fn assert_key_exchange_and_versions(offer: &OfferedTls) {
        assert_eq!(
            offer.groups,
            pre_change_key_exchange_groups(),
            "supported_groups on the wire must match the pre-change provider"
        );
        // 0x0304 is TLS 1.3 and 0x0303 is TLS 1.2, in the pre-change order.
        assert_eq!(
            offer.versions,
            vec![0x0304, 0x0303],
            "supported protocol versions must match the pre-change client"
        );
        assert!(
            !offer.key_shares.is_empty(),
            "ClientHello must carry key shares"
        );
        assert_eq!(
            offer.key_shares.first().copied(),
            Some(NamedGroup::X25519MLKEM768),
            "quantum-safe hybrid key exchange must still be offered first"
        );
        for group in &offer.key_shares {
            assert!(
                offer.groups.contains(group),
                "key_share group {group:?} must also appear in supported_groups"
            );
        }
    }

    #[tokio::test]
    async fn production_client_offers_http1_alpn_and_pre_change_key_exchange_groups() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = capture_client_hello(listener);

        let transport = ReqwestTransport::new().unwrap();
        let result = transport
            .post(
                &format!("https://{address}/token"),
                &[],
                "application/json",
                Vec::new(),
            )
            .await;
        assert!(
            result.is_err(),
            "ClientHello-capture stub must not complete TLS"
        );

        let offer = server.join().unwrap();
        assert_eq!(offer.alpn, vec!["http/1.1".to_owned()]);
        assert_key_exchange_and_versions(&offer);
    }

    #[tokio::test]
    async fn http2_client_config_offers_h2_and_http1_alpn_and_pre_change_key_exchange_groups() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = capture_client_hello(listener);

        let tls = tls_client_config(&["h2", "http/1.1"]).unwrap();
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .build()
            .unwrap();
        let result = client.post(format!("https://{address}/push")).send().await;
        assert!(
            result.is_err(),
            "ClientHello-capture stub must not complete TLS"
        );

        let offer = server.join().unwrap();
        assert_eq!(offer.alpn, vec!["h2".to_owned(), "http/1.1".to_owned()]);
        assert_key_exchange_and_versions(&offer);
    }

    /// What one request fails with if the computer has this proxy. The variables belong to
    /// the whole process, so the request is made by a process of its own: this test program,
    /// asked to run only `print_the_failure_of_one_request`.
    fn failure_through(proxy: &str) -> String {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--ignored", "--nocapture"])
            .arg("http::tls_trust::print_the_failure_of_one_request")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env("HTTPS_PROXY", proxy)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// reqwest leaves out a proxy whose address it can't read, and connects directly.
    #[test]
    fn a_mistyped_proxy_address_is_an_error_and_not_a_way_around_the_proxy() {
        let failure = failure_through("http://203.0.113.999:8080");
        assert!(
            failure.contains("The proxy in this computer's network settings doesn't answer."),
            "{failure}"
        );
    }

    #[test]
    fn requests_go_through_the_proxy_of_the_computer() {
        // Answer every connection with a refusal, and keep the first line of each.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let asked = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufRead::read_line(
                &mut std::io::BufReader::new(stream.try_clone().unwrap()),
                &mut line,
            )
            .unwrap();
            std::io::Write::write_all(&mut stream, b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
            line
        });
        assert!(
            failure_through(&proxy).contains(
                "The proxy in this computer's network settings doesn't connect to provider.test."
            ),
            "the person has to learn that it was the proxy"
        );
        assert_eq!(
            asked.join().unwrap(),
            "CONNECT provider.test:443 HTTP/1.1\r\n"
        );
    }

    /// The server keeps every connection open and says on which one it got the request.
    #[tokio::test]
    async fn no_request_goes_out_on_a_connection_from_an_earlier_one() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for connection in 1..=i32::MAX {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buffer = [0; 4096];
                    while stream.read(&mut buffer).await.is_ok_and(|read| read > 0) {
                        let answer =
                            format!("HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\n{connection}");
                        stream.write_all(answer.as_bytes()).await.unwrap();
                    }
                });
            }
        });
        let transport = ReqwestTransport::new().unwrap();
        for connection in ["1", "2"] {
            let answer = transport
                .post(&url, &[], "application/json", Vec::new())
                .await
                .unwrap();
            assert_eq!(answer.body, connection.as_bytes());
        }
        server.abort();
    }

    #[tokio::test]
    #[ignore = "started by failure_through"]
    async fn print_the_failure_of_one_request() {
        let result = ReqwestTransport::new()
            .unwrap()
            .post(
                "https://provider.test/token",
                &[],
                "application/json",
                Vec::new(),
            )
            .await;
        println!("{}", result.expect_err("the proxy refuses"));
    }

    #[derive(Debug)]
    struct ChainError {
        text: &'static str,
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    }

    impl std::fmt::Display for ChainError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.text)
        }
    }

    impl std::error::Error for ChainError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.source
                .as_deref()
                .map(|e| e as &(dyn std::error::Error + 'static))
        }
    }

    #[test]
    fn unknown_issuer_source_chain_check_uses_types_not_text() {
        let chain_with = |leaf: rustls::Error| {
            let io = std::io::Error::other(leaf);
            ChainError {
                text: "outer failure",
                source: Some(Box::new(ChainError {
                    text: "middle failure",
                    source: Some(Box::new(io)),
                })),
            }
        };

        assert!(is_unknown_issuer(&chain_with(
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
        )));
        for other in [
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName),
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
            rustls::Error::General("handshake failure".into()),
        ] {
            assert!(
                !is_unknown_issuer(&chain_with(other)),
                "only UnknownIssuer may use the computer-trust message"
            );
        }

        let imitating_text = ChainError {
            text: "InvalidCertificate(UnknownIssuer)",
            source: None,
        };
        assert!(
            !is_unknown_issuer(&imitating_text),
            "error text alone must never mark an error as UnknownIssuer"
        );

        let refused = ChainError {
            text: "connection failed",
            source: Some(Box::new(std::io::Error::from(
                std::io::ErrorKind::ConnectionRefused,
            ))),
        };
        assert!(!is_unknown_issuer(&refused));
    }
}
