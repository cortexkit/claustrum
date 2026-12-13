//! The production HTTP transport for refresh adapters: a thin reqwest-backed
//! implementation of [`HttpTransport`].
//!
//! Adapters are wire-agnostic and test against a recorded-fixture transport; this
//! is the real one the daemon wires in. rustls only (no native-tls), matching the
//! workspace's reqwest features.

use async_trait::async_trait;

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
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            // Token-exchange bodies contain secrets; redirects must be surfaced, never followed.
            .redirect(reqwest::redirect::Policy::none())
            .http1_only()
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
            .map_err(|e| RefreshError::Transport(e.to_string()))
    }

    async fn send_get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<reqwest::Response, RefreshError> {
        let mut req = self.client.get(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        req.send()
            .await
            .map_err(|e| RefreshError::Transport(e.to_string()))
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
            self.send_get(url, &[("Accept", "application/json")])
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
        .map_err(|e| RefreshError::Transport(e.to_string()))?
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
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let groups = &config.crypto_provider().kx_groups;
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

        // The disambiguator: prove the assertion is reading THIS module rather than
        // passing because some file was read successfully.
        assert!(
            source.contains("impl HttpTransport for ReqwestTransport"),
            "the included source must be this module; if this fails the include path \
             is wrong and the assertion above proves nothing"
        );
    }
}

#[cfg(test)]
mod redirect_rules {
    use super::*;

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
