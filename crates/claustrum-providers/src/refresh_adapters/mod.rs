//! Bounded per-provider OAuth refresh adapters.
//!
//! An adapter knows how to exchange a canonical [`OAuthCredential`]'s refresh
//! token for a new access (and possibly rotated refresh) token at the provider's
//! token endpoint. Adapters operate ONLY on the canonical type — never on raw
//! provider JSON — so per-provider format knowledge stays at the import boundary,
//! not in the refresh path.
//!
//! v1 is bounded to the providers llm-runner uses (anthropic first; openai,
//! google, xai-style follow). Adding an adapter is a deliberate, reviewed change
//! (a contract amendment), not an open extension point.
//!
//! ## The recovery seam (never rotates)
//!
//! [`RefreshAdapter::refresh`] ROTATES — it is the in-flight refresh path and is
//! NEVER called during crash recovery. [`RefreshAdapter::non_mutating_check`] is a
//! read-only validity probe (e.g. RFC 7662 token introspection of the refresh
//! token) used ONLY by startup reconciliation to decide whether a dangling intent
//! can be cleared without forcing a re-login. It defaults to `None`: the v1
//! providers do not expose a usable non-mutating refresh-validity endpoint, so we
//! do NOT invent one — a dangling intent for them resolves to `needs_reauth` (the
//! accepted, rare re-login residual). The seam exists for correctness and for
//! future providers that do expose introspection.

use std::collections::BTreeMap;

use async_trait::async_trait;

use crate::{oauth::OAuthCredential, secret::SecretString};

pub mod anthropic;
pub mod antigravity;
pub mod cursor;
pub mod devin;
pub mod digitalocean;
pub mod github_app;
pub mod github_copilot;
pub mod google;
pub mod kimi;
pub mod mcp;
pub mod meta;
pub mod openai;
pub mod snowflake;
pub mod xai;

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// The provider registry shared by the daemon and offline diagnostics.
pub fn registered_refresh_adapters(
    kimi_device_id_file: std::path::PathBuf,
) -> Vec<std::sync::Arc<dyn RefreshAdapter>> {
    use std::sync::Arc;

    vec![
        Arc::new(anthropic::AnthropicAdapter::new()),
        Arc::new(cursor::CursorAdapter::new()),
        Arc::new(devin::DevinAdapter::new()),
        Arc::new(digitalocean::DigitalOceanAdapter::new()),
        Arc::new(openai::OpenAiAdapter::new()),
        // Google defaults to the public gemini-cli client and allows environment overrides.
        Arc::new(google::GoogleAdapter::new()),
        Arc::new(google::GoogleAdapter::workspace()),
        Arc::new(crate::slack::SlackAdapter),
        Arc::new(snowflake::SnowflakeAdapter::new()),
        Arc::new(xai::XaiAdapter::new()),
        Arc::new(github_copilot::GithubCopilotAdapter::new()),
        Arc::new(github_app::GithubAppAdapter::new()),
        Arc::new(mcp::HostedMcpAdapter),
        Arc::new(mcp::GenericMcpAdapter),
        Arc::new(meta::MetaAdapter),
        Arc::new(kimi::KimiAdapter::from_device_id_file(kimi_device_id_file)),
        // Antigravity uses a different Google OAuth client from gemini-cli.
        Arc::new(antigravity::AntigravityAdapter::new()),
    ]
}

#[cfg(any(test, feature = "test-support"))]
pub mod fixture;
#[cfg(test)]
mod oauth_import_tests;
#[cfg(test)]
mod token_reply_tests;

/// The result of a successful token refresh: the new tokens to commit. The
/// provider may or may not rotate the refresh token (RFC 9700 providers do); the
/// adapter returns whatever the provider issued, and the engine commits it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshedTokens {
    /// The new access token.
    pub access_token: SecretString,
    /// The refresh token to store going forward. For a rotating provider this is
    /// the NEW refresh token; for a non-rotating one the adapter echoes the
    /// existing refresh token so the stored credential stays complete.
    pub refresh_token: SecretString,
    /// New access-token expiry (Unix ms), when the provider returns one.
    pub expires_at_ms: Option<i64>,
    /// The GitHub App installation grant returned alongside a minted token. Only the
    /// GitHub App adapter sets this; every other provider leaves it absent.
    pub github_app_permissions: Option<BTreeMap<String, String>>,
    /// What the reply said about the granted scopes. Only the MCP adapters read it;
    /// every other provider leaves it omitted, which keeps the recorded grant.
    pub scope: crate::granted_scopes::ReportedScope,
}

/// How a stored sign-in goes on when its access token ends. The provider's adapter decides
/// it for each login ([`RefreshAdapter::renewal`]); every part of the vault that acts on
/// the end of a login or tells a person about it uses this one answer.
///
/// It doesn't say whether the login may be shared with another computer: that is
/// [`VaultRecord::is_refreshable`](crate::record::VaultRecord::is_refreshable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renewal {
    /// The vault gets a new token by itself.
    Renewable,
    /// No renewal: the login is over at this time (Unix ms), and the person signs in again.
    SignInAgainAt(i64),
    /// No renewal, but the vault serves the token until the provider refuses it. The date,
    /// if known, is the end that the provider announced; the vault only warns of it.
    UntilReported(Option<i64>),
}

impl Renewal {
    /// The known end (Unix ms) of a login that the vault can't renew.
    pub fn ends_at_ms(self) -> Option<i64> {
        match self {
            Self::Renewable => None,
            Self::SignInAgainAt(end) => Some(end),
            Self::UntilReported(end) => end,
        }
    }
}

/// The renewal of a stored record, as the adapter that it names decides. `None` for a record
/// that isn't a sign-in, and for an adapter that this version doesn't have.
pub fn record_renewal(record: &crate::record::VaultRecord) -> Option<Renewal> {
    // The decision never uses the device id file, so any path will do.
    static ADAPTERS: std::sync::LazyLock<Vec<std::sync::Arc<dyn RefreshAdapter>>> =
        std::sync::LazyLock::new(|| registered_refresh_adapters(Default::default()));
    let oauth = record.oauth.as_ref().filter(|_| record.is_refreshable())?;
    ADAPTERS
        .iter()
        .find(|adapter| record.refresh_adapter.as_deref() == Some(adapter.name()))
        .map(|adapter| adapter.renewal(oauth))
}

/// Whether the provider permits carrying this sign-in from a backup without a
/// fresh sign-in. The store still checks ownership, state and pending operations.
/// A recent backup and a valid access token say nothing about whether a renewal
/// token was spent after capture. Never try the exchange to find out.
pub fn can_restore_sign_in(record: &crate::record::VaultRecord, now_ms: i64) -> bool {
    match record_renewal(record) {
        Some(Renewal::SignInAgainAt(end)) => end > now_ms,
        Some(Renewal::UntilReported(_)) => true,
        // These exchanges mint short-lived access using a reusable credential.
        // A GitHub App belongs to a Fonso, not to the person signing in.
        Some(Renewal::Renewable) => {
            matches!(
                record.refresh_adapter.as_deref(),
                Some(github_copilot::ADAPTER_NAME | meta::ADAPTER_NAME)
            ) && record
                .oauth
                .as_ref()
                .is_some_and(|oauth| !oauth.refresh_token.expose().trim().is_empty())
        }
        None => false,
    }
}

/// The outcome of a non-mutating validity check (the recovery probe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidityOutcome {
    /// The stored refresh state is provably still valid — a dangling intent for
    /// this credential can be cleared WITHOUT a re-login.
    Valid,
    /// The stored refresh state is provably invalid (e.g. the refresh token was
    /// revoked / rotated away) — resolve to `needs_reauth`.
    Invalid,
}

/// A refresh adapter failure.
#[derive(Debug)]
pub enum RefreshError {
    /// THE DISPOSITION IS "UNSERVICEABLE UNTIL A HUMAN ACTS", not the OAuth error its
    /// name is borrowed from. Routing here latches `needs_reauth`, which is the correct
    /// destination for any cause a retry cannot fix.
    ///
    /// The obvious case is a provider rejecting the refresh (400 `invalid_grant`): the
    /// refresh token is dead. The non-obvious one, and the reason this doc is worded by
    /// disposition, is a GitHub App with no installation — the key is fine and the JWT
    /// authenticates, and it still cannot serve until an operator installs the App. That
    /// case was classified `Decode` (wire class `transient`) until 2026-08-27, so
    /// consumers doing the correct thing for a transient error retried forever, one App
    /// JWT mint per attempt.
    ///
    /// The test when adding a variant here: does a retry have any chance of succeeding
    /// without someone taking an action outside this process? If not, it belongs here
    /// whatever the provider called it.
    InvalidGrant(String),
    /// The provider reports the subscription as inactive or unpaid. Like
    /// `InvalidGrant` it latches `needs_reauth`, but logging in again will not fix it;
    /// the operator must repair the subscription with the provider first.
    SubscriptionRequired,
    /// A transport/HTTP error reaching the provider (retryable).
    Transport(String),
    /// The provider returned a success status but an undecodable/again-shaped body
    /// (treated as a provider fault, not a dead token).
    Decode(String),
    /// The provider returned an unexpected non-success status.
    Status(u16, String),
    // NOTE for anyone persisting or forwarding these: every variant's `String` is RAW
    // PROVIDER RESPONSE TEXT. An OAuth error body can echo submitted parameters, so
    // these strings are not safe to write to a plaintext column or a log. Use
    // [`RefreshError::variant_name`] and [`RefreshError::provider_status`], which carry
    // the diagnostic value without the payload.
}

impl RefreshError {
    /// The variant name alone, safe to persist.
    ///
    /// Exists so diagnostics can record WHICH failure occurred without touching the
    /// attached provider text, which may echo submitted parameters.
    pub fn variant_name(&self) -> &'static str {
        match self {
            RefreshError::InvalidGrant(_) => "invalid_grant",
            RefreshError::SubscriptionRequired => "subscription_required",
            RefreshError::Transport(_) => "transport",
            RefreshError::Decode(_) => "decode",
            RefreshError::Status(_, _) => "status",
        }
    }

    /// The provider's HTTP status, when the failure carried one.
    pub fn provider_status(&self) -> Option<u16> {
        match self {
            RefreshError::Status(status, _) => Some(*status),
            _ => None,
        }
    }
}

impl std::fmt::Display for RefreshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RefreshError::InvalidGrant(m) => write!(f, "refresh rejected (invalid_grant): {m}"),
            RefreshError::SubscriptionRequired => f.write_str(
                "subscription is inactive or requires payment; repair it with the provider, then log in again",
            ),
            RefreshError::Transport(m) => write!(f, "refresh transport error: {m}"),
            RefreshError::Decode(m) => write!(f, "refresh response decode error: {m}"),
            RefreshError::Status(code, m) => write!(f, "refresh unexpected status {code}: {m}"),
        }
    }
}

impl std::error::Error for RefreshError {}

/// An HTTP transport the adapters POST through. Abstracted as a trait so the
/// conformance tests drive adapters against RECORDED fixtures (the fidelity rule —
/// never invent a provider response string) with no live network, while production
/// uses a real reqwest-backed implementation.
#[async_trait]
pub trait HttpTransport: Send + Sync {
    /// POST `body` (already-encoded form/JSON) to `url` with `headers`, returning
    /// the response status and body bytes. A transport-level failure is `Err`.
    async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError>;

    /// POST once, preserving the status even if the response body is too large.
    async fn post_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        self.post(url, headers, content_type, body)
            .await
            .map(|response| BoundedHttpResponse::from_response(response, max))
    }

    /// PUT an encoded body. Transports that do not support PUT refuse it.
    async fn put(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _content_type: &str,
        _body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        Err(RefreshError::Transport(
            "HTTP PUT is unsupported by this transport".into(),
        ))
    }

    /// PUT once, preserving the status even if the response body is too large.
    async fn put_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        self.put(url, headers, content_type, body)
            .await
            .map(|response| BoundedHttpResponse::from_response(response, max))
    }

    /// PATCH an encoded body. Transports that do not support PATCH refuse it.
    async fn patch(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _content_type: &str,
        _body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        Err(RefreshError::Transport(
            "HTTP PATCH is unsupported by this transport".into(),
        ))
    }

    /// GET an endpoint with caller-supplied headers. The default keeps existing
    /// transports source-compatible; adapters that need GET override it.
    async fn get(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
    ) -> Result<HttpResponse, RefreshError> {
        Err(RefreshError::Transport(
            "HTTP GET is unsupported by this transport".into(),
        ))
    }

    /// GET once, preserving the status even if the response body is too large.
    async fn get_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        self.get(url, headers)
            .await
            .map(|response| BoundedHttpResponse::from_response(response, max))
    }

    /// Send a DELETE with headers but no body, and preserve the status on overflow.
    async fn delete_bounded(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        Err(RefreshError::Transport(
            "HTTP DELETE is unsupported by this transport".into(),
        ))
    }

    /// Fetch OAuth discovery metadata or send the initial, unauthenticated MCP probe.
    /// A redirect must be returned to the caller, not followed by the transport.
    async fn oauth_discovery(
        &self,
        url: &str,
        probe: bool,
    ) -> Result<OAuthDiscoveryResponse, RefreshError> {
        let response = if probe {
            self.post(url, MCP_PROBE_HEADERS, "application/json", b"{}".to_vec())
                .await?
        } else {
            self.get(url, mcp::MCP_JSON_HEADERS).await?
        };
        Ok(OAuthDiscoveryResponse {
            response: BoundedHttpResponse::from_response(
                response,
                crate::http::MAX_RESPONSE_BODY_BYTES,
            ),
            authenticate: Vec::new(),
            location: Vec::new(),
        })
    }

    /// GET for a status check, with optional capture of one named response header.
    async fn probe_get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        response_header: Option<&str>,
    ) -> Result<HttpProbeResponse, RefreshError> {
        if response_header.is_some() {
            return Err(RefreshError::Transport(
                "HTTP response header probes are unsupported by this transport".into(),
            ));
        }
        Ok(HttpProbeResponse {
            status: self.get(url, headers).await?.status,
            header: None,
        })
    }
}

pub(crate) const MCP_PROBE_HEADERS: &[(&str, &str)] = &[
    ("Accept", "application/json, text/event-stream"),
    mcp::MCP_USER_AGENT,
];

pub struct OAuthDiscoveryResponse {
    pub response: BoundedHttpResponse,
    pub authenticate: Vec<Vec<u8>>,
    pub location: Vec<Vec<u8>>,
}

/// Status and, if requested and present, the raw value of one header. No response body.
pub struct HttpProbeResponse {
    pub status: u16,
    pub header: Option<Vec<u8>>,
}

pub struct BoundedHttpResponse {
    pub status: u16,
    /// Missing only when the body exceeded the caller's limit.
    pub body: Option<Vec<u8>>,
    /// A forbidden response carried a positive rate-limit signal.
    pub forbidden_rate_limited: bool,
    /// Delay advertised by HTTP Retry-After, in milliseconds.
    pub retry_after_ms: Option<u64>,
}

impl BoundedHttpResponse {
    pub fn from_response(response: HttpResponse, max: usize) -> Self {
        Self {
            status: response.status,
            body: (response.body.len() <= max).then_some(response.body),
            forbidden_rate_limited: false,
            retry_after_ms: None,
        }
    }
}

/// A minimal HTTP response: status + body bytes (all an adapter needs to parse a
/// token endpoint's reply).
///
/// WHETHER AN ADAPTER CARRIES `body` INTO ITS ERROR VALUE IS A DECISION, NOT A STYLE
/// CHOICE, and it has to be made per adapter rather than once here.
///
/// Carrying it is usually right: a constant like "Cursor refresh failed" tells a
/// diagnosing operator nothing the status did not already say, and a sibling module lost
/// four hours on 2026-08-17 to a bare 403 whose body named the cause in one line the
/// moment it was allowed to reach a log.
///
/// BUT A TOKEN ENDPOINT'S ERROR BODY CAN ECHO THE PARAMETERS YOU SENT IT, including the
/// refresh token. That is why `AuthObservation::detail` is restricted to typed variant
/// names, and why an error value that reaches the wire or a plaintext column must not
/// carry a raw body. An error value that only reaches an operator's terminal can.
///
/// MEASURED 2026-08-17, so the state of this is known rather than assumed: `anthropic`,
/// `google`, `antigravity` and `github_app` carry bodies into errors that stay local.
/// `cursor`, `github_copilot`, `kimi` and `snowflake` substitute a constant and discard
/// the vendor's explanation -- omissions rather than decisions, left alone deliberately
/// because the safe fix is a bounded redacted detail on the operator-only path, and a
/// redactor for arbitrary provider bodies is how a token reaches a log.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response body bytes.
    ///
    /// *** THIS IS AN UNSCRUBBED COPY OF A FRESH TOKEN, AND IT IS THE FRONTIER OF WHAT
    /// `Secret` CAN REACH. *** A refresh response body IS the new access token and
    /// often a new refresh token, in the clear, in a `Vec<u8>` nothing zeroizes.
    ///
    /// The HTTP transport assembles reqwest's body chunks in a bounded `Vec` and
    /// moves it here. The adapter then decodes token fields from that buffer.
    /// Wrapping these later copies would not scrub reqwest's own buffers.
    /// Closing this properly means owning the HTTP buffer, which means not
    /// using reqwest — a real change with its own tradeoffs, not a wrapper.
    ///
    /// WHAT IS SCRUBBED TODAY, so the boundary is legible: the credential at rest, and
    /// every long-lived copy the vault itself owns (`OAuthCredential`, `VaultRecord`,
    /// `RefreshedTokens`). What is not: the transient wire buffers above, which live
    /// from the HTTP read until the enclosing scope ends.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// True if the body is an HTML page. A proxy, filter or CDN in front of a token
    /// endpoint sends such a page; the endpoint itself does not. Some of them put white
    /// space or a byte order mark before the page.
    pub(crate) fn is_html_page(&self) -> bool {
        let body = self.body.trim_ascii_start();
        let body = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body);
        body.trim_ascii_start().starts_with(b"<")
    }
}

/// Minimal `application/x-www-form-urlencoded` encoder for the form-POST refresh
/// adapters (Google, xAI). Percent-encodes everything outside the unreserved set,
/// so OAuth token/secret values (which contain `/`, `+`, `=`) are escaped safely.
pub(crate) fn form_urlencode(pairs: &[(&str, &str)]) -> String {
    fn encode(s: &str, out: &mut String) {
        use std::fmt::Write;
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char)
                }
                b' ' => out.push('+'),
                _ => {
                    let _ = write!(out, "%{b:02X}");
                }
            }
        }
    }
    let mut out = String::new();
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        encode(k, &mut out);
        out.push('=');
        encode(v, &mut out);
    }
    out
}

/// A bounded per-provider OAuth refresh adapter (see the module docs).
#[async_trait]
pub trait RefreshAdapter: Send + Sync {
    /// The adapter's stable name (matches `VaultRecord::refresh_adapter`).
    fn name(&self) -> &str;

    /// Whether this adapter can exchange refresh material for a fresh access token.
    fn can_refresh(&self) -> bool {
        true
    }

    /// Whether this credential supports an exchange with this adapter.
    /// Some providers issue both rotating and non-rotating access tokens.
    fn can_refresh_credential(&self, _credential: &OAuthCredential) -> bool {
        self.can_refresh()
    }

    /// How this login goes on when its token ends. See [`Renewal`].
    fn renewal(&self, credential: &OAuthCredential) -> Renewal {
        if self.can_refresh_credential(credential) {
            return Renewal::Renewable;
        }
        credential
            .expires_at_ms
            .map_or(Renewal::UntilReported(None), Renewal::SignInAgainAt)
    }

    /// Exchange the credential's refresh token for new tokens. ROTATES — never
    /// called during crash recovery.
    async fn refresh(
        &self,
        cred: &OAuthCredential,
        http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError>;

    /// Refresh with the vault id available for providers that bind identity to it.
    async fn refresh_for_record(
        &self,
        _record_id: &str,
        cred: &OAuthCredential,
        http: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        self.refresh(cred, http).await
    }

    /// Refresh using sealed record metadata and return any GitHub App identity observed.
    async fn refresh_for_record_with_metadata(
        &self,
        record_id: &str,
        cred: &OAuthCredential,
        _resource: Option<&str>,
        http: &dyn HttpTransport,
    ) -> Result<(RefreshedTokens, Option<github_app::GithubAppIdentity>), RefreshError> {
        let tokens = self.refresh_for_record(record_id, cred, http).await?;
        Ok((tokens, None))
    }

    /// Read-only validity probe used ONLY by recovery (never rotates). `None` (the
    /// default) means this provider exposes no non-mutating check, so a dangling
    /// intent resolves to `needs_reauth`.
    async fn non_mutating_check(
        &self,
        _cred: &OAuthCredential,
        _http: &dyn HttpTransport,
    ) -> Option<Result<ValidityOutcome, RefreshError>> {
        None
    }
}

#[cfg(test)]
mod renewal_tests {
    use super::*;
    use crate::record::VaultRecord;

    const END: i64 = 1_924_992_000_000;

    fn login(adapter: &str, refresh_token: &str, end: Option<i64>) -> VaultRecord {
        VaultRecord::new_oauth(
            "test",
            adapter,
            OAuthCredential {
                access_token: "access".to_owned().into(),
                refresh_token: refresh_token.to_owned().into(),
                expires_at_ms: end,
                token_url: String::new(),
                client_id: None,
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: vec![],
            },
            b"access".to_vec(),
        )
    }

    #[test]
    fn each_adapter_decides_how_its_logins_go_on() {
        use Renewal::{Renewable, SignInAgainAt, UntilReported};
        for (adapter, refresh_token, end, expected) in [
            // Devin's one token is stored as both; the second copy renews nothing.
            ("devin", "access", Some(END), SignInAgainAt(END)),
            ("digitalocean", "", Some(END), SignInAgainAt(END)),
            ("digitalocean", "", None, UntilReported(None)),
            ("mcp", "", Some(END), SignInAgainAt(END)),
            ("mcp", "", None, UntilReported(None)),
            ("mcp", "r", Some(END), Renewable),
            ("slack", "", None, UntilReported(None)),
            // A one-year Claude token is served until Anthropic refuses it.
            ("anthropic", "", Some(END), UntilReported(Some(END))),
            ("anthropic", "", None, Renewable),
            ("anthropic", "r", Some(END), Renewable),
            ("openai", "r", Some(END), Renewable),
            ("openai", "", Some(END), Renewable),
        ] {
            assert_eq!(
                record_renewal(&login(adapter, refresh_token, end)),
                Some(expected),
                "{adapter} {refresh_token:?} {end:?}"
            );
        }
    }

    #[test]
    fn backup_never_spends_an_uncertain_renewal_token() {
        for adapter in registered_refresh_adapters(Default::default()) {
            let name = adapter.name();
            let reusable = matches!(name, "github-copilot" | "meta" | "devin" | "digitalocean");
            assert_eq!(
                can_restore_sign_in(&login(name, "renewal", Some(END)), END - 1),
                reusable,
                "{name}"
            );
        }
        for (adapter, refresh, end, expected) in [
            ("unknown", "renewal", Some(END + 1), false),
            ("anthropic", "renewal", Some(END + 1), false),
            ("anthropic", "", None, false),
            ("anthropic", "", Some(END), true),
            ("github-copilot", "", Some(END + 1), false),
            ("meta", "", Some(END + 1), false),
            ("mcp", "", None, true),
            ("mcp", "", Some(END), false),
            ("mcp", "", Some(END + 1), true),
            ("mcp", "renewal", Some(END + 1), false),
            ("digitalocean", "", Some(END - 1), false),
            ("devin", "access", Some(END), false),
        ] {
            assert_eq!(
                can_restore_sign_in(&login(adapter, refresh, end), END),
                expected,
                "{adapter}"
            );
        }
    }

    #[test]
    fn a_record_that_is_no_sign_in_or_has_an_unknown_adapter_has_no_answer() {
        assert_eq!(record_renewal(&login("unknown", "r", Some(END))), None);
        let key = VaultRecord::new_static(
            crate::record::CredentialKind::ApiKey,
            "test",
            b"key".to_vec(),
            Some(END),
        );
        assert_eq!(record_renewal(&key), None);
        assert!(!can_restore_sign_in(&key, END));
    }
}

#[cfg(test)]
mod endpoint_pins {
    //! Every provider endpoint a refresh can reach, pinned against a LITERAL.
    //!
    //! Each adapter's own tests assert the endpoint by comparing the request's url to
    //! the same `TOKEN_URL` constant the fixture put on the credential, so both sides
    //! move together and the value is invisible. Measured: repointing Anthropic's
    //! `TOKEN_URL` at another host left all 238 core tests and all 8 e2e arms green.
    //!
    //! WHAT THAT COSTS IS NOT A FAILED TEST. A refresh posts a live refresh token in
    //! the request body, so a wrong host RECEIVES A WORKING CREDENTIAL. The symptom is
    //! then indistinguishable from a dead login: the exchange fails, the account reads
    //! as needing re-auth, and the operator's remedy -- log in again -- neither fixes
    //! it nor reveals the cause.
    //!
    //! These constants are the fallback for a record carrying no `token_url`, which is
    //! every credential taken through the import path (`import_*` stores an empty
    //! `token_url`), so the fallback is live rather than vestigial.
    //!
    //! A literal here looks redundant beside the constant it duplicates. That is the
    //! point: a relationship and a value are different claims, and only the value
    //! survives the constant changing. Editing an endpoint must mean editing this test
    //! too -- the deliberate step this exists to force.

    #[test]
    fn refresh_token_endpoints_are_the_expected_hosts() {
        assert_eq!(
            super::anthropic::TOKEN_URL,
            "https://platform.claude.com/v1/oauth/token"
        );
        assert_eq!(
            super::anthropic::LOGIN_TOKEN_URL,
            "https://api.anthropic.com/v1/oauth/token"
        );
        assert_eq!(
            super::google::TOKEN_URL,
            "https://oauth2.googleapis.com/token"
        );
        assert_eq!(
            super::antigravity::TOKEN_URL,
            "https://oauth2.googleapis.com/token"
        );
        assert_eq!(
            super::openai::TOKEN_URL,
            "https://auth.openai.com/oauth/token"
        );
        assert_eq!(super::xai::TOKEN_URL, "https://auth.x.ai/oauth2/token");
        assert_eq!(
            super::github_app::INSTALLATIONS_URL,
            "https://api.github.com/app/installations"
        );
        assert_eq!(
            super::github_app::ACCESS_TOKENS_URL_PREFIX,
            "https://api.github.com/app/installations/"
        );
        assert_eq!(
            super::xai::DEVICE_TOKEN_URL,
            "https://auth.x.ai/oauth2/token"
        );
    }
}

#[cfg(test)]
mod token_response_rules {
    use super::*;
    use fixture::FixtureTransport;

    fn credential() -> crate::oauth::OAuthCredential {
        crate::oauth::OAuthCredential {
            access_token: "old-access".to_string().into(),
            refresh_token: "old-refresh".to_string().into(),
            expires_at_ms: Some(0),
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        }
    }
    fn adapters() -> Vec<Box<dyn RefreshAdapter>> {
        vec![
            Box::new(anthropic::AnthropicAdapter::new()),
            Box::new(openai::OpenAiAdapter::new()),
            Box::new(xai::XaiAdapter::new()),
            Box::new(google::GoogleAdapter::with_client("c", "s")),
            Box::new(antigravity::AntigravityAdapter::with_client("c", "s")),
        ]
    }
    #[tokio::test]
    async fn refresh_lifetimes_saturate_and_negative_lifetimes_are_absent() {
        for adapter in adapters() {
            for (seconds, expected) in [(i64::MAX, Some(i64::MAX)), (-1, None)] {
                let body = serde_json::to_vec(&serde_json::json!({"access_token":"new", "refresh_token":"rotated", "expires_in": seconds})).unwrap();
                let tokens = adapter
                    .refresh(&credential(), &FixtureTransport::ok(200, body))
                    .await
                    .unwrap();
                assert_eq!(tokens.expires_at_ms, expected, "{}", adapter.name());
            }
        }
    }
    #[tokio::test]
    async fn refresh_without_lifetime_uses_new_access_jwt_expiry() {
        let jwt = format!(
            "e30.{}.sig",
            crate::encoding::base64url(br#"{"exp":2000000000}"#)
        );
        for adapter in [
            Box::new(openai::OpenAiAdapter::new()) as Box<dyn RefreshAdapter>,
            Box::new(xai::XaiAdapter::new()),
        ] {
            let body = serde_json::to_vec(&serde_json::json!({"access_token":jwt})).unwrap();
            let tokens = adapter
                .refresh(&credential(), &FixtureTransport::ok(200, body))
                .await
                .unwrap();
            assert_eq!(
                tokens.expires_at_ms,
                Some(2_000_000_000_000),
                "{}",
                adapter.name()
            );
        }
    }
    #[tokio::test]
    async fn google_refresh_preserves_rotation_and_falls_back_when_absent() {
        let adapter = google::GoogleAdapter::with_client("c", "s");
        for rotated in [Some("new-refresh"), None] {
            let body = serde_json::to_vec(&serde_json::json!({"access_token":"new", "expires_in":60, "refresh_token":rotated})).unwrap();
            let tokens = adapter
                .refresh(&credential(), &FixtureTransport::ok(200, body))
                .await
                .unwrap();
            assert_eq!(
                tokens.refresh_token.expose(),
                rotated.unwrap_or("old-refresh")
            );
        }
    }
    #[test]
    fn only_a_body_that_starts_with_a_tag_is_an_html_page() {
        let is_page = |body: &[u8]| {
            HttpResponse {
                status: 401,
                body: body.to_vec(),
            }
            .is_html_page()
        };
        for page in [
            b"<html>".as_slice(),
            b" \r\n\t<!DOCTYPE html>",
            b"\xEF\xBB\xBF<html>",
            b"\n\xEF\xBB\xBF\n<html>",
        ] {
            assert!(is_page(page), "{page:?}");
        }
        for answer in [
            b"".as_slice(),
            b" \n",
            b"\xEF\xBB\xBF",
            b"rejected",
            b"token <expired>",
            br#"{"error":"invalid_grant"}"#,
            b"\xEF\xBB\xBF{\"error\":\"<html>\"}",
        ] {
            assert!(!is_page(answer), "{answer:?}");
        }
    }
    #[tokio::test]
    async fn an_html_page_never_declares_a_login_dead() {
        let credential = crate::oauth::OAuthCredential {
            // Meta stores its session as JSON; the other adapters treat this as opaque.
            refresh_token: r#"{"identity_token":"old-refresh"}"#.to_string().into(),
            token_url: "https://provider.example/token".into(),
            ..credential()
        };
        let mut asked = std::collections::BTreeSet::new();
        let mut wrong = Vec::new();
        for adapter in registered_refresh_adapters(std::path::PathBuf::from("unused")) {
            for status in [400u16, 401, 402, 403] {
                let page = || {
                    Ok(HttpResponse {
                        status,
                        body: b"\xEF\xBB\xBF\r\n <!DOCTYPE html><html><body>Sign in</body></html>"
                            .to_vec(),
                    })
                };
                let http = FixtureTransport::new(vec![page(), page(), page()]);
                let result = adapter.refresh(&credential, &http).await;
                // An adapter that refuses this credential before it asks is not under test.
                if http.requests().is_empty() {
                    continue;
                }
                asked.insert(adapter.name().to_string());
                if !matches!(result, Err(RefreshError::Status(got, _)) if got == status) {
                    wrong.push(format!("{} {status}: {result:?}", adapter.name()));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        for name in [
            "anthropic",
            "cursor",
            "openai",
            "snowflake",
            "xai",
            "github-copilot",
            "meta",
        ] {
            assert!(asked.contains(name), "{name} sent no request: {asked:?}");
        }
    }
    #[tokio::test]
    async fn google_client_refusals_require_operator_repair() {
        for adapter in [
            Box::new(google::GoogleAdapter::with_client("c", "s")) as Box<dyn RefreshAdapter>,
            Box::new(antigravity::AntigravityAdapter::with_client("c", "s")),
        ] {
            for (status, error) in [(401, "invalid_client"), (400, "unauthorized_client")] {
                let body = serde_json::to_vec(&serde_json::json!({"error":error})).unwrap();
                assert!(
                    matches!(
                        adapter
                            .refresh(&credential(), &FixtureTransport::ok(status, body))
                            .await,
                        Err(RefreshError::InvalidGrant(_))
                    ),
                    "{}",
                    adapter.name()
                );
            }
        }
    }
    #[tokio::test]
    async fn empty_refresh_rotation_preserves_the_old_grant() {
        for adapter in [
            Box::new(anthropic::AnthropicAdapter::new()) as Box<dyn RefreshAdapter>,
            Box::new(openai::OpenAiAdapter::new()),
            Box::new(google::GoogleAdapter::with_client("c", "s")),
        ] {
            let cred = credential();
            for body in [
                r#"{"access_token":"new","expires_in":60,"refresh_token":""}"#,
                r#"{"access_token":"new","expires_in":60}"#,
            ] {
                let result = adapter
                    .refresh(&cred, &FixtureTransport::ok(200, body))
                    .await
                    .unwrap();
                assert!(
                    result.refresh_token == cred.refresh_token,
                    "{}",
                    adapter.name()
                );
                assert!(result.access_token.expose() == "new", "{}", adapter.name());
            }
        }
    }

    #[tokio::test]
    async fn openai_unauthorized_and_invalid_grant_require_sign_in() {
        for (status, body) in [
            (401, r#"{"error":{"message":"unauthorized"}}"#),
            (400, r#"{"error":"invalid_grant"}"#),
            (400, r#"{"error":{"code":"invalid_grant"}}"#),
        ] {
            assert!(
                matches!(
                    openai::OpenAiAdapter::new()
                        .refresh(&credential(), &FixtureTransport::ok(status, body))
                        .await,
                    Err(RefreshError::InvalidGrant(_))
                ),
                "status {status}, fixture {body}"
            );
        }
    }

    #[tokio::test]
    async fn openai_dead_refresh_codes_accept_three_envelope_shapes() {
        for code in [
            "refresh_token_expired",
            "refresh_token_reused",
            "refresh_token_invalidated",
        ] {
            for body in [
                serde_json::json!({"error":{"code":code}}),
                serde_json::json!({"error":code}),
                serde_json::json!({"code":code}),
            ] {
                let http = FixtureTransport::ok(400, serde_json::to_vec(&body).unwrap());
                assert!(matches!(
                    openai::OpenAiAdapter::new()
                        .refresh(&credential(), &http)
                        .await,
                    Err(RefreshError::InvalidGrant(_))
                ));
            }
        }
    }
}
