#![forbid(unsafe_code)]

//! Claustrum credential consumer for subc-supervised modules.
//!
//! With Settings protection, use `ClaustrumCredentialResolver::with_consumer`
//! and the module's registered SDK consumer. `new` requires a launch nonce,
//! which the service does not issue to a module registered through its channel.
//!
//! Disable default features to reuse the decoders and watch tracker
//! without the socket transport or SDK dependency.
//!
//! ```
//! use cortexkit_claustrum_client::{decode_credential_reply, WatchAction, WatchNotice, WatchTracker};
//!
//! let credential = decode_credential_reply(serde_json::json!({
//!     "result": {"payload": [101, 120, 97, 109, 112, 108, 101], "record_version": 1}
//! })).unwrap();
//! assert_eq!(credential.expose(), b"example");
//! let notice = WatchNotice::decode(
//!     br#"{"kind":"changed","epoch":"launch","seq":1,"view":"v1","keys":"k1"}"#,
//! ).unwrap();
//! let mut tracker = WatchTracker::default();
//! assert_eq!(tracker.notice(&notice), WatchAction::Reread { inventory: true, keys: true });
//! ```

use std::collections::BTreeMap;
#[cfg(all(test, feature = "transport"))]
use std::collections::VecDeque;
use std::future::Future;
#[cfg(any(feature = "transport", test))]
use std::path::Path;
#[cfg(feature = "transport")]
use std::path::PathBuf;
use std::pin::Pin;
#[cfg(all(test, feature = "transport"))]
use std::sync::Mutex;
#[cfg(feature = "transport")]
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
#[cfg(feature = "transport")]
use std::time::Duration;

use base64::Engine;
#[cfg(any(feature = "transport", test))]
use serde_json::json;
use serde_json::Value;
use sha2::{Digest, Sha256};
use subc_protocol::{ErrorBody, Flags};
#[cfg(feature = "transport")]
use subc_protocol::{Frame, FrameType, Priority};
#[cfg(feature = "transport")]
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame, AuthError};
#[cfg(feature = "transport")]
use tokio::net::TcpStream;
#[cfg(feature = "transport")]
use tokio::sync::Mutex as AsyncMutex;
#[cfg(feature = "transport")]
use tokio::time::Instant;

#[cfg(feature = "consumer")]
mod consumer;
mod fleet_epoch;
mod installation_token;
mod module_secret;
mod policy_token;
mod push_keys;
#[cfg(any(feature = "transport", test))]
mod sensitive_wire;
#[cfg(feature = "transport")]
mod transport;
mod watch;
pub use fleet_epoch::{
    decode_fleet_epoch_open_batch_reply, decode_fleet_epoch_open_reply,
    decode_fleet_epoch_seal_batch_reply, decode_fleet_epoch_seal_reply, FleetEpochOpenRequest,
    FleetEpochOpenResult, FleetEpochSeal, FleetEpochSealRequest,
};
pub use installation_token::{decode_installation_token_reply, InstallationToken};
pub use module_secret::{
    ModuleSecret, ModuleSecretError, ModuleSecretState, ModuleSecretSummary, ModuleSecretWritten,
    Secret,
};
pub use policy_token::{decode_policy_token_reply, PolicyToken, PolicyTokenRequest};
pub use push_keys::{
    decode_push_sender_key_next_reply, decode_push_sender_key_retire_reply,
    decode_push_sender_keys_reply, NextPushSenderKey, PushSenderKey, SealPhone,
    SenderKeyRetirement,
};
#[cfg(feature = "transport")]
pub use watch::ScopedWatch;
pub use watch::{
    decode_watch_refusal, ScopedWatchKind, ScopedWatchNotice, ScopedWatchOutcome, WatchAction,
    WatchNotice, WatchTracker,
};

#[cfg(feature = "transport")]
const CREDENTIAL_MODULE_ID: &str = "claustrum";
#[cfg(any(feature = "transport", test))]
const CREDENTIAL_GET_OP: &str = "credential.get";
#[cfg(any(feature = "transport", test))]
const CREDENTIAL_GET_SCOPED_OP: &str = "credential.get_scoped";
#[cfg(any(feature = "transport", test))]
const CREDENTIAL_REPORT_AUTH_FAILURE_OP: &str = "credential.report_auth_failure";
#[cfg(feature = "transport")]
const CREDENTIAL_REPORT_CONDITION_OP: &str = "credential.report_condition";
#[cfg(feature = "transport")]
const CREDENTIAL_CLEAR_CONDITION_OP: &str = "credential.clear_condition";
#[cfg(any(feature = "transport", test))]
const CREDENTIAL_STATUS_OP: &str = "credential.status";
#[cfg(any(feature = "transport", test))]
const CREDENTIAL_SIGN_OP: &str = "credential.sign";
#[cfg(any(feature = "transport", test))]
const CREDENTIAL_PUBLIC_KEY_OP: &str = "credential.public_key";
#[cfg(any(feature = "transport", test))]
const CREDENTIAL_SEAL_OP: &str = "credential.seal";
#[cfg(any(feature = "transport", test))]
const CREDENTIAL_LIST_SCOPED_OP: &str = "credential.list_scoped";
#[cfg(feature = "transport")]
const ACCOUNT_IDENTITY_OP: &str = "account.identity";
#[cfg(feature = "transport")]
const CREDENTIAL_READ_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(feature = "transport")]
const CREDENTIAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// A peer daemon restart can leave this daemon holding an outdated routing
/// generation. The peer silently discards requests from that generation instead
/// of returning an error, so the request looks the same as a dead peer; this
/// deadline detects both cases and lets this daemon recover without restarting.
#[cfg(feature = "transport")]
const CREDENTIAL_CALL_DEADLINE: Duration = Duration::from_secs(10);
#[cfg(feature = "transport")]
const DEFAULT_TRANSIENT_RETRIES: usize = 2;

const MAX_SCOPED_CONDITION_SINCE_MS: u64 = (1 << 53) - 1;

pub type CredentialResolverFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialErrorClass {
    AuthRequired,
    CredentialAbsent,
    Unauthorized,
    Permanent,
    Transient,
    ContextOverflow,
    InvalidResponse,
    Transport,
    Unavailable,
    Unclassified,
}

impl CredentialErrorClass {
    pub fn classifier_code(self) -> &'static str {
        match self {
            Self::AuthRequired => "credential_auth_required",
            Self::CredentialAbsent => "credential_absent",
            Self::Unauthorized => "unauthorized",
            Self::Permanent => "credential_permanent",
            Self::Transient => "credential_transient",
            Self::ContextOverflow => "credential_context_overflow",
            Self::InvalidResponse => "credential_invalid_response",
            Self::Transport => "credential_transport",
            Self::Unavailable => "credential_resolver_unavailable",
            Self::Unclassified => "credential_unclassified",
        }
    }
}

/// A refusal by the vault that a caller answers in its own way, not by its class.
/// See [`CredentialResolverError::refusal`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultRefusal {
    /// `push_secret_unknown`: the vault can't derive the phone's secret that a seal named.
    /// Forget that `psk_id` and seal this alert without [`SealRequest::phone`].
    PushSecretUnknown,
    /// `push_key_in_use`: the newest key for phone alerts can't be retired. Nothing changed.
    PushKeyInUse,
}

impl VaultRefusal {
    fn from_code(code: &str) -> Option<Self> {
        match code {
            "push_secret_unknown" => Some(Self::PushSecretUnknown),
            "push_key_in_use" => Some(Self::PushKeyInUse),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialResolverError {
    pub class: CredentialErrorClass,
    code: String,
    refusal: Option<VaultRefusal>,
    safe_message: String,
    retry_after_ms: Option<u64>,
    reason: Option<String>,
    missing: Option<Vec<String>>,
    established_route_dead: bool,
    sdk_route_credit_exhausted: bool,
    /// The class as the vault sent it. `class` can differ: every caller treats a missing
    /// credential and a missing sign-in as final. A watch follows the vault's own word.
    wire_class: Option<CredentialErrorClass>,
}

impl CredentialResolverError {
    pub fn new(class: CredentialErrorClass, safe_message: impl Into<String>) -> Self {
        let code = class.classifier_code();
        Self {
            class,
            code: code.to_owned(),
            refusal: None,
            safe_message: safe_message.into(),
            retry_after_ms: None,
            reason: None,
            missing: None,
            established_route_dead: false,
            sdk_route_credit_exhausted: false,
            wire_class: None,
        }
    }

    pub fn unavailable() -> Self {
        Self::new(
            CredentialErrorClass::Unavailable,
            "campaign credential resolver is unavailable",
        )
    }

    pub fn transport(message: impl Into<String>) -> Self {
        Self::new(CredentialErrorClass::Transport, message)
    }

    fn unclassified(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            class: CredentialErrorClass::Unclassified,
            code: code.into(),
            refusal: None,
            safe_message: message.into(),
            retry_after_ms: None,
            reason: None,
            missing: None,
            established_route_dead: false,
            sdk_route_credit_exhausted: false,
            wire_class: None,
        }
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    /// Which of the [`VaultRefusal`]s this error is, so that a caller needn't compare text.
    ///
    /// Set only when the vault itself answered with that refusal, with class `permanent`.
    /// An error frame with the same code, or another class, gives `None`.
    pub fn refusal(&self) -> Option<VaultRefusal> {
        self.refusal
    }

    /// Milliseconds to wait before retrying, when the vault supplied a backoff hint.
    ///
    /// Only `credential.installation_token` refusals carry this member today; every
    /// other error reports `None`. A missing, negative or non-integer member is
    /// also `None`, never a decode failure.
    pub fn retry_after_ms(&self) -> Option<u64> {
        self.retry_after_ms
    }

    /// The optional `reason` string of a `result.error` refusal, passed on verbatim.
    /// `credential.policy_token` sends it on `policy_token_scope_unavailable` after a
    /// GitHub 422; an unknown `reason` value is kept rather than treated as malformed.
    /// Also `None` when `reason` is absent or is not a string.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// The optional `missing` list of a `result.error` refusal: requested permissions
    /// as `<permission>:<level>` strings. `credential.policy_token` sends it only with
    /// `reason == "permission_not_granted"`. Also `None` when `missing` is absent or
    /// is not an array of strings.
    pub fn missing(&self) -> Option<&[String]> {
        self.missing.as_deref()
    }

    pub fn retryable(&self) -> bool {
        matches!(
            self.class,
            CredentialErrorClass::Transient | CredentialErrorClass::Transport
        )
    }

    pub fn is_transport(&self) -> bool {
        matches!(
            self.class,
            CredentialErrorClass::Transport | CredentialErrorClass::Unavailable
        )
    }
}

impl std::fmt::Display for CredentialResolverError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code(), self.safe_message)
    }
}

impl std::error::Error for CredentialResolverError {}

pub struct ResolvedCredential {
    payload: Vec<u8>,
    pub record_version: String,
    pub expires_at_ms: Option<i64>,
    /// Provider account identifier returned by the vault, when known.
    pub account_id: Option<String>,
    /// Per-person ChatGPT identity returned by the vault, when established.
    pub person_id: Option<String>,
    /// Google Cloud Code project discovered for an Antigravity login, when known.
    pub project_id: Option<String>,
    /// Provider account email returned by the vault, when captured.
    pub email: Option<String>,
    /// Provider organization name returned by the vault, when captured (OAuth logins
    /// that report one; static API keys carry none).
    pub org_name: Option<String>,
    /// Read-time provider metadata, absent on older vaults and non-provider records.
    pub auth: Option<AuthDescriptor>,
    pub hosts: Option<Vec<String>>,
    pub invalid_key: Option<InvalidKeyEvidence>,
    /// API root for a gateway credential; absent for ordinary provider keys.
    pub base_url: Option<String>,
    /// Fixed non-secret request headers, including an empty map on gateways without any.
    pub headers: Option<BTreeMap<String, String>>,
}

/// How a provider accepts a key in a request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthDescriptor {
    pub header: String,
    pub scheme: AuthScheme,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthScheme {
    Bearer,
    Raw,
    /// Prefix the key with `Key `.
    Key,
    /// Prefix the stored value with `Token `.
    Token,
    /// Prefix the already encoded stored value with `Basic `.
    Basic,
    /// Unsupported wire scheme, retained for inspection. Do not construct a header from it.
    Other(String),
}

/// An observation of a rejected key, not a rule evaluated by the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidKeyEvidence {
    pub status: u16,
    pub error_code: Option<String>,
    pub error_code_field: Option<String>,
}

/// Plaintext readiness metadata for a scoped credential. This never contains or
/// mints credential material, so callers can poll repair progress safely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialStatus {
    pub ready: bool,
    pub record_version: Option<String>,
    pub stale_pending: bool,
    pub last_error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSignature {
    pub signature_hex: String,
    pub key_id: String,
}

/// The kind of key a `credential.public_key` reply carries.
///
/// One vault operation serves the public half of both vault-held key kinds, so the
/// algorithm is a closed type rather than a string: a caller that expects a signing
/// verifier must match `Ed25519` and cannot mistake an X25519 encryption key for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublicKeyAlgorithm {
    /// An Ed25519 signing key's public half, which verifies `credential.sign` output.
    Ed25519,
    /// An X25519 KEM key's public half, which HPKE senders and recipients use with
    /// `credential.seal` and `credential.open`.
    X25519,
}

impl PublicKeyAlgorithm {
    /// The `algorithm` string the vault sends for this kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::X25519 => "x25519",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialPublicKey {
    pub public_key_hex: String,
    pub key_id: String,
    pub algorithm: PublicKeyAlgorithm,
}

/// One `credential.seal` request: seal `plaintext` to `recipient_public_key` in RFC 9180
/// Auth mode, or AuthPSK mode with `phone`, with the vault-held KEM key `credential_id` as
/// the sender. The caller's
/// route principal must hold an exact `seal` grant for that key.
///
/// No `Debug`: the plaintext is the message being protected.
#[derive(Clone, Copy)]
pub struct SealRequest<'a> {
    pub credential_id: &'a str,
    /// The recipient's X25519 public key.
    pub recipient_public_key: &'a [u8; 32],
    /// HPKE `info`, at most 1 KiB.
    pub info: &'a [u8],
    /// Associated data, at most 1 KiB.
    pub aad: &'a [u8],
    /// At most 64 KiB, or 2 KiB with `phone`.
    pub plaintext: &'a [u8],
    /// Seals a phone alert with the phone's secret as well, in AuthPSK mode. Only a key for
    /// phone alerts takes it, with the `info` and `aad` that such an alert has. If the vault
    /// can't derive the secret, the error's [`CredentialResolverError::refusal`] is
    /// [`VaultRefusal::PushSecretUnknown`]. `None` sends no such member, so a vault without
    /// `push-psk/v1` gets the request it knows.
    pub phone: Option<SealPhone<'a>>,
}

/// A `credential.seal` result. The recipient opens `ciphertext` with `enc`, the same
/// `info` and `aad`, and the public half of the key `key_id` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSeal {
    /// The 32-byte encapsulated ephemeral key.
    pub enc: Vec<u8>,
    /// ChaCha20-Poly1305 output: the plaintext's length plus a 16-byte tag.
    pub ciphertext: Vec<u8>,
    /// The sealing key's id, as `credential.public_key` reports it.
    pub key_id: String,
}

/// The metadata `credential.list_scoped` returns for the caller's own grants.
/// It carries identity and protocol only, never secret material.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopedCredentialListing {
    pub credentials: Vec<ListedCredential>,
    /// Row-local decode failures; usable rows in the same reply remain available.
    pub undecodable_credentials: Vec<String>,
    pub grant_tuples: Vec<ListedGrant>,
    /// Tuple-local decode failures; malformed tuples never become usable grants.
    pub undecodable_grants: Vec<String>,
    /// Digest over the listed rows and grants. It moves when grants or listed
    /// metadata (including conditions) change, but not when a token is refreshed.
    pub view: String,
}

/// One vault row as `credential.list_scoped` describes it. The vault fills in
/// `account_id`, `refresh_adapter`, the plan tier and the condition only for rows
/// the caller may list or read. Learned `org_id` and the token end date have the
/// same visibility, and so does the sign-in time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListedCredential {
    /// Catalog service key, distinct from routing provider ids.
    pub provider: Option<String>,
    /// Read-time join key for Fusiform's provider card, not a stored routing id.
    pub fusiform_provider_id: Option<String>,
    pub hosts: Option<Vec<String>>,
    /// Exact audience URL for a remote MCP login.
    pub resource: Option<String>,
    /// Granted scopes for Google Workspace, Slack and MCP sign-ins. Omitted when the vault
    /// does not know them, by other providers and by older vaults.
    pub scopes: Option<Vec<String>>,
    pub incarnation: Option<String>,
    pub plan_tier_observed_at_ms: Option<i64>,
    /// Operator-supplied effective start; fall back to the observation time if absent.
    pub plan_tier_since_ms: Option<u64>,
    /// End of a local login that the vault can't renew, in Unix milliseconds, when known and
    /// visible: a one-year Claude token, a Devin or DigitalOcean login, or an MCP login
    /// without a refresh token. After it, only a Claude token may still be served.
    pub token_ends_at_ms: Option<i64>,
    /// When a person's sign-in was last saved on the vault's computer, in Unix
    /// milliseconds. A token renewal keeps it, so a changed value means that the person
    /// signed in again. `None` when unknown, which includes copies, keys and older vaults.
    pub signed_in_at_ms: Option<i64>,
    /// `Some(true)` when another computer holds the login. This vault must reach that
    /// computer to fetch a token. Prefer a local login for the same account if one is
    /// available. `None` on every other row and on all rows from older vaults.
    pub shared_copy: Option<bool>,
    /// The vault credential ID, returned verbatim (for example `oauth:anthropic:team`).
    pub id: String,
    /// Opaque reference to the current shared item, when known. Not an account or value ID.
    pub same_key: Option<String>,
    pub categories: Vec<String>,
    pub credential_type: String,
    /// Model vendors, not Fusiform provider IDs. Never use these for reachability.
    pub serves: Vec<String>,
    /// Stored routing ids, defaulted from the catalog at creation or operator-assigned.
    /// Missing on older vaults; empty when the credential is unmapped.
    pub provider_ids: Vec<String>,
    pub auth_method: Option<String>,
    pub refresh_adapter: Option<String>,
    pub state: String,
    pub record_version: u64,
    pub operations: Vec<String>,
    pub account_id: Option<String>,
    pub email: Option<String>,
    pub org_name: Option<String>,
    /// Provider organization of this API key; independent of `account_id`.
    pub org_id: Option<String>,
    /// Per-person ChatGPT identity; `None` means unknown, never "same person".
    pub person_id: Option<String>,
    /// The subscription plan to price this account by (for example `max_20x` or
    /// `pro_200`). `None` means unknown: an API key, a provider that reports no plan,
    /// or a vault older than plan tiers.
    pub plan_tier: Option<String>,
    /// Where `plan_tier` came from: `operator` (set with `ck auth set-plan`, which wins)
    /// or `detected` (read from the provider). Present only alongside `plan_tier`.
    pub plan_tier_source: Option<String>,
    pub charge_basis: ChargeBasis,
    pub charge_basis_source: ChargeBasisSource,
    /// The monthly free allowance of a key that is billed per use, when a person set one.
    /// `None` otherwise, and from older vaults.
    pub charge_allowance: Option<ChargeAllowance>,
    pub condition: Option<ListedCredentialCondition>,
    pub github_app: Option<ListedGitHubApp>,
}

/// What a key may use for free each month, exactly as a person entered it. The vault only
/// keeps the setting: it doesn't count use or apply the credit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChargeAllowance {
    /// A decimal number, kept as text so that nothing rounds it.
    pub amount: String,
    /// What `amount` counts, for example `request`. Newer vaults may send names that this
    /// client does not know.
    pub unit: String,
}

/// How use of the sign-in is billed. An absent or unfamiliar value is `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChargeBasis {
    MeteredApi,
    SubscriptionIncluded,
    #[default]
    Unknown,
}

/// The rule that supplied the billing basis, if the vault reports a known source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChargeBasisSource {
    Override,
    Plan,
    Method,
    #[default]
    Unknown,
}

/// GitHub App identity recorded by the vault for a listed credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedGitHubApp {
    /// Decimal App ID kept as a string so it can be used without precision loss.
    pub app_id: String,
    pub slug: String,
    /// Present with `created_at_ms` and `agent` when the vault attests the App's owner:
    /// it created the App, or recorded the owner from the signed permission policy.
    pub created_by: Option<String>,
    pub created_at_ms: Option<u64>,
    pub agent: Option<String>,
}

/// A login condition visible in a scoped listing, without the action link or reporter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedCredentialCondition {
    /// Open-ended reason code; newer vaults can report reasons this client does not know.
    pub reason: String,
    /// When this reason was first set, as Unix epoch milliseconds.
    pub since_ms: u64,
}

/// One grant the caller holds: which selector it names and which operation it allows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedGrant {
    pub selector_kind: String,
    pub selector: String,
    pub operation: String,
}

impl ResolvedCredential {
    pub fn new(payload: Vec<u8>, record_version: String, expires_at_ms: Option<i64>) -> Self {
        Self::new_with_identity(payload, record_version, expires_at_ms, None, None, None)
    }

    fn new_with_identity(
        payload: Vec<u8>,
        record_version: String,
        expires_at_ms: Option<i64>,
        account_id: Option<String>,
        email: Option<String>,
        org_name: Option<String>,
    ) -> Self {
        Self {
            payload,
            record_version,
            expires_at_ms,
            account_id,
            person_id: None,
            project_id: None,
            email,
            org_name,
            auth: None,
            hosts: None,
            invalid_key: None,
            base_url: None,
            headers: None,
        }
    }

    pub fn expose(&self) -> &[u8] {
        &self.payload
    }
}

impl std::fmt::Debug for ResolvedCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResolvedCredential")
            .field("payload", &"[REDACTED]")
            .field("record_version", &self.record_version)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("account_id", &self.account_id)
            .field("project_id", &self.project_id)
            .field("email", &self.email)
            .field("org_name", &self.org_name)
            .field("auth", &self.auth)
            .field("hosts", &self.hosts)
            .field("invalid_key", &self.invalid_key)
            .field("base_url", &self.base_url)
            // Gateway header values are meant to be non-secret, but an operator can still
            // paste a token into one, so a log line made from this shows names only.
            .field(
                "headers",
                &self
                    .headers
                    .as_ref()
                    .map(|headers| headers.keys().collect::<Vec<_>>()),
            )
            .finish()
    }
}

impl Drop for ResolvedCredential {
    fn drop(&mut self) {
        self.payload.fill(0);
    }
}

pub trait CredentialResolver: Send + Sync {
    /// Reads the local machine's enrolled CortexKit account as a canonical ULID.
    /// Requires an `account_identity` grant; it does not mint a token.
    fn account_identity(
        &self,
    ) -> CredentialResolverFuture<'_, Result<String, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    /// `raw_handle` is the capability stored only in module configuration. Callers
    /// must use the config's public credential name in reports and diagnostics.
    fn resolve<'a>(
        &'a self,
        raw_handle: &'a str,
        min_ttl_ms: Option<u64>,
        force_refresh: bool,
    ) -> CredentialResolverFuture<'a, Result<ResolvedCredential, CredentialResolverError>>;

    /// Reads a credential by its vault ID under the route's reserved principal.
    /// Unlike `resolve`, this never accepts a raw capability handle.
    fn get_scoped<'a>(
        &'a self,
        credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<ResolvedCredential, CredentialResolverError>>;

    /// Reads a scoped credential only when the served token has at least this much
    /// remaining lifetime. Implementations that cannot enforce the bound fail closed.
    fn get_scoped_with_min_ttl<'a>(
        &'a self,
        _credential_id: &'a str,
        _min_ttl_ms: u64,
    ) -> CredentialResolverFuture<'a, Result<ResolvedCredential, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    /// Reports a provider auth failure for the credential ID and served version.
    /// The vault accepts only provider status 401 or 403; any other status is
    /// rejected locally before a request is sent.
    /// `accepted` means the vault accepted the report, not that it changed state: a
    /// stale `record_version` is accepted and ignored. Read again after reporting; if
    /// the version has not moved, stop rather than retrying in a loop. For a static
    /// API key, a 401 means the key is dead.
    fn report_auth_failure<'a>(
        &'a self,
        _credential_id: &'a str,
        _record_version: u64,
        _provider_status: u16,
    ) -> CredentialResolverFuture<'a, Result<bool, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    /// Reports a lasting provider condition on the credential and served version.
    /// The vault decides whether to admit the reason, status and link. `true` means
    /// it accepted the report, not necessarily that it changed the condition.
    /// The client does not retry: a lost reply does not tell us whether the vault committed.
    fn report_condition<'a>(
        &'a self,
        _credential_id: &'a str,
        _record_version: u64,
        _reason: &'a str,
        _provider_status: u16,
        _action_url: Option<&'a str>,
        _enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<bool, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    /// Reports that the served version worked. `true` means the vault removed a
    /// condition; `false` means there was none to clear or the version did not match.
    /// The client does not retry: a replay could erase a condition reported after the clear.
    fn clear_condition<'a>(
        &'a self,
        _credential_id: &'a str,
        _record_version: u64,
        _enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<bool, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    /// Returns status for a vault ID under the reserved principal without minting.
    fn status_scoped<'a>(
        &'a self,
        _credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<CredentialStatus, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn sign<'a>(
        &'a self,
        _credential_id: &'a str,
        _payload: &'a [u8],
    ) -> CredentialResolverFuture<'a, Result<CredentialSignature, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn public_key<'a>(
        &'a self,
        _credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<CredentialPublicKey, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    /// Seals one message under a vault-held KEM key (`credential.seal`). Makes exactly
    /// one attempt, even on a retryable error: every seal is a fresh ciphertext with its
    /// own audit row, so retrying is the caller's decision (its own backoff, its own
    /// record of what was sent), never something the client does silently.
    fn seal<'a>(
        &'a self,
        _request: SealRequest<'a>,
    ) -> CredentialResolverFuture<'a, Result<CredentialSeal, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    /// Lists the active keys for phone alerts, newest first (`push.sender_keys_read`).
    fn push_sender_keys(
        &self,
    ) -> CredentialResolverFuture<'_, Result<Vec<PushSenderKey>, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    /// Returns the next key for phone alerts, making it if needed
    /// (`push.sender_key_next`). While an older key exists, the newest one is the next one.
    ///
    /// Makes exactly one attempt. If the answer is lost, call
    /// [`Self::push_sender_keys`] first, and call this again only if the new key isn't in
    /// the list. A repeated call is harmless while an older key exists, but if the lost
    /// answer was about the computer's first key, it makes a second one.
    fn push_sender_key_next(
        &self,
    ) -> CredentialResolverFuture<'_, Result<NextPushSenderKey, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    /// Removes an old key for phone alerts with every grant for it
    /// (`push.sender_key_retire`). The newest key is refused, with
    /// [`VaultRefusal::PushKeyInUse`]. Makes exactly one attempt: a repeated call after a
    /// lost answer is harmless, but then answers [`SenderKeyRetirement::Absent`].
    fn push_sender_key_retire<'a>(
        &'a self,
        _credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<SenderKeyRetirement, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    /// Opens a dedicated scoped watch. The caller owns reconnection and re-reading.
    #[cfg(feature = "transport")]
    fn watch_scoped<'a>(
        &'a self,
        _enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<ScopedWatch, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    /// Lists the vault rows covered by this principal's own grants, metadata only.
    fn list_scoped(
        &self,
    ) -> CredentialResolverFuture<'_, Result<ScopedCredentialListing, CredentialResolverError>>
    {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }
}

/// Fail-closed resolver used when no live claustrum route is available.
#[derive(Debug, Default)]
pub struct UnavailableCredentialResolver;

impl CredentialResolver for UnavailableCredentialResolver {
    fn resolve<'a>(
        &'a self,
        _raw_handle: &'a str,
        _min_ttl_ms: Option<u64>,
        _force_refresh: bool,
    ) -> CredentialResolverFuture<'a, Result<ResolvedCredential, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn get_scoped<'a>(
        &'a self,
        _credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<ResolvedCredential, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }
}

#[doc(hidden)]
pub trait CredentialGetTarget: Send + Sync {
    fn account_identity(
        &self,
    ) -> CredentialResolverFuture<'_, Result<Value, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn credential_get<'a>(
        &'a self,
        raw_handle: &'a str,
        min_ttl_ms: Option<u64>,
        force_refresh: bool,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>>;

    fn credential_get_scoped<'a>(
        &'a self,
        _credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async {
            Err(CredentialResolverError::new(
                CredentialErrorClass::Permanent,
                "credential scoped reads are unavailable",
            ))
        })
    }

    fn credential_get_scoped_with_min_ttl<'a>(
        &'a self,
        _credential_id: &'a str,
        _min_ttl_ms: u64,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async {
            Err(CredentialResolverError::new(
                CredentialErrorClass::Unavailable,
                "credential scoped reads with a minimum TTL are unavailable",
            ))
        })
    }

    fn credential_report_auth_failure<'a>(
        &'a self,
        _credential_id: &'a str,
        _record_version: u64,
        _provider_status: u16,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async {
            Err(CredentialResolverError::new(
                CredentialErrorClass::Unavailable,
                "credential auth-failure reports are unavailable",
            ))
        })
    }

    fn credential_report_condition<'a>(
        &'a self,
        _credential_id: &'a str,
        _record_version: u64,
        _reason: &'a str,
        _provider_status: u16,
        _action_url: Option<&'a str>,
        _enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn credential_clear_condition<'a>(
        &'a self,
        _credential_id: &'a str,
        _record_version: u64,
        _enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn credential_status<'a>(
        &'a self,
        _credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async {
            Err(CredentialResolverError::new(
                CredentialErrorClass::Permanent,
                "credential status reads are unavailable",
            ))
        })
    }

    fn credential_sign<'a>(
        &'a self,
        _credential_id: &'a str,
        _payload: &'a [u8],
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async {
            Err(CredentialResolverError::new(
                CredentialErrorClass::Permanent,
                "credential signing is unavailable",
            ))
        })
    }

    fn credential_public_key<'a>(
        &'a self,
        _credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async {
            Err(CredentialResolverError::new(
                CredentialErrorClass::Permanent,
                "credential public-key reads are unavailable",
            ))
        })
    }

    fn credential_seal<'a>(
        &'a self,
        _request: SealRequest<'a>,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async {
            Err(CredentialResolverError::new(
                CredentialErrorClass::Permanent,
                "credential sealing is unavailable",
            ))
        })
    }

    fn push_sender_keys(
        &self,
    ) -> CredentialResolverFuture<'_, Result<Value, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn push_sender_key_next(
        &self,
    ) -> CredentialResolverFuture<'_, Result<Value, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn push_sender_key_retire<'a>(
        &'a self,
        _credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    #[cfg(feature = "transport")]
    fn credential_watch_scoped<'a>(
        &'a self,
        _enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<ScopedWatch, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn credential_list_scoped(
        &self,
    ) -> CredentialResolverFuture<'_, Result<Value, CredentialResolverError>> {
        Box::pin(async {
            Err(CredentialResolverError::new(
                CredentialErrorClass::Permanent,
                "credential listing is unavailable",
            ))
        })
    }
}

/// Live claustrum-backed resolver. It lazily opens one soft outbound route and
/// retries transient or transport errors for credential operations;
/// scoped reads return the first error because each consumer owns its one-shot
/// redial bound. Auth and permanent failures always return immediately.
/// SDK route-credit failures are retryable by the caller, not replayed here.
/// Login condition reports and clears are never retried, and neither is making or
/// retiring a key for phone alerts.
/// Module-secret methods are single-shot and use an additional route on the
/// caller's SDK consumer without changing the ordinary credential route.
#[cfg(feature = "transport")]
pub struct ClaustrumCredentialResolver {
    target: Arc<dyn CredentialGetTarget>,
    live_target: Option<Arc<LiveCredentialGetTarget>>,
    module_secret_target: Option<Arc<LiveCredentialGetTarget>>,
    transient_retries: usize,
}

#[cfg(feature = "transport")]
impl std::fmt::Debug for ClaustrumCredentialResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClaustrumCredentialResolver")
            .field("target", &CREDENTIAL_MODULE_ID)
            .field("transient_retries", &self.transient_retries)
            .finish()
    }
}

#[cfg(feature = "transport")]
impl ClaustrumCredentialResolver {
    /// Only for a process that receives a launch nonce. Opens its own connection lazily.
    ///
    /// **With Settings protection, use `with_consumer` instead** (default feature
    /// `consumer`). Construction succeeds without a nonce, but the first vault call
    /// fails with `AuthRequired` before the credential request is sent. The connection
    /// file and module ID do not prove that the service registered the module.
    #[cfg_attr(
        feature = "consumer",
        deprecated(
            note = "Use with_consumer for CortexKit modules: vault calls fail when Settings protection is on. This constructor remains available for programs outside CortexKit modules, which have no module connection."
        )
    )]
    pub fn new(connection_file_path: PathBuf, consumer_module_id: impl Into<String>) -> Self {
        let target = Arc::new(LiveCredentialGetTarget::new(
            Arc::new(LiveCredentialConnector {
                connection_file_path,
                consumer_module_id: consumer_module_id.into(),
            }),
            CREDENTIAL_CALL_DEADLINE,
        ));
        Self {
            target: target.clone(),
            live_target: Some(target.clone()),
            module_secret_target: Some(target),
            transient_retries: DEFAULT_TRANSIENT_RETRIES,
        }
    }

    /// Like `new`, requires a launch nonce. With Settings protection use `with_consumer`.
    #[doc(hidden)]
    #[cfg_attr(
        feature = "consumer",
        deprecated(
            note = "Use with_consumer for CortexKit modules: vault calls fail when Settings protection is on. This constructor remains available for programs outside CortexKit modules, which have no module connection."
        )
    )]
    pub fn with_live_consumer_identity(
        connection_file_path: PathBuf,
        consumer_module_id: String,
    ) -> Self {
        // This compatibility constructor deliberately delegates to the legacy path.
        #[allow(deprecated)]
        Self::new(connection_file_path, consumer_module_id)
    }

    /// Uses the caller's SDK connection, including its module claim binding.
    /// Use this constructor for modules registered through the service's
    /// registration channel, including when Settings protection is on.
    /// Legacy module-ID/launch-nonce identity overrides would conflict with a
    /// claim-bound connection, so this resolver leaves identity binding to the SDK.
    /// The consumer is shared because `SubcConsumer` is not `Clone`; dropping
    /// the resolver never closes the caller's connection or unrelated routes.
    #[cfg(feature = "consumer")]
    pub fn with_consumer(consumer: Arc<subc_client_rs::SubcConsumer>) -> Self {
        let target = Arc::new(LiveCredentialGetTarget::new(
            Arc::new(consumer::ConsumerConnector(consumer.clone())),
            CREDENTIAL_CALL_DEADLINE,
        ));
        Self {
            module_secret_target: Some(Arc::new(LiveCredentialGetTarget::new(
                Arc::new(consumer::ModuleSecretConnector(consumer)),
                CREDENTIAL_CALL_DEADLINE,
            ))),
            target: target.clone(),
            live_target: Some(target),
            transient_retries: DEFAULT_TRANSIENT_RETRIES,
        }
    }

    #[doc(hidden)]
    async fn retry_call<T, F: Future<Output = Result<T, CredentialResolverError>>>(
        &self,
        should_retry: impl Fn(&CredentialResolverError) -> bool,
        mut attempt: impl FnMut() -> F,
    ) -> Result<T, CredentialResolverError> {
        let mut retried_dead_route = false;
        for _ in 0..self.transient_retries {
            match attempt().await {
                Err(error) if !error.sdk_route_credit_exhausted && should_retry(&error) => {
                    if error.established_route_dead {
                        if retried_dead_route {
                            return Err(error);
                        }
                        retried_dead_route = true;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                result => return result,
            }
        }
        attempt().await
    }

    pub fn with_target(target: Arc<dyn CredentialGetTarget>, transient_retries: usize) -> Self {
        Self {
            target,
            live_target: None,
            module_secret_target: None,
            transient_retries,
        }
    }
}

#[cfg(feature = "transport")]
impl CredentialResolver for ClaustrumCredentialResolver {
    fn account_identity(
        &self,
    ) -> CredentialResolverFuture<'_, Result<String, CredentialResolverError>> {
        Box::pin(async move {
            self.target
                .account_identity()
                .await
                .and_then(decode_account_identity_reply)
        })
    }

    fn watch_scoped<'a>(
        &'a self,
        enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<ScopedWatch, CredentialResolverError>> {
        self.target.credential_watch_scoped(enrollment_token)
    }

    fn resolve<'a>(
        &'a self,
        raw_handle: &'a str,
        min_ttl_ms: Option<u64>,
        force_refresh: bool,
    ) -> CredentialResolverFuture<'a, Result<ResolvedCredential, CredentialResolverError>> {
        Box::pin(self.retry_call(
            |error| error.class == CredentialErrorClass::Transport,
            move || async move {
                self.target
                    .credential_get(raw_handle, min_ttl_ms, force_refresh)
                    .await
                    .and_then(decode_credential_reply)
            },
        ))
    }

    fn get_scoped<'a>(
        &'a self,
        credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<ResolvedCredential, CredentialResolverError>> {
        Box::pin(async move {
            self.target
                .credential_get_scoped(credential_id)
                .await
                .and_then(decode_credential_reply)
        })
    }

    fn get_scoped_with_min_ttl<'a>(
        &'a self,
        credential_id: &'a str,
        min_ttl_ms: u64,
    ) -> CredentialResolverFuture<'a, Result<ResolvedCredential, CredentialResolverError>> {
        Box::pin(async move {
            self.target
                .credential_get_scoped_with_min_ttl(credential_id, min_ttl_ms)
                .await
                .and_then(decode_credential_reply)
        })
    }

    fn report_auth_failure<'a>(
        &'a self,
        credential_id: &'a str,
        record_version: u64,
        provider_status: u16,
    ) -> CredentialResolverFuture<'a, Result<bool, CredentialResolverError>> {
        Box::pin(async move {
            if !matches!(provider_status, 401 | 403) {
                return Err(CredentialResolverError::new(
                    CredentialErrorClass::Permanent,
                    "provider status must be 401 or 403",
                ));
            }
            self.target
                .credential_report_auth_failure(credential_id, record_version, provider_status)
                .await
                .and_then(decode_report_auth_failure_reply)
        })
    }

    fn report_condition<'a>(
        &'a self,
        credential_id: &'a str,
        record_version: u64,
        reason: &'a str,
        provider_status: u16,
        action_url: Option<&'a str>,
        enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<bool, CredentialResolverError>> {
        Box::pin(async move {
            self.target
                .credential_report_condition(
                    credential_id,
                    record_version,
                    reason,
                    provider_status,
                    action_url,
                    enrollment_token,
                )
                .await
                .and_then(decode_report_condition_reply)
        })
    }

    fn clear_condition<'a>(
        &'a self,
        credential_id: &'a str,
        record_version: u64,
        enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<bool, CredentialResolverError>> {
        Box::pin(async move {
            self.target
                .credential_clear_condition(credential_id, record_version, enrollment_token)
                .await
                .and_then(decode_clear_condition_reply)
        })
    }

    fn status_scoped<'a>(
        &'a self,
        credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<CredentialStatus, CredentialResolverError>> {
        Box::pin(async move {
            self.target
                .credential_status(credential_id)
                .await
                .and_then(decode_credential_status_reply)
        })
    }

    fn sign<'a>(
        &'a self,
        credential_id: &'a str,
        payload: &'a [u8],
    ) -> CredentialResolverFuture<'a, Result<CredentialSignature, CredentialResolverError>> {
        Box::pin(
            self.retry_call(CredentialResolverError::retryable, || async {
                self.target
                    .credential_sign(credential_id, payload)
                    .await
                    .and_then(decode_signature_reply)
            }),
        )
    }

    fn public_key<'a>(
        &'a self,
        credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<CredentialPublicKey, CredentialResolverError>> {
        Box::pin(
            self.retry_call(CredentialResolverError::retryable, || async {
                self.target
                    .credential_public_key(credential_id)
                    .await
                    .and_then(decode_public_key_reply)
            }),
        )
    }

    fn seal<'a>(
        &'a self,
        request: SealRequest<'a>,
    ) -> CredentialResolverFuture<'a, Result<CredentialSeal, CredentialResolverError>> {
        // One attempt only; see the trait method for why seal is never retried here.
        Box::pin(async move {
            self.target
                .credential_seal(request)
                .await
                .and_then(decode_seal_reply)
        })
    }

    fn push_sender_keys(
        &self,
    ) -> CredentialResolverFuture<'_, Result<Vec<PushSenderKey>, CredentialResolverError>> {
        Box::pin(
            self.retry_call(CredentialResolverError::retryable, || async {
                self.target
                    .push_sender_keys()
                    .await
                    .and_then(decode_push_sender_keys_reply)
            }),
        )
    }

    fn push_sender_key_next(
        &self,
    ) -> CredentialResolverFuture<'_, Result<NextPushSenderKey, CredentialResolverError>> {
        // One attempt only: repeating a lost call for a computer's first key would make a
        // second key, and the client can't tell that case from the others.
        Box::pin(async move {
            self.target
                .push_sender_key_next()
                .await
                .and_then(decode_push_sender_key_next_reply)
        })
    }

    fn push_sender_key_retire<'a>(
        &'a self,
        credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<SenderKeyRetirement, CredentialResolverError>> {
        // One attempt only: a repeated call would report a key that the first one retired
        // as absent.
        Box::pin(async move {
            self.target
                .push_sender_key_retire(credential_id)
                .await
                .and_then(decode_push_sender_key_retire_reply)
        })
    }

    fn list_scoped(
        &self,
    ) -> CredentialResolverFuture<'_, Result<ScopedCredentialListing, CredentialResolverError>>
    {
        // One attempt per call: the caller polls on its own cadence, so a failed
        // listing is simply retried at the next poll.
        Box::pin(async move {
            self.target
                .credential_list_scoped()
                .await
                .and_then(decode_list_scoped_reply)
        })
    }
}

#[cfg(feature = "transport")]
trait CredentialConsumerConnection: Send {
    /// Another handle to the same route, so that a second call can start before the first
    /// one has its answer. `None` for a transport that takes one call at a time.
    fn share(&self) -> Option<Box<dyn CredentialConsumerConnection>> {
        None
    }

    fn sensitive_request(
        &mut self,
        _request: Secret<Vec<u8>>,
    ) -> CredentialResolverFuture<'_, Result<Secret<Vec<u8>>, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }
    fn into_scoped_watch(
        self: Box<Self>,
        _enrollment_token: Option<String>,
    ) -> CredentialResolverFuture<'static, Result<ScopedWatch, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn credential_get<'a>(
        &'a mut self,
        raw_handle: &'a str,
        min_ttl_ms: Option<u64>,
        force_refresh: bool,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async move {
            self.credential_request(
                credential_get_request(raw_handle, min_ttl_ms, force_refresh),
                "credential.get",
            )
            .await
        })
    }

    fn credential_get_scoped<'a>(
        &'a mut self,
        credential_id: &'a str,
        min_ttl_ms: Option<u64>,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async move {
            self.credential_request(
                credential_get_scoped_request(credential_id, min_ttl_ms),
                CREDENTIAL_GET_SCOPED_OP,
            )
            .await
        })
    }

    fn credential_report_auth_failure<'a>(
        &'a mut self,
        credential_id: &'a str,
        record_version: u64,
        provider_status: u16,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async move {
            self.credential_request(
                credential_report_auth_failure_request(
                    credential_id,
                    record_version,
                    provider_status,
                ),
                CREDENTIAL_REPORT_AUTH_FAILURE_OP,
            )
            .await
        })
    }

    fn credential_status<'a>(
        &'a mut self,
        credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async move {
            self.credential_request(
                credential_status_request(credential_id),
                CREDENTIAL_STATUS_OP,
            )
            .await
        })
    }

    fn credential_sign<'a>(
        &'a mut self,
        credential_id: &'a str,
        payload: &'a [u8],
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async move {
            self.credential_request(
                credential_sign_request(credential_id, payload),
                CREDENTIAL_SIGN_OP,
            )
            .await
        })
    }

    fn credential_public_key<'a>(
        &'a mut self,
        credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async move {
            self.credential_request(
                credential_public_key_request(credential_id),
                CREDENTIAL_PUBLIC_KEY_OP,
            )
            .await
        })
    }

    fn credential_seal<'a>(
        &'a mut self,
        request: SealRequest<'a>,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async move {
            self.credential_request(credential_seal_request(request), CREDENTIAL_SEAL_OP)
                .await
        })
    }

    fn credential_list_scoped(
        &mut self,
    ) -> CredentialResolverFuture<'_, Result<Value, CredentialResolverError>> {
        self.credential_request(credential_list_scoped_request(), CREDENTIAL_LIST_SCOPED_OP)
    }

    fn credential_request<'a>(
        &'a mut self,
        _request: Value,
        _operation: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }
}

#[cfg(feature = "transport")]
trait CredentialConsumerConnector: Send + Sync {
    fn connect<'a>(
        &'a self,
    ) -> CredentialResolverFuture<
        'a,
        Result<Box<dyn CredentialConsumerConnection>, CredentialResolverError>,
    >;
}

#[cfg(feature = "transport")]
struct LiveCredentialConnector {
    connection_file_path: PathBuf,
    consumer_module_id: String,
}

#[cfg(feature = "transport")]
impl CredentialConsumerConnector for LiveCredentialConnector {
    fn connect<'a>(
        &'a self,
    ) -> CredentialResolverFuture<
        'a,
        Result<Box<dyn CredentialConsumerConnection>, CredentialResolverError>,
    > {
        Box::pin(async move {
            ClaustrumConsumer::connect(&self.connection_file_path, &self.consumer_module_id)
                .await
                .map(|consumer| Box::new(consumer) as Box<dyn CredentialConsumerConnection>)
        })
    }
}

#[cfg(feature = "transport")]
struct LiveCredentialGetTarget {
    connector: Arc<dyn CredentialConsumerConnector>,
    call_deadline: Duration,
    consumer: AsyncMutex<Option<Box<dyn CredentialConsumerConnection>>>,
    /// Counts the opened connections. It changes only while `consumer` is locked, so then
    /// it is the number of the cached one.
    generation: AtomicU64,
    /// A cached connection with a lower number has failed.
    usable_from: AtomicU64,
}

#[cfg(feature = "transport")]
impl LiveCredentialGetTarget {
    fn new(connector: Arc<dyn CredentialConsumerConnector>, call_deadline: Duration) -> Self {
        Self {
            connector,
            call_deadline,
            consumer: AsyncMutex::new(None),
            generation: AtomicU64::new(0),
            usable_from: AtomicU64::new(0),
        }
    }

    async fn unary_call<P, T>(
        &self,
        operation: &str,
        params: P,
        send: impl for<'a> FnOnce(
            &'a mut dyn CredentialConsumerConnection,
            &'a P,
        )
            -> CredentialResolverFuture<'a, Result<T, CredentialResolverError>>,
    ) -> Result<T, CredentialResolverError> {
        let deadline = Instant::now() + self.call_deadline;
        let mut consumer = tokio::time::timeout_at(deadline, self.consumer.lock())
            .await
            .map_err(|_| Self::deadline_error(operation))?;
        // Tokio can grant the lock on the same poll as an expired timer. No
        // request used the held route, so leave it cached on a queue timeout.
        if Instant::now() >= deadline {
            return Err(Self::deadline_error(operation));
        }
        let mut shared_generation = None;
        let result = tokio::time::timeout_at(deadline, async {
            if self.generation.load(Ordering::SeqCst) < self.usable_from.load(Ordering::SeqCst) {
                *consumer = None;
            }
            let mut connection = match consumer.take() {
                Some(connection) => connection,
                None => {
                    let connection = self.connector.connect().await?;
                    self.generation.fetch_add(1, Ordering::SeqCst);
                    connection
                }
            };
            if Instant::now() >= deadline {
                return Err(Self::deadline_error(operation));
            }
            if let Some(mut shared) = connection.share() {
                // Unlock before sending, so that other calls don't wait for this answer.
                *consumer = Some(connection);
                shared_generation = Some(self.generation.load(Ordering::SeqCst));
                drop(consumer);
                let result = send(shared.as_mut(), &params).await;
                return Self::in_time(deadline, operation, result);
            }
            // This connection stays out of the cache while the call uses it. A caller can
            // drop this future when part of a reply is already read, and the rest would then
            // spoil the next call. So it goes back only after a complete answer.
            let result = send(connection.as_mut(), &params).await;
            let result = Self::in_time(deadline, operation, result);
            if !Self::transport_failed(&result) {
                *consumer = Some(connection);
            }
            result
        })
        .await
        .unwrap_or_else(|_| Err(Self::deadline_error(operation)));
        if let Some(generation) = shared_generation.filter(|_| Self::transport_failed(&result)) {
            // Only up to the connection that this call used. A newer one, which another call
            // has opened since, stays.
            self.usable_from.fetch_max(generation + 1, Ordering::SeqCst);
        }
        result
    }

    fn in_time<T>(
        deadline: Instant,
        operation: &str,
        result: Result<T, CredentialResolverError>,
    ) -> Result<T, CredentialResolverError> {
        if Instant::now() >= deadline {
            return Err(Self::deadline_error(operation));
        }
        result
    }

    fn transport_failed<T>(result: &Result<T, CredentialResolverError>) -> bool {
        result
            .as_ref()
            .is_err_and(CredentialResolverError::is_transport)
    }

    async fn get_scoped(
        &self,
        credential_id: &str,
        min_ttl_ms: Option<u64>,
    ) -> Result<Value, CredentialResolverError> {
        self.unary_call(
            CREDENTIAL_GET_SCOPED_OP,
            (credential_id, min_ttl_ms),
            |consumer, &(id, ttl)| consumer.credential_get_scoped(id, ttl),
        )
        .await
    }

    async fn sensitive_request(
        &self,
        request: Secret<Vec<u8>>,
        operation: &str,
    ) -> Result<Secret<Vec<u8>>, CredentialResolverError> {
        self.unary_call(operation, (), move |consumer, &()| {
            consumer.sensitive_request(request)
        })
        .await
    }

    async fn named_request(
        &self,
        operation: &str,
        params: Value,
    ) -> Result<Value, CredentialResolverError> {
        self.unary_call(operation, operation, move |consumer, &op| {
            consumer.credential_request(json!({ "method": op, "params": params }), op)
        })
        .await
    }

    fn deadline_error(operation: &str) -> CredentialResolverError {
        CredentialResolverError::transport(format!(
            "{operation} timed out waiting for the credential route"
        ))
    }
}

#[cfg(feature = "transport")]
impl CredentialGetTarget for LiveCredentialGetTarget {
    fn account_identity(
        &self,
    ) -> CredentialResolverFuture<'_, Result<Value, CredentialResolverError>> {
        Box::pin(self.unary_call(ACCOUNT_IDENTITY_OP, (), |consumer, &()| {
            consumer.credential_request(
                json!({"method": ACCOUNT_IDENTITY_OP, "params": {}}),
                ACCOUNT_IDENTITY_OP,
            )
        }))
    }

    fn credential_watch_scoped<'a>(
        &'a self,
        enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<ScopedWatch, CredentialResolverError>> {
        Box::pin(async move {
            // A watch owns a separate transport handle so it cannot hold the unary-call mutex.
            tokio::time::timeout(self.call_deadline, async {
                self.connector
                    .connect()
                    .await?
                    .into_scoped_watch(enrollment_token.map(str::to_owned))
                    .await
            })
            .await
            .unwrap_or_else(|_| Err(Self::deadline_error("auth.watch_scoped")))
        })
    }

    fn credential_get<'a>(
        &'a self,
        raw_handle: &'a str,
        min_ttl_ms: Option<u64>,
        force_refresh: bool,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(self.unary_call(
            CREDENTIAL_GET_OP,
            (raw_handle, min_ttl_ms, force_refresh),
            |consumer, &(handle, ttl, force)| consumer.credential_get(handle, ttl, force),
        ))
    }

    fn credential_get_scoped<'a>(
        &'a self,
        credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(self.get_scoped(credential_id, None))
    }

    fn credential_get_scoped_with_min_ttl<'a>(
        &'a self,
        credential_id: &'a str,
        min_ttl_ms: u64,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(self.get_scoped(credential_id, Some(min_ttl_ms)))
    }

    fn credential_report_auth_failure<'a>(
        &'a self,
        credential_id: &'a str,
        record_version: u64,
        provider_status: u16,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(self.unary_call(
            CREDENTIAL_REPORT_AUTH_FAILURE_OP,
            (credential_id, record_version, provider_status),
            |consumer, &(id, version, status)| {
                consumer.credential_report_auth_failure(id, version, status)
            },
        ))
    }

    fn credential_report_condition<'a>(
        &'a self,
        credential_id: &'a str,
        record_version: u64,
        reason: &'a str,
        provider_status: u16,
        action_url: Option<&'a str>,
        enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async move {
            let mut params = condition_params(credential_id, record_version, enrollment_token);
            params["reason"] = json!(reason);
            params["provider_status"] = json!(provider_status);
            if let Some(action_url) = action_url {
                params["action_url"] = json!(action_url);
            }
            self.named_request(CREDENTIAL_REPORT_CONDITION_OP, params)
                .await
        })
    }

    fn credential_clear_condition<'a>(
        &'a self,
        credential_id: &'a str,
        record_version: u64,
        enrollment_token: Option<&'a str>,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async move {
            self.named_request(
                CREDENTIAL_CLEAR_CONDITION_OP,
                condition_params(credential_id, record_version, enrollment_token),
            )
            .await
        })
    }

    fn credential_status<'a>(
        &'a self,
        credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(
            self.unary_call(CREDENTIAL_STATUS_OP, credential_id, |consumer, &id| {
                consumer.credential_status(id)
            }),
        )
    }

    fn credential_sign<'a>(
        &'a self,
        credential_id: &'a str,
        payload: &'a [u8],
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(self.unary_call(
            CREDENTIAL_SIGN_OP,
            (credential_id, payload),
            |consumer, &(id, payload)| consumer.credential_sign(id, payload),
        ))
    }

    fn credential_public_key<'a>(
        &'a self,
        credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(
            self.unary_call(CREDENTIAL_PUBLIC_KEY_OP, credential_id, |consumer, &id| {
                consumer.credential_public_key(id)
            }),
        )
    }

    fn credential_seal<'a>(
        &'a self,
        request: SealRequest<'a>,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(
            self.unary_call(CREDENTIAL_SEAL_OP, request, |consumer, &request| {
                consumer.credential_seal(request)
            }),
        )
    }

    fn push_sender_keys(
        &self,
    ) -> CredentialResolverFuture<'_, Result<Value, CredentialResolverError>> {
        Box::pin(self.named_request(push_keys::PUSH_SENDER_KEYS_READ_OP, json!({})))
    }

    fn push_sender_key_next(
        &self,
    ) -> CredentialResolverFuture<'_, Result<Value, CredentialResolverError>> {
        Box::pin(self.named_request(push_keys::PUSH_SENDER_KEY_NEXT_OP, json!({})))
    }

    fn push_sender_key_retire<'a>(
        &'a self,
        credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(self.named_request(
            push_keys::PUSH_SENDER_KEY_RETIRE_OP,
            json!({ "credential_id": credential_id }),
        ))
    }

    fn credential_list_scoped(
        &self,
    ) -> CredentialResolverFuture<'_, Result<Value, CredentialResolverError>> {
        Box::pin(
            self.unary_call(CREDENTIAL_LIST_SCOPED_OP, (), |consumer, &()| {
                consumer.credential_list_scoped()
            }),
        )
    }
}

#[cfg(feature = "transport")]
struct ClaustrumConsumer {
    stream: TcpStream,
    route_channel: u16,
    route_epoch: u32,
    next_corr: u64,
}

#[cfg(feature = "transport")]
fn classify_handshake_error(error: AuthError) -> CredentialResolverError {
    // A failed proof is authentication; a handshake that could not exchange or
    // decode its messages is not. Do not append the source errors: safe messages
    // need the stage and failure kind, not wire contents or connection material.
    match error {
        AuthError::Io { stage, .. } => CredentialResolverError::transport(format!(
            "credential route authentication {stage:?} I/O failed"
        )),
        AuthError::Timeout { stage, .. } => CredentialResolverError::transport(format!(
            "credential route authentication {stage:?} timed out"
        )),
        AuthError::UnexpectedEof { stage, .. } => CredentialResolverError::transport(format!(
            "credential route authentication {stage:?} ended early"
        )),
        AuthError::MessageTooLarge { stage, .. } => CredentialResolverError::new(
            CredentialErrorClass::InvalidResponse,
            format!("credential route authentication {stage:?} message exceeds the protocol limit"),
        ),
        AuthError::JsonDecode { stage, .. } => CredentialResolverError::new(
            CredentialErrorClass::InvalidResponse,
            format!("credential route authentication {stage:?} message is not valid JSON"),
        ),
        AuthError::JsonEncode { stage, .. } => CredentialResolverError::new(
            CredentialErrorClass::Permanent,
            format!("credential route authentication {stage:?} message encoding failed"),
        ),
        AuthError::Random(_) => CredentialResolverError::new(
            CredentialErrorClass::Unavailable,
            "credential route authentication randomness is unavailable",
        ),
        AuthError::InvalidServerProof
        | AuthError::DaemonIdMismatch
        | AuthError::InvalidClientAuth
        | AuthError::KeyTooShort { .. } => CredentialResolverError::new(
            CredentialErrorClass::AuthRequired,
            "credential route authentication failed",
        ),
    }
}

#[cfg(feature = "transport")]
impl ClaustrumConsumer {
    async fn connect(
        connection_file_path: &Path,
        consumer_module_id: &str,
    ) -> Result<Self, CredentialResolverError> {
        let connection = connection_file::read(connection_file_path).map_err(|error| {
            CredentialResolverError::transport(format!(
                "credential route connection metadata is unavailable: {error}"
            ))
        })?;
        let endpoint = connection.endpoints.first().ok_or_else(|| {
            CredentialResolverError::transport("credential route has no daemon endpoint")
        })?;
        let address = format!("{}:{}", endpoint.host, endpoint.port);
        let mut stream =
            tokio::time::timeout(CREDENTIAL_CONNECT_TIMEOUT, TcpStream::connect(address))
                .await
                .map_err(|error| {
                    CredentialResolverError::transport(format!(
                        "credential route connection timed out: {error}"
                    ))
                })?
                .map_err(|error| {
                    CredentialResolverError::transport(format!(
                        "credential route connection failed: {error}"
                    ))
                })?;
        authenticate_client(&mut stream, &connection, CREDENTIAL_READ_TIMEOUT)
            .await
            .map_err(classify_handshake_error)?;
        let mut consumer = Self {
            stream,
            route_channel: 0,
            route_epoch: 0,
            next_corr: 1,
        };
        (consumer.route_channel, consumer.route_epoch) =
            consumer.route_open(consumer_module_id).await?;
        Ok(consumer)
    }

    fn next_correlation(&mut self) -> u64 {
        let correlation = self.next_corr;
        self.next_corr += 1;
        correlation
    }

    async fn route_open(
        &mut self,
        consumer_module_id: &str,
    ) -> Result<(u16, u32), CredentialResolverError> {
        let correlation = self.next_correlation();
        // A missing launch nonce refuses here, before anything is written: the route
        // must never open unscoped.
        let body = route_open_body(consumer_module_id)?;
        let reply = tokio::time::timeout(CREDENTIAL_READ_TIMEOUT, async {
            self.write_request(0, 0, correlation, Priority::Passive, body)
                .await?;
            self.read_reply(0, 0, correlation).await
        })
        .await
        .map_err(|_| CredentialResolverError::transport("credential route open timed out"))??;
        if reply.header.ty == FrameType::Error {
            return Err(decode_wire_error(&reply.body));
        }
        let value: Value = serde_json::from_slice(&reply.body).map_err(|_| {
            CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                "credential route-open reply is not valid JSON",
            )
        })?;
        let channel = value
            .get("route_channel")
            .and_then(Value::as_u64)
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| {
                CredentialResolverError::new(
                    CredentialErrorClass::InvalidResponse,
                    "credential route-open reply has no valid channel",
                )
            })?;
        let epoch = value
            .get("route_epoch")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| {
                CredentialResolverError::new(
                    CredentialErrorClass::InvalidResponse,
                    "credential route-open reply has no valid epoch",
                )
            })?;
        Ok((channel, epoch))
    }

    async fn write_request(
        &mut self,
        channel: u16,
        epoch: u32,
        correlation: u64,
        priority: Priority,
        body: Value,
    ) -> Result<(), CredentialResolverError> {
        self.write_bytes(
            channel,
            epoch,
            correlation,
            priority,
            transport::encode_request(&body)?,
        )
        .await
    }

    async fn write_bytes(
        &mut self,
        channel: u16,
        epoch: u32,
        correlation: u64,
        priority: Priority,
        bytes: Vec<u8>,
    ) -> Result<(), CredentialResolverError> {
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, priority, false),
            channel,
            epoch,
            correlation,
            bytes,
        )
        .map_err(|_| {
            CredentialResolverError::new(
                CredentialErrorClass::Permanent,
                "credential request framing failed",
            )
        })?;
        write_frame(&mut self.stream, &frame)
            .await
            .map_err(|error| {
                CredentialResolverError::transport(format!(
                    "credential route write failed: {error}"
                ))
            })
    }

    async fn read_reply(
        &mut self,
        channel: u16,
        epoch: u32,
        correlation: u64,
    ) -> Result<Frame, CredentialResolverError> {
        loop {
            let frame = read_frame(&mut self.stream)
                .await
                .map_err(|error| {
                    CredentialResolverError::transport(format!(
                        "credential route read failed: {error}"
                    ))
                })?
                .ok_or_else(|| {
                    CredentialResolverError::transport("credential route closed before replying")
                })?;
            if frame.header.channel != channel || frame.header.epoch != epoch {
                continue;
            }
            // The daemon can close one route and keep the socket open. No answer follows.
            if frame.header.ty == FrameType::Goodbye {
                return Err(CredentialResolverError::transport(
                    "credential route closed before replying",
                ));
            }
            if frame.header.corr == correlation
                && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            {
                return Ok(frame);
            }
        }
    }
}

#[cfg(feature = "transport")]
impl CredentialConsumerConnection for ClaustrumConsumer {
    fn sensitive_request(
        &mut self,
        request: Secret<Vec<u8>>,
    ) -> CredentialResolverFuture<'_, Result<Secret<Vec<u8>>, CredentialResolverError>> {
        Box::pin(transport::sensitive_request(self, request))
    }
    fn into_scoped_watch(
        self: Box<Self>,
        enrollment_token: Option<String>,
    ) -> CredentialResolverFuture<'static, Result<ScopedWatch, CredentialResolverError>> {
        Box::pin(async move { (*self).start_scoped_watch(enrollment_token).await })
    }

    fn credential_request<'a>(
        &'a mut self,
        request: Value,
        operation: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(transport::credential_request(self, request, operation))
    }
}

#[cfg(any(feature = "transport", test))]
fn credential_list_scoped_request() -> Value {
    // A supervised module is identified by its route's reserved principal, so it
    // sends no enrollment token; the vault refuses unknown parameters.
    json!({
        "method": CREDENTIAL_LIST_SCOPED_OP,
        "params": {},
    })
}

fn optional_string(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn invalid_listing(detail: &str) -> CredentialResolverError {
    CredentialResolverError::new(
        CredentialErrorClass::InvalidResponse,
        format!("credential.list_scoped reply {detail}"),
    )
}

fn listing_strings(row: &Value, key: &str, optional: bool) -> Result<Vec<String>, String> {
    // An optional field sent as explicit null means the same as an omitted one. The
    // vault omits absent fields, but rejecting null would drop a usable credential
    // from the listing over a serialization choice.
    if optional && matches!(row.get(key), None | Some(Value::Null)) {
        return Ok(Vec::new());
    }
    let items = row
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{key} is not an array"))?;
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{key} contains a non-string"))
        })
        .collect()
}

fn listing_string(row: &Value, key: &str) -> Result<String, String> {
    optional_string(row, key).ok_or_else(|| format!("{key} is not a non-empty string"))
}

fn decode_optional_string(row: &Value, key: &str) -> Result<Option<String>, String> {
    match row.get(key) {
        // Null is absent too; see listing_strings for why it isn't a decode failure.
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .map(|s| Some(s.to_owned()))
            .ok_or_else(|| format!("{key} is not a string")),
    }
}

fn decode_optional_hosts(row: &Value) -> Result<Option<Vec<String>>, String> {
    match row.get("hosts") {
        None | Some(Value::Null) => Ok(None),
        Some(_) => listing_strings(row, "hosts", false).map(Some),
    }
}

fn decode_optional_headers(row: &Value) -> Result<Option<BTreeMap<String, String>>, String> {
    let headers = match row.get("headers") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(headers)) => headers,
        Some(_) => return Err("headers is not an object".into()),
    };
    headers
        .iter()
        .map(|(name, value)| {
            value
                .as_str()
                .map(|value| (name.clone(), value.to_owned()))
                .ok_or_else(|| "headers contains a non-string value".to_string())
        })
        .collect::<Result<BTreeMap<_, _>, _>>()
        .map(Some)
}

fn decode_optional_auth(row: &Value) -> Result<Option<AuthDescriptor>, String> {
    let auth = match row.get("auth") {
        None | Some(Value::Null) => return Ok(None),
        Some(auth) if auth.is_object() => auth,
        Some(_) => return Err("auth is not an object".into()),
    };
    let header = auth
        .get("header")
        .and_then(Value::as_str)
        .ok_or_else(|| "auth.header is not a string".to_string())?
        .to_owned();
    let scheme = match auth.get("scheme").and_then(Value::as_str) {
        Some("bearer") => AuthScheme::Bearer,
        Some("raw") => AuthScheme::Raw,
        Some("key") => AuthScheme::Key,
        Some("token") => AuthScheme::Token,
        Some("basic") => AuthScheme::Basic,
        Some(other) => AuthScheme::Other(other.to_owned()),
        None => return Err("auth.scheme is not a string".into()),
    };
    Ok(Some(AuthDescriptor { header, scheme }))
}

fn decode_optional_invalid_key(row: &Value) -> Result<Option<InvalidKeyEvidence>, String> {
    let evidence = match row.get("invalid_key") {
        None | Some(Value::Null) => return Ok(None),
        Some(evidence) if evidence.is_object() => evidence,
        Some(_) => return Err("invalid_key is not an object".into()),
    };
    let status = evidence
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|status| u16::try_from(status).ok())
        .ok_or_else(|| "invalid_key.status is not a u16".to_string())?;
    let error_code = decode_optional_string(evidence, "error_code")
        .map_err(|error| format!("invalid_key.{error}"))?;
    let error_code_field = decode_optional_string(evidence, "error_code_field")
        .map_err(|error| format!("invalid_key.{error}"))?;
    if error_code.is_some() != error_code_field.is_some() {
        return Err("invalid_key error_code and error_code_field must be present together".into());
    }
    Ok(Some(InvalidKeyEvidence {
        status,
        error_code,
        error_code_field,
    }))
}

fn decode_optional_condition(row: &Value) -> Result<Option<ListedCredentialCondition>, String> {
    let condition = match row.get("condition") {
        None | Some(Value::Null) => return Ok(None),
        Some(condition) if condition.is_object() => condition,
        Some(_) => return Err("condition is not an object".into()),
    };
    let reason = condition
        .get("reason")
        .and_then(Value::as_str)
        .ok_or_else(|| "condition.reason is not a string".to_string())?;
    let since_ms = condition
        .get("since_ms")
        .and_then(Value::as_u64)
        .filter(|&since_ms| since_ms <= MAX_SCOPED_CONDITION_SINCE_MS)
        .ok_or_else(|| "condition.since_ms is not a non-negative safe integer".to_string())?;
    Ok(Some(ListedCredentialCondition {
        reason: reason.to_owned(),
        since_ms,
    }))
}

fn decode_optional_allowance(row: &Value) -> Result<Option<ChargeAllowance>, String> {
    let Some(allowance) = row.get("charge_allowance").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let member =
        |name| listing_string(allowance, name).map_err(|error| format!("charge_allowance.{error}"));
    Ok(Some(ChargeAllowance {
        amount: member("amount")?,
        unit: member("unit")?,
    }))
}

fn decode_optional_github_app(row: &Value) -> Result<Option<ListedGitHubApp>, String> {
    let app = match row.get("github_app") {
        None | Some(Value::Null) => return Ok(None),
        Some(app) => app,
    };
    if !app.is_object() {
        return Err("github_app is not an object".into());
    }
    let (created_by, created_at_ms, agent) = match (
        app.get("created_by"),
        app.get("created_at_ms"),
        app.get("agent"),
    ) {
        (None, None, None) => (None, None, None),
        (Some(created_by), Some(created_at_ms), Some(agent)) => (
            Some(
                created_by
                    .as_str()
                    .filter(|&s| s == "vault")
                    .ok_or("github_app.created_by is not the string vault")?
                    .to_owned(),
            ),
            Some(
                created_at_ms
                    .as_u64()
                    .ok_or("github_app.created_at_ms is not a non-negative integer")?,
            ),
            Some(
                agent
                    .as_str()
                    .ok_or("github_app.agent is not a string")?
                    .to_owned(),
            ),
        ),
        _ => return Err("github_app attestation is incomplete".into()),
    };
    Ok(Some(ListedGitHubApp {
        app_id: listing_string(app, "app_id").map_err(|error| format!("github_app.{error}"))?,
        slug: listing_string(app, "slug").map_err(|error| format!("github_app.{error}"))?,
        created_by,
        created_at_ms,
        agent,
    }))
}

const MAX_PROVIDER_ID_BYTES: usize = 128;

// Mirrors the vault's bounded ASCII organization-id rule for organization and
// person ids; the published client cannot depend on the unpublished model crate.
fn is_valid_provider_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PROVIDER_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn decode_optional_provider_id(row: &Value, field: &str) -> Result<Option<String>, String> {
    row.get(field)
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_str()
                .filter(|value| is_valid_provider_id(value))
                .map(str::to_owned)
                .ok_or_else(|| format!("{field} is not a valid provider identity id"))
        })
        .transpose()
}

fn decode_listed_credential(row: &Value) -> Result<ListedCredential, String> {
    Ok(ListedCredential {
        plan_tier_since_ms: row
            .get("plan_tier_since_ms")
            .filter(|value| !value.is_null())
            .map(|value| {
                value
                    .as_u64()
                    .ok_or_else(|| "plan_tier_since_ms is not a non-negative integer".to_string())
            })
            .transpose()?,
        provider: decode_optional_string(row, "provider")?,
        fusiform_provider_id: decode_optional_string(row, "fusiform_provider_id")?,
        hosts: decode_optional_hosts(row)?,
        resource: decode_optional_string(row, "resource")?,
        scopes: row
            .get("scopes")
            .filter(|value| !value.is_null())
            .map(|_| listing_strings(row, "scopes", false))
            .transpose()?,
        incarnation: decode_optional_string(row, "incarnation")?,
        plan_tier_observed_at_ms: match row.get("plan_tier_observed_at_ms") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_i64()
                    .ok_or_else(|| "plan_tier_observed_at_ms is not an integer".to_string())?,
            ),
        },
        token_ends_at_ms: row
            .get("token_ends_at_ms")
            .map(|value| {
                value
                    .as_i64()
                    .ok_or_else(|| "token_ends_at_ms is not an integer".to_string())
            })
            .transpose()?,
        signed_in_at_ms: row
            .get("signed_in_at_ms")
            .map(|value| {
                value
                    .as_i64()
                    .ok_or_else(|| "signed_in_at_ms is not an integer".to_string())
            })
            .transpose()?,
        shared_copy: row
            .get("shared_copy")
            .map(|value| {
                value
                    .as_bool()
                    .ok_or_else(|| "shared_copy is not a boolean".to_string())
            })
            .transpose()?,
        id: listing_string(row, "id")?,
        same_key: row
            .get("same_key")
            .map(|value| {
                value
                    .as_str()
                    .filter(|value| {
                        value.len() == 32
                            && value
                                .bytes()
                                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    })
                    .map(str::to_owned)
                    .ok_or_else(|| "same_key is not 32 lowercase hex characters".to_string())
            })
            .transpose()?,
        categories: listing_strings(row, "categories", false)?,
        credential_type: listing_string(row, "type")?,
        serves: listing_strings(row, "serves", false)?,
        provider_ids: listing_strings(row, "provider_ids", true)?,
        auth_method: decode_optional_string(row, "auth_method")?,
        refresh_adapter: decode_optional_string(row, "refresh_adapter")?,
        state: listing_string(row, "state")?,
        record_version: row
            .get("record_version")
            .and_then(Value::as_u64)
            .ok_or_else(|| "record_version is not an unsigned integer".to_string())?,
        operations: listing_strings(row, "operations", false)?,
        account_id: decode_optional_string(row, "account_id")?,
        email: decode_optional_string(row, "email")?,
        org_name: decode_optional_string(row, "org_name")?,
        org_id: decode_optional_provider_id(row, "org_id")?,
        person_id: decode_optional_provider_id(row, "person_id")?,
        plan_tier: decode_optional_string(row, "plan_tier")?,
        plan_tier_source: decode_optional_string(row, "plan_tier_source")?,
        charge_basis: match decode_optional_string(row, "charge_basis")?.as_deref() {
            Some("metered_api") => ChargeBasis::MeteredApi,
            Some("subscription_included") => ChargeBasis::SubscriptionIncluded,
            _ => ChargeBasis::Unknown,
        },
        charge_basis_source: match decode_optional_string(row, "charge_basis_source")?.as_deref() {
            Some("override") => ChargeBasisSource::Override,
            Some("plan") => ChargeBasisSource::Plan,
            Some("method") => ChargeBasisSource::Method,
            _ => ChargeBasisSource::Unknown,
        },
        charge_allowance: decode_optional_allowance(row)?,
        condition: decode_optional_condition(row)?,
        github_app: decode_optional_github_app(row)?,
    })
}

fn decode_listed_grant(tuple: &Value) -> Result<ListedGrant, String> {
    Ok(ListedGrant {
        selector_kind: listing_string(tuple, "selector_kind")?,
        selector: listing_string(tuple, "selector")?,
        operation: listing_string(tuple, "operation")?,
    })
}

/// Decode metadata row by row: a malformed credential or grant must not discard
/// healthy entries listed alongside it. Envelope failures still reject the listing.
pub fn decode_list_scoped_reply(
    value: Value,
) -> Result<ScopedCredentialListing, CredentialResolverError> {
    let result = reply_result(value)?;
    let view = result
        .get("view")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_listing("has no view digest"))?
        .to_owned();
    let rows = result
        .get("credentials")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid_listing("has no credentials array"))?;
    let mut credentials = Vec::with_capacity(rows.len());
    let mut undecodable_credentials = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        match decode_listed_credential(row) {
            Ok(credential) => credentials.push(credential),
            Err(error) => {
                let id = optional_string(row, "id").unwrap_or_else(|| format!("row {index}"));
                let detail = format!("{id}: {error}");
                undecodable_credentials.push(detail);
            }
        }
    }
    let mut grant_tuples = Vec::new();
    let mut undecodable_grants = Vec::new();
    if let Some(tuples) = result.get("grant_tuples") {
        let tuples = tuples
            .as_array()
            .ok_or_else(|| invalid_listing("grant_tuples is not an array"))?;
        for (index, tuple) in tuples.iter().enumerate() {
            match decode_listed_grant(tuple) {
                Ok(grant) => grant_tuples.push(grant),
                Err(error) => undecodable_grants.push(format!("grant tuple {index}: {error}")),
            }
        }
    }
    Ok(ScopedCredentialListing {
        credentials,
        undecodable_credentials,
        grant_tuples,
        undecodable_grants,
        view,
    })
}

#[cfg(any(feature = "transport", test))]
fn credential_get_request(raw_handle: &str, min_ttl_ms: Option<u64>, force_refresh: bool) -> Value {
    let mut params =
        serde_json::Map::from_iter([("handle".to_owned(), Value::String(raw_handle.to_owned()))]);
    if let Some(min_ttl_ms) = min_ttl_ms {
        params.insert("min_ttl_ms".to_owned(), Value::from(min_ttl_ms));
    }
    if force_refresh {
        params.insert("force_refresh".to_owned(), Value::Bool(true));
    }
    json!({
        "method": CREDENTIAL_GET_OP,
        "params": params,
    })
}

#[cfg(any(feature = "transport", test))]
fn credential_get_scoped_request(credential_id: &str, min_ttl_ms: Option<u64>) -> Value {
    let mut params = json!({ "credential_id": credential_id });
    if let Some(min_ttl_ms) = min_ttl_ms {
        params["min_ttl_ms"] = json!(min_ttl_ms);
    }
    json!({
        "method": CREDENTIAL_GET_SCOPED_OP,
        "params": params,
    })
}

#[cfg(any(feature = "transport", test))]
fn credential_report_auth_failure_request(
    credential_id: &str,
    record_version: u64,
    provider_status: u16,
) -> Value {
    json!({
        "method": CREDENTIAL_REPORT_AUTH_FAILURE_OP,
        "params": {
            "credential_id": credential_id,
            "provider_status": provider_status,
            "record_version": record_version,
        },
    })
}

#[cfg(feature = "transport")]
fn condition_params(
    credential_id: &str,
    record_version: u64,
    enrollment_token: Option<&str>,
) -> Value {
    let mut params = json!({ "credential_id": credential_id, "record_version": record_version });
    if let Some(enrollment_token) = enrollment_token {
        params["enrollment_token"] = json!(enrollment_token);
    }
    params
}

#[cfg(any(feature = "transport", test))]
fn credential_status_request(credential_id: &str) -> Value {
    json!({
        "method": CREDENTIAL_STATUS_OP,
        "params": { "credential_id": credential_id },
    })
}

#[cfg(any(feature = "transport", test))]
fn credential_sign_request(credential_id: &str, payload: &[u8]) -> Value {
    // CKCRED 3aaf0e3: sign is handle-less - authorized by the launch-nonce
    // principal against the grant table's sign authority, addressed by the
    // credential NAME. A handle here would be a bearer capability for a
    // signing key, the shape the handle-less revision exists to delete.
    json!({
        "method": CREDENTIAL_SIGN_OP,
        "params": {
            "credential_id": credential_id,
            "payload_b64": base64::engine::general_purpose::STANDARD.encode(payload),
        },
    })
}

#[cfg(any(feature = "transport", test))]
fn credential_public_key_request(credential_id: &str) -> Value {
    // The launch-nonce principal authorizes this named credential lookup; a
    // bearer capability handle must never cross the public-key request.
    json!({
        "method": CREDENTIAL_PUBLIC_KEY_OP,
        "params": { "credential_id": credential_id },
    })
}

#[cfg(any(feature = "transport", test))]
fn credential_seal_request(request: SealRequest<'_>) -> Value {
    // Addressed by credential NAME under the route principal's exact seal grant, like
    // sign. The vault refuses unknown parameters, so no enrollment token is sent, and
    // `phone` only when the caller asks for it.
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut sent = json!({
        "method": CREDENTIAL_SEAL_OP,
        "params": {
            "credential_id": request.credential_id,
            "recipient_public_key_b64": encode(request.recipient_public_key),
            "info_b64": encode(request.info),
            "aad_b64": encode(request.aad),
            "plaintext_b64": encode(request.plaintext),
        },
    });
    if let Some(phone) = request.phone {
        sent["params"]["phone"] = json!({
            "fingerprint": hex_bytes(phone.fingerprint),
            "psk_id": hex_bytes(&phone.psk_id),
        });
    }
    sent
}

/// Decodes a subc Error frame answering `route.open`.
pub fn decode_wire_error(bytes: &[u8]) -> CredentialResolverError {
    decode_wire_error_with(bytes, classify_route_open_error)
}

/// Decodes a subc Error frame received on an established route or watch.
pub fn decode_established_route_wire_error(flags: Flags, bytes: &[u8]) -> CredentialResolverError {
    decode_wire_error_with(bytes, |body| classify_established_route_error(flags, body))
}

fn decode_wire_error_with(
    bytes: &[u8],
    classify: impl FnOnce(ErrorBody) -> CredentialResolverError,
) -> CredentialResolverError {
    let value = serde_json::from_slice::<Value>(bytes).unwrap_or(Value::Null);
    let Some(code) = value.get("code").and_then(Value::as_str) else {
        return CredentialResolverError::transport(
            "credential service returned an invalid error frame",
        );
    };
    classify(ErrorBody {
        code: code.to_owned(),
        message: value
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("credential route refused the request")
            .to_owned(),
        detail: value.get("detail").cloned(),
    })
}

fn classify_route_open_error(body: ErrorBody) -> CredentialResolverError {
    // Error frames describe the route, not credential state. Honor the daemon's
    // recovery verdict instead of inferring it from the failure message.
    if subc_protocol::error_codes::is_retryable_route_open_refusal(&body) {
        CredentialResolverError {
            class: CredentialErrorClass::Transport,
            code: body.code,
            refusal: None,
            safe_message: body.message,
            retry_after_ms: None,
            reason: None,
            missing: None,
            established_route_dead: false,
            sdk_route_credit_exhausted: false,
            wire_class: None,
        }
    } else {
        CredentialResolverError::unclassified(body.code, body.message)
    }
}

fn classify_established_route_error(flags: Flags, body: ErrorBody) -> CredentialResolverError {
    let route_dead = subc_protocol::error_codes::is_established_route_dead(flags, &body.code);
    classify_established_route_verdict(body, route_dead)
}

fn classify_established_route_verdict(
    body: ErrorBody,
    route_dead: bool,
) -> CredentialResolverError {
    if route_dead {
        return CredentialResolverError {
            class: CredentialErrorClass::Transport,
            code: body.code,
            refusal: None,
            safe_message: body.message,
            retry_after_ms: None,
            reason: None,
            missing: None,
            established_route_dead: true,
            sdk_route_credit_exhausted: false,
            wire_class: None,
        };
    }
    // Keep the previous classification for errors that do not invalidate the route.
    classify_route_open_error(body)
}

/// Classify a credential refusal in a `result.error` member of a Response frame.
/// The broad class drives retry
/// behavior, while preserving the producer's code in the safe message lets an
/// operator distinguish a missing, revoked, or denied credential.
fn classify_error_value(value: &Value) -> CredentialResolverError {
    let class = value
        .get("class")
        .or_else(|| value.pointer("/error/class"))
        .or_else(|| value.pointer("/error/data/class"))
        .and_then(Value::as_str);
    let class = match class {
        Some("auth_required") => Some(CredentialErrorClass::AuthRequired),
        Some("credential_absent") => Some(CredentialErrorClass::CredentialAbsent),
        Some("unauthorized") => Some(CredentialErrorClass::Unauthorized),
        Some("permanent") => Some(CredentialErrorClass::Permanent),
        Some("transient") => Some(CredentialErrorClass::Transient),
        Some("context_overflow") => Some(CredentialErrorClass::ContextOverflow),
        _ => None,
    };
    let code_field = value
        .get("code")
        .or_else(|| value.pointer("/error/code"))
        .and_then(Value::as_str);
    let wire_class = class;
    // A missing record or authentication refusal requires operator repair, not
    // another signing attempt, even if a producer supplies a broad retry class.
    let class = match code_field {
        Some("not_found") => Some(CredentialErrorClass::CredentialAbsent),
        Some("auth_required") => Some(CredentialErrorClass::AuthRequired),
        _ => class,
    };
    if let Some(class) = class {
        let message = match code_field {
            Some(code) => format!("credential service rejected the request: {code}"),
            None => "credential service rejected the request".to_string(),
        };
        let mut error = CredentialResolverError::new(class, message);
        error.wire_class = wire_class;
        if class == CredentialErrorClass::Permanent {
            error.refusal = code_field.and_then(VaultRefusal::from_code);
        }
        return error;
    }
    let code = value
        .get("code")
        .or_else(|| value.pointer("/error/code"))
        .and_then(Value::as_str)
        .unwrap_or("credential_unclassified");
    let message = value
        .get("message")
        .or_else(|| value.pointer("/error/message"))
        .and_then(Value::as_str)
        .unwrap_or("credential service returned an unclassified error");
    CredentialResolverError::unclassified(code, message)
}

/// The route.open frame for the credential module. Reserved-principal identity
/// is carried in `consumer_identity`, not the bind parameters. The credential
/// service derives that principal by matching the launch nonce; if it is absent,
/// claustrum silently treats the caller as unscoped. Route opening must therefore
/// fail before scoped reads are reduced to an ambiguous `not_found`.
#[cfg(feature = "transport")]
fn route_open_body(consumer_module_id: &str) -> Result<Value, CredentialResolverError> {
    // The process-wide accessor, never the environment: after the first read
    // closes the pipe the daemon handed over, a second independent reader
    // would read whatever the process opened next at that descriptor number.
    let read = subc_os::launch_nonce()
        .map(|nonce| nonce.map(|nonce| nonce.value().to_owned()))
        .map_err(|error| error.to_string());
    Ok(route_open_body_with_nonce(
        consumer_module_id,
        &required_launch_nonce(read)?,
    ))
}

/// The nonce from a read of it, or an `AuthRequired` refusal when there is none or
/// it can't be read. The nonce is handed over once at launch, so a failed read does
/// not recover by retrying. Without the nonce the route would open unscoped, so the
/// caller must stop before sending anything; returning an error (never panicking)
/// lets a module process refuse cleanly and report why, instead of crashing.
#[cfg(feature = "transport")]
fn required_launch_nonce(
    read: Result<Option<String>, String>,
) -> Result<String, CredentialResolverError> {
    match read {
        Ok(Some(nonce)) if !nonce.trim().is_empty() => Ok(nonce),
        Ok(_) => Err(CredentialResolverError::new(
            CredentialErrorClass::AuthRequired,
            "credential consumer requires a non-empty launch nonce for the reserved principal",
        )),
        Err(error) => Err(CredentialResolverError::new(
            CredentialErrorClass::AuthRequired,
            format!(
                "credential consumer could not read the launch nonce for the reserved principal: {error}"
            ),
        )),
    }
}

#[cfg(feature = "transport")]
fn route_open_body_with_nonce(consumer_module_id: &str, launch_nonce: &str) -> Value {
    json!({
        "op": "route.open",
        "target": {
            "kind": "management_surface",
            "module_id": CREDENTIAL_MODULE_ID,
        },
        "identity": {
            "harness": consumer_module_id,
            "session": "campaign-credential-consumer",
        },
        "consumer_identity": {
            "module_id": consumer_module_id,
            "launch_nonce": launch_nonce,
        },
        "config": [],
    })
}

fn reply_result(mut value: Value) -> Result<Value, CredentialResolverError> {
    let result = match value.get_mut("result") {
        Some(result) => result.take(),
        None => value,
    };
    if result.get("error").is_some() {
        return Err(classify_error_value(&result));
    }
    Ok(result)
}

/// Decodes the canonical account ULID returned by `account.identity`.
pub fn decode_account_identity_reply(value: Value) -> Result<String, CredentialResolverError> {
    let result = reply_result(value)?;
    result
        .get("account")
        .and_then(Value::as_str)
        .filter(|value| {
            value.len() == 26
                && (b'0'..=b'7').contains(&value.as_bytes()[0])
                && value
                    .bytes()
                    .all(|byte| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&byte))
        })
        .map(str::to_owned)
        .ok_or_else(|| {
            CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                "account identity reply has no canonical account ULID",
            )
        })
}

fn valid_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push_str(&format!("{byte:02x}"));
    }
    encoded
}

/// The id the vault gives a public key: the first 8 bytes of its SHA-256, as hex. The
/// caller has checked that `public_key_hex` is lowercase hex of an even length.
fn key_id_of(public_key_hex: &str) -> String {
    let public_key_bytes = (0..public_key_hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&public_key_hex[index..index + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .expect("validated lowercase hex decodes");
    hex_bytes(&Sha256::digest(&public_key_bytes)[..8])
}

/// Decodes a `credential.sign` response, validating the Ed25519 signature shape.
pub fn decode_signature_reply(
    value: Value,
) -> Result<CredentialSignature, CredentialResolverError> {
    let result = reply_result(value)?;
    let signature_b64 = result
        .get("signature_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                "credential signing reply has no signature_b64",
            )
        })?;
    let signature = base64::engine::general_purpose::STANDARD
        .decode(signature_b64)
        .map_err(|_| {
            CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                "credential signing reply has invalid base64",
            )
        })?;
    if signature.len() != 64 {
        return Err(CredentialResolverError::new(
            CredentialErrorClass::InvalidResponse,
            "credential signing reply has a non-Ed25519 signature length",
        ));
    }
    let key_id = result
        .get("key_id")
        .and_then(Value::as_str)
        .filter(|value| valid_lower_hex(value, 16))
        .ok_or_else(|| {
            CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                "credential signing reply has no valid key_id",
            )
        })?;
    Ok(CredentialSignature {
        signature_hex: hex_bytes(&signature),
        key_id: key_id.to_owned(),
    })
}

/// Decodes a `credential.public_key` response, validating its public key and ID.
///
/// The reply is either an Ed25519 signing key or an X25519 KEM key. Both are 32
/// bytes, and the vault derives both kinds' `key_id` the same way (the first 8 bytes
/// of SHA-256 over the public key), so one length check and one key-id check cover
/// both. Any other `algorithm` is refused.
pub fn decode_public_key_reply(
    value: Value,
) -> Result<CredentialPublicKey, CredentialResolverError> {
    let result = reply_result(value)?;
    let public_key_hex = result
        .get("public_key_hex")
        .and_then(Value::as_str)
        .filter(|value| valid_lower_hex(value, 64))
        .ok_or_else(|| {
            CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                "credential public-key reply has no valid public_key_hex",
            )
        })?;
    let key_id = result
        .get("key_id")
        .and_then(Value::as_str)
        .filter(|value| valid_lower_hex(value, 16))
        .ok_or_else(|| {
            CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                "credential public-key reply has no valid key_id",
            )
        })?;
    if key_id != key_id_of(public_key_hex) {
        return Err(CredentialResolverError::new(
            CredentialErrorClass::InvalidResponse,
            "credential public-key reply key_id does not identify public_key_hex",
        ));
    }
    let algorithm = match result.get("algorithm").and_then(Value::as_str) {
        Some("ed25519") => PublicKeyAlgorithm::Ed25519,
        Some("x25519") => PublicKeyAlgorithm::X25519,
        _ => {
            return Err(CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                "credential public-key reply is neither Ed25519 nor X25519",
            ))
        }
    };
    Ok(CredentialPublicKey {
        public_key_hex: public_key_hex.to_owned(),
        key_id: key_id.to_owned(),
        algorithm,
    })
}

/// Decodes a `credential.seal` response: a 32-byte encapsulated key, a ciphertext at
/// least as long as the AEAD tag, and a key id in `credential.public_key` format.
pub fn decode_seal_reply(value: Value) -> Result<CredentialSeal, CredentialResolverError> {
    let result = reply_result(value)?;
    let invalid = |detail: &str| {
        CredentialResolverError::new(
            CredentialErrorClass::InvalidResponse,
            format!("credential seal reply {detail}"),
        )
    };
    let bytes = |field: &str| {
        let text = result
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(&format!("has no {field}")))?;
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .map_err(|_| invalid(&format!("has invalid base64 in {field}")))
    };
    let enc = bytes("enc_b64")?;
    if enc.len() != 32 {
        return Err(invalid("has a non-X25519 encapsulated key length"));
    }
    let ciphertext = bytes("ciphertext_b64")?;
    if ciphertext.len() < 16 {
        return Err(invalid("has a ciphertext shorter than the AEAD tag"));
    }
    let key_id = result
        .get("key_id")
        .and_then(Value::as_str)
        .filter(|value| valid_lower_hex(value, 16))
        .ok_or_else(|| invalid("has no valid key_id"))?;
    Ok(CredentialSeal {
        enc,
        ciphertext,
        key_id: key_id.to_owned(),
    })
}

/// Decodes a `credential.status` response without fetching credential material.
pub fn decode_credential_status_reply(
    value: Value,
) -> Result<CredentialStatus, CredentialResolverError> {
    let result = reply_result(value)?;
    let ready = result
        .get("ready")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                "credential status reply has no ready flag",
            )
        })?;
    let record_version = result
        .get("record_version")
        .map(decode_record_version)
        .transpose()?;
    Ok(CredentialStatus {
        ready,
        record_version,
        stale_pending: result
            .get("stale_pending")
            .map(|value| {
                value
                    .as_bool()
                    .ok_or_else(|| invalid_metadata("stale_pending is not a boolean"))
            })
            .transpose()?
            .unwrap_or(false),
        last_error_code: decode_optional_string(&result, "last_error_code")
            .map_err(invalid_metadata)?,
    })
}

fn invalid_metadata(detail: impl Into<String>) -> CredentialResolverError {
    CredentialResolverError::new(CredentialErrorClass::InvalidResponse, detail)
}

fn decode_record_version(value: &Value) -> Result<String, CredentialResolverError> {
    value
        .as_u64()
        .map(|version| version.to_string())
        .ok_or_else(|| invalid_metadata("record_version is not an unsigned integer"))
}

/// Decodes a `credential.get` or `credential.get_scoped` response into secret bytes.
pub fn decode_credential_reply(
    value: Value,
) -> Result<ResolvedCredential, CredentialResolverError> {
    let result = reply_result(value)?;
    let payload = match result.get("payload") {
        Some(Value::Array(payload)) => payload
            .iter()
            .map(|byte| {
                byte.as_u64()
                    .and_then(|byte| u8::try_from(byte).ok())
                    .ok_or_else(|| {
                        CredentialResolverError::new(
                            CredentialErrorClass::InvalidResponse,
                            "credential payload contains a non-byte value",
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => {
            return Err(CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                "credential reply has no opaque payload",
            ));
        }
    };
    let version = result
        .get("record_version")
        .ok_or_else(|| invalid_metadata("credential reply has no record version"))
        .and_then(decode_record_version)?;
    let expires_at_ms = match result.get("expires_at_ms") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_i64()
                .ok_or_else(|| invalid_metadata("expires_at_ms is not an integer"))?,
        ),
    };
    let mut credential = ResolvedCredential::new_with_identity(
        payload,
        version,
        expires_at_ms,
        decode_optional_string(&result, "account_id").map_err(invalid_metadata)?,
        decode_optional_string(&result, "email").map_err(invalid_metadata)?,
        decode_optional_string(&result, "org_name").map_err(invalid_metadata)?,
    );
    credential.project_id =
        decode_optional_string(&result, "project_id").map_err(invalid_metadata)?;
    credential.person_id =
        decode_optional_provider_id(&result, "person_id").map_err(invalid_metadata)?;
    credential.auth = decode_optional_auth(&result).map_err(invalid_metadata)?;
    credential.hosts = decode_optional_hosts(&result).map_err(invalid_metadata)?;
    credential.invalid_key = decode_optional_invalid_key(&result).map_err(invalid_metadata)?;
    credential.base_url = decode_optional_string(&result, "base_url").map_err(invalid_metadata)?;
    credential.headers = decode_optional_headers(&result).map_err(invalid_metadata)?;
    Ok(credential)
}

/// Decodes whether `credential.report_auth_failure` accepted the report.
pub fn decode_report_auth_failure_reply(value: Value) -> Result<bool, CredentialResolverError> {
    let result = value.get("result").unwrap_or(&value);
    if result.get("error").is_some() {
        return Err(classify_error_value(result));
    }
    result
        .get("accepted")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                "auth-failure report reply has no accepted value",
            )
        })
}

/// Decodes whether `credential.report_condition` accepted the report.
pub fn decode_report_condition_reply(value: Value) -> Result<bool, CredentialResolverError> {
    decode_condition_reply(value, "accepted")
}

/// Decodes whether `credential.clear_condition` removed a condition.
pub fn decode_clear_condition_reply(value: Value) -> Result<bool, CredentialResolverError> {
    decode_condition_reply(value, "cleared")
}

fn decode_condition_reply(value: Value, field: &str) -> Result<bool, CredentialResolverError> {
    reply_result(value)?
        .get(field)
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            CredentialResolverError::new(
                CredentialErrorClass::InvalidResponse,
                format!("credential condition reply has no boolean {field} value"),
            )
        })
}
#[cfg(test)]
mod contract_tests;

#[cfg(test)]
mod client_regressions;

#[cfg(test)]
mod condition_tests;

#[cfg(test)]
mod tests {
    #[test]
    fn account_identity_decoder_checks_the_ulid_and_preserves_refusals() {
        use super::*;

        let account = "01K00000000000000000000080";
        assert_eq!(
            decode_account_identity_reply(json!({"result":{"account":account}})).unwrap(),
            account
        );
        for malformed in [
            json!({}),
            json!({"account": 42}),
            json!({"account": "01K0"}),
            json!({"account": account.to_ascii_lowercase()}),
            json!({"account": format!("8{}", &account[1..])}),
            json!({"account": format!("{}I", &account[..25])}),
        ] {
            assert_eq!(
                decode_account_identity_reply(malformed).unwrap_err().class,
                CredentialErrorClass::InvalidResponse
            );
        }
        for (code, wire_class, expected) in [
            (
                "account_login_required",
                "auth_required",
                CredentialErrorClass::AuthRequired,
            ),
            (
                "not_found",
                "permanent",
                CredentialErrorClass::CredentialAbsent,
            ),
            ("store_error", "transient", CredentialErrorClass::Transient),
        ] {
            let err = decode_account_identity_reply(
                json!({"result":{"error":{"code":code,"class":wire_class}}}),
            )
            .unwrap_err();
            assert_eq!(err.class, expected);
            assert!(err.to_string().ends_with(code), "{err}");
        }
    }

    #[cfg(feature = "transport")]
    #[tokio::test]
    async fn account_identity_resolver_sends_only_an_empty_params_object() {
        use super::*;

        const ACCOUNT: &str = "01K00000000000000000000080";

        struct IdentityConsumer;
        impl CredentialConsumerConnection for IdentityConsumer {
            fn credential_request<'a>(
                &'a mut self,
                request: Value,
                operation: &'a str,
            ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
                Box::pin(async move {
                    assert_eq!(operation, "account.identity");
                    assert_eq!(request, json!({"method":"account.identity","params":{}}));
                    Ok(json!({"result":{"account":ACCOUNT}}))
                })
            }
        }

        let dials = Arc::new(AtomicUsize::new(0));
        let target = Arc::new(LiveCredentialGetTarget::new(
            Arc::new(DeadlineConnector {
                dials: dials.clone(),
            }),
            CREDENTIAL_CALL_DEADLINE,
        ));
        *target.consumer.lock().await = Some(Box::new(IdentityConsumer));
        let resolver = ClaustrumCredentialResolver::with_target(target, 0);
        assert_eq!(resolver.account_identity().await.unwrap(), ACCOUNT);
        assert_eq!(dials.load(Ordering::SeqCst), 0);
    }

    #[cfg(feature = "transport")]
    use std::sync::atomic::AtomicUsize;

    use super::*;

    /// A payload arrives as one JSON number per byte, so a copy of it is large.
    #[test]
    fn a_reply_gives_its_result_away_without_a_copy() {
        let bytes = |value: &Value| value["payload"].as_array().unwrap().as_ptr();
        let wrapped = json!({"result": {"payload": [1, 2, 3], "record_version": 1}});
        let before = bytes(&wrapped["result"]);
        let result = reply_result(wrapped).unwrap();
        assert_eq!(result, json!({"payload": [1, 2, 3], "record_version": 1}));
        assert_eq!(bytes(&result), before);

        let plain = json!({"payload": [1, 2, 3]});
        let before = bytes(&plain);
        assert_eq!(bytes(&reply_result(plain).unwrap()), before);
    }

    #[cfg(feature = "transport")]
    #[derive(Debug)]
    struct FakeCkcredTarget {
        script: Mutex<VecDeque<Result<Value, CredentialResolverError>>>,
        requests: Mutex<Vec<(String, Option<u64>, bool)>>,
        reports: Mutex<Vec<(String, u64, u16)>>,
    }

    #[cfg(feature = "transport")]
    impl CredentialGetTarget for FakeCkcredTarget {
        fn credential_get<'a>(
            &'a self,
            raw_handle: &'a str,
            min_ttl_ms: Option<u64>,
            force_refresh: bool,
        ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
            Box::pin(async move {
                self.requests
                    .lock()
                    .expect("fake CKCRED target poisoned")
                    .push((raw_handle.to_owned(), min_ttl_ms, force_refresh));
                self.script
                    .lock()
                    .expect("fake CKCRED target poisoned")
                    .pop_front()
                    .expect("fake CKCRED target script exhausted")
            })
        }

        fn credential_get_scoped<'a>(
            &'a self,
            credential_id: &'a str,
        ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
            Box::pin(async move {
                self.requests
                    .lock()
                    .expect("fake CKCRED target poisoned")
                    .push((credential_id.to_owned(), None, false));
                self.script
                    .lock()
                    .expect("fake CKCRED target poisoned")
                    .pop_front()
                    .expect("fake CKCRED target script exhausted")
            })
        }

        fn credential_get_scoped_with_min_ttl<'a>(
            &'a self,
            credential_id: &'a str,
            min_ttl_ms: u64,
        ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
            Box::pin(async move {
                self.requests
                    .lock()
                    .expect("fake CKCRED target poisoned")
                    .push((credential_id.to_owned(), Some(min_ttl_ms), false));
                self.script
                    .lock()
                    .expect("fake CKCRED target script exhausted")
                    .pop_front()
                    .expect("fake CKCRED target script exhausted")
            })
        }

        fn credential_report_auth_failure<'a>(
            &'a self,
            credential_id: &'a str,
            record_version: u64,
            provider_status: u16,
        ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
            Box::pin(async move {
                self.reports
                    .lock()
                    .expect("fake CKCRED target poisoned")
                    .push((credential_id.to_owned(), record_version, provider_status));
                self.script
                    .lock()
                    .expect("fake CKCRED target script exhausted")
                    .pop_front()
                    .expect("fake CKCRED target script exhausted")
            })
        }
    }

    #[cfg(feature = "transport")]
    #[derive(Debug)]
    struct DeadlineConnector {
        dials: Arc<AtomicUsize>,
    }

    #[cfg(feature = "transport")]
    impl CredentialConsumerConnector for DeadlineConnector {
        fn connect<'a>(
            &'a self,
        ) -> CredentialResolverFuture<
            'a,
            Result<Box<dyn CredentialConsumerConnection>, CredentialResolverError>,
        > {
            Box::pin(async move {
                let dial = self.dials.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(DeadlineConsumer { hangs: dial == 0 })
                    as Box<dyn CredentialConsumerConnection>)
            })
        }
    }

    #[cfg(feature = "transport")]
    struct DeadlineConsumer {
        hangs: bool,
    }

    #[cfg(feature = "transport")]
    impl CredentialConsumerConnection for DeadlineConsumer {
        fn credential_get<'a>(
            &'a mut self,
            _raw_handle: &'a str,
            _min_ttl_ms: Option<u64>,
            _force_refresh: bool,
        ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
            Box::pin(async { panic!("deadline fixture only supports scoped reads") })
        }

        fn credential_get_scoped<'a>(
            &'a mut self,
            _credential_id: &'a str,
            _min_ttl_ms: Option<u64>,
        ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
            Box::pin(async move {
                if self.hangs {
                    std::future::pending().await
                } else {
                    Ok(json!({
                        "payload": b"reconnected-secret".to_vec(),
                        "record_version": 2,
                    }))
                }
            })
        }

        fn credential_sign<'a>(
            &'a mut self,
            _credential_id: &'a str,
            _payload: &'a [u8],
        ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
            Box::pin(async { panic!("deadline fixture only supports scoped reads") })
        }

        fn credential_public_key<'a>(
            &'a mut self,
            _credential_id: &'a str,
        ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
            Box::pin(async { panic!("deadline fixture only supports scoped reads") })
        }
    }

    #[cfg(feature = "transport")]
    #[tokio::test(start_paused = true)]
    async fn silent_call_deadline_is_transport_rebuilds_and_releases_mutex_mutation_proof() {
        let dials = Arc::new(AtomicUsize::new(0));
        let deadline = Duration::from_millis(20);
        let target = Arc::new(LiveCredentialGetTarget::new(
            Arc::new(DeadlineConnector {
                dials: Arc::clone(&dials),
            }),
            deadline,
        ));
        let first_error = tokio::time::timeout(
            deadline.saturating_mul(3),
            target.credential_get_scoped("github_app:first"),
        )
        .await
        .expect("the scoped call's own timeout must fire")
        .expect_err("the silent first consumer must reach the whole-call deadline");
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        // Start the recovery call after the timeout so it has its own full budget.
        let second = tokio::time::timeout(
            deadline.saturating_mul(3),
            target.credential_get_scoped("github_app:second"),
        )
        .await
        .expect("a timed-out holder must release the consumer mutex")
        .expect("the rebuilt consumer must serve the second caller");
        assert_eq!(first_error.class, CredentialErrorClass::Transport);
        assert!(first_error.retryable());
        assert_eq!(
            first_error.to_string(),
            "credential_transport: credential.get_scoped timed out waiting for the credential route"
        );
        assert_eq!(second["payload"], json!(b"reconnected-secret".to_vec()));
        assert_eq!(
            dials.load(Ordering::SeqCst),
            2,
            "the deadline must clear the stale cached consumer before the next call"
        );
    }

    /// A caller with its own shorter limit drops the call after half a reply arrived. The
    /// next call must use a new connection: the old one still holds the other half.
    #[cfg(feature = "transport")]
    #[tokio::test]
    async fn a_call_dropped_in_the_middle_of_a_reply_leaves_no_connection_behind() {
        use tokio::{io::AsyncWriteExt, net::TcpListener};

        const CHANNEL: u16 = 7;
        const EPOCH: u32 = 3;

        struct SocketConnector(std::net::SocketAddr);
        impl CredentialConsumerConnector for SocketConnector {
            fn connect(
                &self,
            ) -> CredentialResolverFuture<
                '_,
                Result<Box<dyn CredentialConsumerConnection>, CredentialResolverError>,
            > {
                Box::pin(async move {
                    Ok(Box::new(ClaustrumConsumer {
                        stream: TcpStream::connect(self.0).await.unwrap(),
                        route_channel: CHANNEL,
                        route_epoch: EPOCH,
                        next_corr: 1,
                    })
                        as Box<dyn CredentialConsumerConnection>)
                })
            }
        }

        async fn reply_to(stream: &mut TcpStream) -> Vec<u8> {
            let request = read_frame(stream).await.unwrap().unwrap();
            let reply = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Interactive, false),
                CHANNEL,
                EPOCH,
                request.header.corr,
                serde_json::to_vec(&json!({"result": {"credentials": []}})).unwrap(),
            )
            .unwrap();
            let mut bytes = Vec::new();
            write_frame(&mut bytes, &reply).await.unwrap();
            bytes
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (half_sent, half_arrived) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let reply = reply_to(&mut first).await;
            first.write_all(&reply[..reply.len() / 2]).await.unwrap();
            half_sent.send(()).unwrap();
            let mut second = tokio::select! {
                accepted = listener.accept() => accepted.unwrap().0,
                // Ending here closes the first connection, so a call on it fails at once.
                Ok(Some(_)) = read_frame(&mut first) => return false,
            };
            let reply = reply_to(&mut second).await;
            second.write_all(&reply).await.unwrap();
            true
        });

        let target = LiveCredentialGetTarget::new(
            Arc::new(SocketConnector(address)),
            CREDENTIAL_CALL_DEADLINE,
        );
        tokio::select! {
            biased;
            result = target.credential_list_scoped() => panic!("half a reply answered: {result:?}"),
            arrived = half_arrived => arrived.unwrap(),
        }
        assert!(target.consumer.lock().await.is_none());

        let listing = target.credential_list_scoped().await;
        assert!(server.await.unwrap(), "the old connection was used again");
        assert_eq!(listing.unwrap(), json!({"result": {"credentials": []}}));
        assert!(
            target.consumer.lock().await.is_some(),
            "a complete answer keeps the connection"
        );
    }

    /// Two calls share the first route and both fail. The second failure comes after a third
    /// call has opened a new route, and must not throw that one away.
    #[cfg(feature = "transport")]
    #[tokio::test]
    async fn a_late_failure_on_a_replaced_route_keeps_the_new_one() {
        use tokio::sync::{mpsc, oneshot};

        type Answer = oneshot::Sender<Result<Value, CredentialResolverError>>;

        /// Hands each call to the test, with the number of its route.
        #[derive(Clone)]
        struct SharedRoute {
            number: usize,
            calls: mpsc::UnboundedSender<(usize, Answer)>,
        }
        impl CredentialConsumerConnection for SharedRoute {
            fn share(&self) -> Option<Box<dyn CredentialConsumerConnection>> {
                Some(Box::new(self.clone()))
            }
            fn credential_request<'a>(
                &'a mut self,
                _request: Value,
                _operation: &'a str,
            ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
                Box::pin(async move {
                    let (answer, answered) = oneshot::channel();
                    self.calls.send((self.number, answer)).unwrap();
                    answered.await.unwrap()
                })
            }
        }
        struct Routes {
            dials: AtomicUsize,
            calls: mpsc::UnboundedSender<(usize, Answer)>,
        }
        impl CredentialConsumerConnector for Routes {
            fn connect(
                &self,
            ) -> CredentialResolverFuture<
                '_,
                Result<Box<dyn CredentialConsumerConnection>, CredentialResolverError>,
            > {
                let number = self.dials.fetch_add(1, Ordering::SeqCst) + 1;
                let calls = self.calls.clone();
                Box::pin(async move {
                    Ok(Box::new(SharedRoute { number, calls })
                        as Box<dyn CredentialConsumerConnection>)
                })
            }
        }

        let (calls, mut called) = mpsc::unbounded_channel();
        let routes = Routes {
            dials: AtomicUsize::new(0),
            calls,
        };
        let target = Arc::new(LiveCredentialGetTarget::new(
            Arc::new(routes),
            CREDENTIAL_CALL_DEADLINE,
        ));
        let start = || {
            let target = Arc::clone(&target);
            tokio::spawn(async move { target.credential_list_scoped().await })
        };
        let lost = || Err(CredentialResolverError::transport("route lost"));

        let first = start();
        let (route, answer_first) = called.recv().await.unwrap();
        assert_eq!(route, 1);
        let second = start();
        let (route, answer_second) = called.recv().await.unwrap();
        assert_eq!(route, 1, "the second call starts while the first one waits");
        answer_first.send(lost()).unwrap();
        assert!(first.await.unwrap().unwrap_err().is_transport());

        let third = start();
        let (route, answer_third) = called.recv().await.unwrap();
        assert_eq!(route, 2, "a failed route is replaced");
        answer_second.send(lost()).unwrap();
        assert!(second.await.unwrap().unwrap_err().is_transport());

        let fourth = start();
        let (route, answer_fourth) = called.recv().await.unwrap();
        assert_eq!(route, 2, "the late failure belongs to the first route");
        for (answer, call) in [(answer_fourth, fourth), (answer_third, third)] {
            answer.send(Ok(json!({"ok": true}))).unwrap();
            assert_eq!(call.await.unwrap().unwrap(), json!({"ok": true}));
        }
    }

    #[cfg(feature = "transport")]
    #[tokio::test(start_paused = true)]
    async fn handle_and_seal_deadlines_include_the_queue_without_dialing() {
        let dials = Arc::new(AtomicUsize::new(0));
        let deadline = Duration::from_secs(5);
        let target = LiveCredentialGetTarget::new(
            Arc::new(DeadlineConnector {
                dials: dials.clone(),
            }),
            deadline,
        );
        let mut holder = target.consumer.lock().await;
        *holder = Some(Box::new(DeadlineConsumer { hangs: false }));
        let (get, seal) = tokio::time::timeout(deadline + Duration::from_millis(1), async {
            tokio::join!(
                target.credential_get("fixture-handle", None, false),
                target.credential_seal(SealRequest {
                    credential_id: "kem:fixture",
                    recipient_public_key: &[1; 32],
                    info: b"",
                    aad: b"",
                    plaintext: b"fixture",
                    phone: None,
                }),
            )
        })
        .await
        .expect("handle and seal must time out while the route is held");
        assert!(get.unwrap_err().is_transport());
        assert!(seal.unwrap_err().is_transport());
        assert!(holder.is_some());
        assert_eq!(dials.load(Ordering::SeqCst), 0);
    }

    #[cfg(feature = "transport")]
    #[tokio::test(start_paused = true)]
    async fn scoped_read_deadlines_expire_in_the_queue_without_clearing_the_held_route() {
        let dials = Arc::new(AtomicUsize::new(0));
        let deadline = Duration::from_secs(5);
        let target = LiveCredentialGetTarget::new(
            Arc::new(DeadlineConnector {
                dials: dials.clone(),
            }),
            deadline,
        );
        let mut holder = target.consumer.lock().await;
        *holder = Some(Box::new(DeadlineConsumer { hangs: false }));

        let results = tokio::time::timeout(deadline + Duration::from_millis(1), async {
            tokio::join!(
                target.credential_get_scoped("github_app:queued"),
                target.credential_get_scoped_with_min_ttl("github_app:queued", 1),
                target.credential_status("github_app:queued"),
                target.credential_list_scoped(),
            )
        })
        .await
        .expect("queued reads must time out while another caller still holds the route");
        for result in [results.0, results.1, results.2, results.3] {
            assert!(result.unwrap_err().is_transport());
        }
        assert!(holder.is_some());
        drop(holder);
        target
            .credential_get_scoped("github_app:later")
            .await
            .unwrap();
        assert_eq!(
            dials.load(Ordering::SeqCst),
            0,
            "the holder's route must be reused"
        );
    }

    #[cfg(feature = "transport")]
    #[tokio::test(start_paused = true)]
    async fn scoped_read_shares_one_deadline_between_connecting_and_calling() {
        #[derive(Debug)]
        struct SlowConnector(Duration);

        impl CredentialConsumerConnector for SlowConnector {
            fn connect(
                &self,
            ) -> CredentialResolverFuture<
                '_,
                Result<Box<dyn CredentialConsumerConnection>, CredentialResolverError>,
            > {
                Box::pin(async move {
                    tokio::time::sleep(self.0).await;
                    Ok(Box::new(DeadlineConsumer { hangs: true })
                        as Box<dyn CredentialConsumerConnection>)
                })
            }
        }

        let deadline = Duration::from_secs(5);
        for dial_time in [Duration::from_secs(3), Duration::from_secs(6)] {
            let target = LiveCredentialGetTarget::new(Arc::new(SlowConnector(dial_time)), deadline);
            let error = tokio::time::timeout(
                deadline + Duration::from_millis(1),
                target.credential_get_scoped("github_app:slow"),
            )
            .await
            .expect("dial and request must share one deadline")
            .unwrap_err();
            assert!(error.is_transport());
            assert!(target.consumer.lock().await.is_none());
        }
    }

    #[cfg(feature = "transport")]
    #[tokio::test]
    async fn live_shape_red_proof_retry_class_and_capability_redaction() {
        let raw_handle = "capability-handle-must-never-leak";
        let target = Arc::new(FakeCkcredTarget {
            script: Mutex::new(VecDeque::from([
                Err(CredentialResolverError::new(
                    CredentialErrorClass::Transport,
                    "credential service is temporarily unavailable",
                )),
                Ok(json!({
                    "result": {
                        "payload": b"api-secret".to_vec(),
                        "record_version": 7,
                        "expires_at_ms": 1234,
                    }
                })),
            ])),
            requests: Mutex::new(Vec::new()),
            reports: Mutex::new(Vec::new()),
        });
        let resolver = ClaustrumCredentialResolver::with_target(target.clone(), 2);

        let credential = resolver.resolve(raw_handle, Some(500), true).await.unwrap();
        assert_eq!(credential.expose(), b"api-secret");
        assert_eq!(credential.record_version, "7");
        assert_eq!(target.requests.lock().unwrap().len(), 2);
        assert!(!format!("{credential:?}").contains(raw_handle));

        let permanent = CredentialResolverError::new(
            CredentialErrorClass::Permanent,
            "credential service rejected the request",
        );
        assert!(!permanent.retryable());
        assert!(!permanent.to_string().contains(raw_handle));
    }

    #[test]
    fn wire_refusals_follow_the_daemon_recovery_verdict() {
        for (code, expected_back, retryable) in [
            ("unknown_module", None, false),
            ("unknown_channel", None, false),
            ("stale_route_epoch", None, false),
            ("missing_identity", None, false),
            ("future_refusal", None, false),
            ("module_warming", None, true),
            ("module_reloading", None, true),
            ("target_unavailable", Some(true), true),
            ("target_unavailable", Some(false), false),
            ("module_timeout", None, true),
        ] {
            let error = decode_wire_error(
                &serde_json::to_vec(&json!({
                    "code": code,
                    "message": format!("{code} 1"),
                    "detail": { "expected_back": expected_back },
                }))
                .unwrap(),
            );
            assert_eq!(error.retryable(), retryable, "{code} {expected_back:?}");
            assert!(error.to_string().contains(code), "verbatim code preserved");
        }
        // A Response refusal with an unknown code is not a transport verdict.
        let other = classify_error_value(&json!({"code": "weird_new_code"}));
        assert!(!other.is_transport());
    }

    #[test]
    fn ckcred_contract_red_proof_request_shape_and_error_capability_redaction() {
        let raw_handle = "raw-capability-token";
        assert_eq!(
            credential_get_request(raw_handle, Some(250), true),
            json!({
                "method": "credential.get",
                "params": {
                    "handle": raw_handle,
                    "min_ttl_ms": 250,
                    "force_refresh": true,
                }
            })
        );
        let credential_id = "github_app:scoped-agent";
        assert_eq!(
            credential_get_scoped_request(credential_id, None),
            json!({
                "method": "credential.get_scoped",
                "params": { "credential_id": credential_id },
            })
        );
        assert_eq!(
            credential_get_scoped_request(credential_id, Some(500)),
            json!({
                "method": "credential.get_scoped",
                "params": {
                    "credential_id": credential_id,
                    "min_ttl_ms": 500,
                },
            })
        );
        assert_eq!(
            credential_report_auth_failure_request(credential_id, 7, 401),
            json!({
                "method": "credential.report_auth_failure",
                "params": {
                    "credential_id": credential_id,
                    "provider_status": 401,
                    "record_version": 7,
                },
            })
        );
        assert_eq!(
            credential_status_request(credential_id),
            json!({
                "method": "credential.status",
                "params": { "credential_id": credential_id },
            })
        );
        // CKCRED 3aaf0e3: sign and public_key are handle-less - addressed by
        // credential NAME under principal authority, never a bearer handle
        // (the handle spelling was the pre-cutover wire and now refuses).
        let signing_credential = "signing:agent-assertion:1";
        assert_eq!(
            credential_sign_request(signing_credential, b"abc"),
            json!({
                "method": "credential.sign",
                "params": {
                    "credential_id": signing_credential,
                    "payload_b64": "YWJj",
                },
            })
        );
        assert_eq!(
            credential_public_key_request(signing_credential),
            json!({
                "method": "credential.public_key",
                "params": { "credential_id": signing_credential },
            })
        );
        let error = decode_credential_reply(json!({"result": {"error": {
            "class": "auth_required",
            "code": "needs_login",
            "message": format!("unknown handle {raw_handle}"),
        }}}))
        .unwrap_err();
        assert_eq!(error.class, CredentialErrorClass::AuthRequired);
        assert_eq!(error.code(), "credential_auth_required");
        assert!(!error.to_string().contains(raw_handle));
    }

    #[test]
    fn signing_replies_decode_exact_ed25519_material_and_reject_wrong_algorithm() {
        let signature = decode_signature_reply(json!({
            "result": {
                "signature_b64": base64::engine::general_purpose::STANDARD.encode([7_u8; 64]),
                "key_id": "0123456789abcdef",
            }
        }))
        .unwrap();
        assert_eq!(signature.signature_hex, "07".repeat(64));
        assert_eq!(signature.key_id, "0123456789abcdef");

        let public_key_hex = "ab".repeat(32);
        let public_key_bytes = [0xab_u8; 32];
        let key_id = hex_bytes(&Sha256::digest(public_key_bytes)[..8]);
        let public_key = decode_public_key_reply(json!({
            "result": {
                "public_key_hex": public_key_hex,
                "key_id": key_id,
                "algorithm": "ed25519",
            }
        }))
        .unwrap();
        assert_eq!(public_key.public_key_hex, "ab".repeat(32));
        assert_eq!(public_key.algorithm, PublicKeyAlgorithm::Ed25519);

        let error = decode_public_key_reply(json!({
            "result": {
                "public_key_hex": "ab".repeat(32),
                "key_id": hex_bytes(&Sha256::digest(public_key_bytes)[..8]),
                "algorithm": "rsa",
            }
        }))
        .unwrap_err();
        assert_eq!(error.class, CredentialErrorClass::InvalidResponse);
    }

    #[test]
    fn public_key_replies_type_x25519_and_refuse_unknown_algorithms_and_wrong_key_ids() {
        let public_key_bytes = [0xcd_u8; 32];
        let key_id = hex_bytes(&Sha256::digest(public_key_bytes)[..8]);
        let reply = |algorithm: &str, key_id: &str| {
            json!({
                "result": {
                    "public_key_hex": "cd".repeat(32),
                    "key_id": key_id,
                    "algorithm": algorithm,
                }
            })
        };

        let x25519 = decode_public_key_reply(reply("x25519", &key_id)).unwrap();
        assert_eq!(x25519.algorithm, PublicKeyAlgorithm::X25519);
        assert_eq!(x25519.algorithm.as_str(), "x25519");
        assert_eq!(x25519.public_key_hex, "cd".repeat(32));
        assert_eq!(x25519.key_id, key_id);
        let ed25519 = decode_public_key_reply(reply("ed25519", &key_id)).unwrap();
        assert_eq!(ed25519.algorithm, PublicKeyAlgorithm::Ed25519);

        // Only the two exact lowercase names the vault sends are keys this client knows
        // how to use; anything else, including a case variant, is a bad reply.
        for algorithm in ["rsa", "X25519", "Ed25519", ""] {
            assert_eq!(
                decode_public_key_reply(reply(algorithm, &key_id))
                    .unwrap_err()
                    .class,
                CredentialErrorClass::InvalidResponse,
                "{algorithm:?}"
            );
        }
        // A key id that does not identify the key is refused for both kinds, so an
        // X25519 reply gets the same binding check a signing key does.
        let wrong_key_id = hex_bytes(&Sha256::digest([0xab_u8; 32])[..8]);
        for algorithm in ["x25519", "ed25519"] {
            let error = decode_public_key_reply(reply(algorithm, &wrong_key_id)).unwrap_err();
            assert_eq!(error.class, CredentialErrorClass::InvalidResponse);
            assert!(
                error.to_string().contains("key_id does not identify"),
                "{algorithm}: {error}"
            );
        }
    }

    #[test]
    fn unknown_method_without_a_class_remains_unclassified_and_preserves_producer_details() {
        let error = decode_established_route_wire_error(
            Flags(0),
            br#"{"code":"unknown_method","message":"unknown method 'credential.put'"}"#,
        );
        assert_eq!(error.class, CredentialErrorClass::Unclassified);
        assert_eq!(error.code(), "unknown_method");
        assert!(!error.retryable());
        assert_ne!(error.class, CredentialErrorClass::Permanent);
        assert_eq!(
            error.to_string(),
            "unknown_method: unknown method 'credential.put'"
        );
    }

    #[test]
    fn error_shaped_success_reply_surfaces_the_typed_class_and_code() {
        // The vault answers a principal-bound handle miss as a SUCCESS frame
        // carrying result.error; demanding a payload from it laundered the
        // typed answer into invalid_response on the first live push fetch.
        let error = decode_credential_reply(json!({
            "result": { "error": { "class": "permanent", "code": "not_found" } }
        }))
        .expect_err("an error reply must not decode as a credential");
        assert_eq!(error.class, CredentialErrorClass::CredentialAbsent);
        assert!(
            error.to_string().contains("not_found"),
            "the producer's code must survive classification: {error}"
        );
        assert!(
            !error.to_string().contains("opaque payload"),
            "a typed refusal must never render as invalid_response: {error}"
        );
    }

    #[cfg(feature = "transport")]
    #[tokio::test]
    async fn scoped_transport_failure_returns_without_internal_retry_ladder_mutation_proof() {
        let credential_id = "github_app:bounded-agent";
        let target = Arc::new(FakeCkcredTarget {
            script: Mutex::new(VecDeque::from([
                Err(CredentialResolverError::transport(
                    "connection reset by peer",
                )),
                Ok(json!({
                    "payload": b"must-not-be-reached".to_vec(),
                    "record_version": 2,
                })),
            ])),
            requests: Mutex::new(Vec::new()),
            reports: Mutex::new(Vec::new()),
        });
        let resolver = ClaustrumCredentialResolver::with_target(target.clone(), 2);

        let error = resolver
            .get_scoped(credential_id)
            .await
            .expect_err("caller owns the scoped redial");

        assert_eq!(error.class, CredentialErrorClass::Transport);
        assert_eq!(target.requests.lock().unwrap().len(), 1);
    }

    #[cfg(feature = "transport")]
    #[tokio::test]
    async fn scoped_get_with_min_ttl_forwards_the_requested_bound() {
        let credential_id = "oauth:anthropic";
        let target = Arc::new(FakeCkcredTarget {
            script: Mutex::new(VecDeque::from([Ok(json!({
                "payload": b"served-token".to_vec(),
                "record_version": 4,
                "expires_at_ms": 1_900_000_000_000_i64,
            }))])),
            requests: Mutex::new(Vec::new()),
            reports: Mutex::new(Vec::new()),
        });
        let resolver = ClaustrumCredentialResolver::with_target(target.clone(), 0);

        let credential = resolver
            .get_scoped_with_min_ttl(credential_id, 300_000)
            .await
            .unwrap();

        assert_eq!(credential.expose(), b"served-token");
        assert_eq!(
            target.requests.lock().unwrap().as_slice(),
            &[(credential_id.to_owned(), Some(300_000), false)]
        );
    }

    #[cfg(feature = "transport")]
    #[tokio::test]
    async fn report_auth_failure_rejects_unsupported_status_before_sending() {
        let credential_id = "apikey:openrouter";
        let target = Arc::new(FakeCkcredTarget {
            script: Mutex::new(VecDeque::from([Ok(json!({
                "result": { "accepted": true }
            }))])),
            requests: Mutex::new(Vec::new()),
            reports: Mutex::new(Vec::new()),
        });
        let resolver = ClaustrumCredentialResolver::with_target(target.clone(), 0);

        let error = resolver
            .report_auth_failure(credential_id, 12, 429)
            .await
            .expect_err("only provider 401 and 403 statuses are sent");
        assert_eq!(error.class, CredentialErrorClass::Permanent);
        assert!(target.reports.lock().unwrap().is_empty());
    }

    #[cfg(feature = "transport")]
    #[tokio::test]
    async fn scoped_reads_use_the_credential_id_and_decode_the_record_directly() {
        let credential_id = "github_app:scoped-agent";
        let target = Arc::new(FakeCkcredTarget {
            script: Mutex::new(VecDeque::from([Ok(json!({
                "payload": b"-----BEGIN PRIVATE KEY-----\nscoped PEM\n-----END PRIVATE KEY-----".to_vec(),
                "record_version": 7,
            }))])),
            requests: Mutex::new(Vec::new()),
            reports: Mutex::new(Vec::new()),
        });
        let resolver = ClaustrumCredentialResolver::with_target(target.clone(), 0);

        let credential = resolver.get_scoped(credential_id).await.unwrap();

        assert_eq!(
            credential.expose(),
            b"-----BEGIN PRIVATE KEY-----\nscoped PEM\n-----END PRIVATE KEY-----"
        );
        assert_eq!(credential.record_version, "7");
        assert_eq!(
            target.requests.lock().unwrap().as_slice(),
            &[(credential_id.to_owned(), None, false)]
        );
    }

    #[cfg(feature = "transport")]
    #[test]
    fn route_open_body_omits_project_fields() {
        let body = route_open_body_with_nonce("prefrontal-core", "nonce-under-test");
        assert_eq!(
            body["identity"],
            json!({
                "harness": "prefrontal-core",
                "session": "campaign-credential-consumer",
            })
        );
        assert!(body.get("project_root").is_none());
        assert!(body.get("project_id").is_none());
    }

    #[cfg(feature = "transport")]
    #[test]
    fn route_open_body_carries_the_reserved_consumer_identity_when_the_nonce_is_present() {
        let body = route_open_body_with_nonce("prefrontal-core", "nonce-under-test");
        assert_eq!(
            body.pointer("/consumer_identity/module_id")
                .and_then(Value::as_str),
            Some("prefrontal-core"),
            "a supervised launch must ride the reserved principal"
        );
        assert_eq!(
            body.pointer("/consumer_identity/launch_nonce")
                .and_then(Value::as_str),
            Some("nonce-under-test")
        );
    }

    #[cfg(feature = "transport")]
    #[test]
    fn motor_credential_route_presents_its_launch_nonce() {
        let body = route_open_body_with_nonce("ck-motor", "motor-nonce");
        assert_eq!(body["op"], "route.open");
        assert_eq!(body["target"]["module_id"], "claustrum");
        assert_eq!(
            body["consumer_identity"],
            json!({"module_id":"ck-motor", "launch_nonce":"motor-nonce"})
        );
    }

    #[cfg(feature = "transport")]
    #[tokio::test]
    async fn signing_not_found_and_auth_required_are_terminal_without_retries() {
        struct TerminalTarget {
            code: &'static str,
            calls: AtomicUsize,
        }
        impl CredentialGetTarget for TerminalTarget {
            fn credential_get<'a>(
                &'a self,
                _: &'a str,
                _: Option<u64>,
                _: bool,
            ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
                panic!("signing must not read private credentials")
            }
            fn credential_sign<'a>(
                &'a self,
                _: &'a str,
                _: &'a [u8],
            ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
                Box::pin(async move {
                    self.calls.fetch_add(1, Ordering::SeqCst);
                    Err(classify_error_value(
                        &json!({"code":self.code, "class":"transient", "message":"do not log vault material"}),
                    ))
                })
            }
            fn credential_public_key<'a>(
                &'a self,
                _: &'a str,
            ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
                self.credential_sign("unused", b"")
            }
        }
        for (code, class) in [
            ("not_found", CredentialErrorClass::CredentialAbsent),
            ("auth_required", CredentialErrorClass::AuthRequired),
        ] {
            let target = Arc::new(TerminalTarget {
                code,
                calls: AtomicUsize::new(0),
            });
            let resolver = ClaustrumCredentialResolver::with_target(target.clone(), 2);
            assert_eq!(
                resolver
                    .sign("signing:ck-motor-ssh:1", b"challenge")
                    .await
                    .unwrap_err()
                    .class,
                class
            );
            assert_eq!(
                resolver
                    .public_key("signing:ck-motor-ssh:1")
                    .await
                    .unwrap_err()
                    .class,
                class
            );
            assert_eq!(target.calls.load(Ordering::SeqCst), 2);
            for wire in [
                json!({"code":code}),
                json!({"error":{"code":code}}),
                json!({"error":{"code":code,"class":"transient"}}),
            ] {
                let error = classify_error_value(&wire);
                assert_eq!(error.class, class);
                assert!(!error.retryable());
                assert!(!error.is_transport());
                assert!(!error.to_string().contains("do not log vault material"));
            }
        }
    }

    #[cfg(feature = "transport")]
    #[test]
    fn route_open_body_carries_prefrontal_routing_as_consumer_id() {
        let body = route_open_body_with_nonce("prefrontal-routing", "routing-nonce-under-test");

        assert_eq!(
            body.pointer("/consumer_identity/module_id")
                .and_then(Value::as_str),
            Some("prefrontal-routing")
        );
        assert_eq!(
            body.pointer("/identity/harness").and_then(Value::as_str),
            Some("prefrontal-routing")
        );
    }

    /// An absent, blank or unreadable nonce stops the route open instead of letting it
    /// through unscoped, and does so with an error the module can refuse with, not a
    /// panic that would take the module process down.
    #[cfg(feature = "transport")]
    #[test]
    fn route_open_body_requires_the_launch_nonce_for_the_reserved_principal() {
        assert_eq!(
            required_launch_nonce(Ok(Some("nonce".to_string()))).unwrap(),
            "nonce"
        );
        for read in [
            Ok(None),
            Ok(Some("  ".to_string())),
            Err("descriptor 3 is not open".to_string()),
        ] {
            let result = std::panic::catch_unwind(|| required_launch_nonce(read.clone()));
            let refusal = result
                .unwrap_or_else(|_| panic!("{read:?} panicked instead of refusing"))
                .expect_err("a missing nonce must not yield one");
            assert_eq!(
                refusal.class,
                CredentialErrorClass::AuthRequired,
                "{read:?}"
            );
            assert!(!refusal.retryable(), "{read:?}");
        }
    }

    #[test]
    fn list_scoped_request_sends_no_enrollment_token() {
        assert_eq!(
            credential_list_scoped_request(),
            json!({ "method": "credential.list_scoped", "params": {} })
        );
    }

    /// The reply shape is claustrum's `ListScopedResult` / `ListScopedCredential`
    /// serialization (credentials-module `read_surface.rs`): optional fields are
    /// omitted when absent, and the id is `id`, not `credential_id`. It is built
    /// from that struct, not captured from a live vault, because no principal of
    /// this repository yet holds a grant that lists Claude rows.
    #[test]
    fn list_scoped_reply_decodes_identity_rows_grants_and_view() {
        let listing = decode_list_scoped_reply(json!({
            "result": {
                "credentials": [
                    {
                        "id": "oauth:anthropic:team",
                        "categories": ["anthropic-native", "llm-provider"],
                        "type": "oauth",
                        "serves": ["anthropic"],
                        "refresh_adapter": "anthropic",
                        "state": "active",
                        "record_version": 227,
                        "operations": ["list"],
                        "account_id": "acct-1",
                        "email": "a@example.test"
                    },
                    {
                        "id": "apikey:artificial-analysis",
                        "categories": [],
                        "type": "apikey",
                        "serves": [],
                        "state": "active",
                        "record_version": 1,
                        "operations": ["read"]
                    }
                ],
                "grants": 1,
                "grant_tuples": [
                    {"selector_kind": "category", "selector": "anthropic-native", "operation": "list"}
                ],
                "view": "digest"
            }
        }))
        .expect("listing decodes");
        assert_eq!(listing.view, "digest");
        assert_eq!(listing.credentials.len(), 2);
        let claude = &listing.credentials[0];
        assert_eq!(claude.id, "oauth:anthropic:team");
        assert_eq!(claude.refresh_adapter.as_deref(), Some("anthropic"));
        assert_eq!(claude.account_id.as_deref(), Some("acct-1"));
        assert_eq!(claude.record_version, 227);
        assert_eq!(listing.credentials[1].account_id, None);
        assert_eq!(listing.credentials[1].refresh_adapter, None);
        assert_eq!(
            listing.grant_tuples,
            vec![ListedGrant {
                selector_kind: "category".into(),
                selector: "anthropic-native".into(),
                operation: "list".into(),
            }]
        );
    }

    #[test]
    fn list_scoped_reply_without_view_is_invalid_and_unreadable_rows_are_local() {
        let no_view = decode_list_scoped_reply(json!({ "result": { "credentials": [] } }))
            .expect_err("no view");
        assert_eq!(no_view.class, CredentialErrorClass::InvalidResponse);
        let no_id = decode_list_scoped_reply(json!({
            "result": { "credentials": [{ "state": "active" }], "view": "v" }
        }))
        .expect("row without id does not reject the listing");
        assert!(no_id.credentials.is_empty());
        assert_eq!(
            no_id.undecodable_credentials,
            ["row 0: id is not a non-empty string"]
        );
    }

    #[test]
    fn charge_basis_decodes_the_recorded_listing_and_tolerates_future_strings() {
        use ChargeBasis::{MeteredApi, SubscriptionIncluded, Unknown};
        use ChargeBasisSource::{Method, Override, Plan};
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/charge-basis-v1/scoped.json"
        ))
        .unwrap();
        let mut reply = fixtures["saved_copy"].clone();
        let listing = decode_list_scoped_reply(reply.clone()).unwrap();
        assert!(listing.undecodable_credentials.is_empty());
        for (suffix, basis, source) in [
            ("override", MeteredApi, Override),
            ("plan", SubscriptionIncluded, Plan),
            ("method", SubscriptionIncluded, Method),
            ("missing-plan", SubscriptionIncluded, Method),
            ("future", SubscriptionIncluded, Method),
            ("unknown", Unknown, ChargeBasisSource::Unknown),
        ] {
            let row = listing
                .credentials
                .iter()
                .find(|row| row.id.ends_with(&format!(":charge-basis-{suffix}")))
                .unwrap();
            assert_eq!(
                (row.charge_basis, row.charge_basis_source),
                (basis, source),
                "{suffix}"
            );
        }
        let first = &mut reply["result"]["credentials"][0];
        let first_id = first["id"].as_str().unwrap().to_owned();
        first["charge_basis"] = json!("future_basis");
        first["charge_basis_source"] = json!("future_source");
        let listing = decode_list_scoped_reply(reply).unwrap();
        let row = listing
            .credentials
            .iter()
            .find(|row| row.id == first_id)
            .unwrap();
        assert_eq!(
            (row.charge_basis, row.charge_basis_source),
            (Unknown, ChargeBasisSource::Unknown)
        );
    }

    /// Optional metadata sent as explicit null decodes as absent, so the row stays in
    /// the listing; a wrong type in the same field is still a row-local decode failure.
    #[test]
    fn list_scoped_reply_treats_explicit_null_optional_fields_as_absent() {
        let row = |extra: Value| {
            let mut row = json!({
                "id": "oauth:anthropic",
                "categories": ["llm-provider"],
                "type": "oauth",
                "serves": ["anthropic"],
                "state": "active",
                "record_version": 3,
                "operations": ["read"],
            });
            row.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            row
        };
        let listing = decode_list_scoped_reply(json!({
            "result": {
                "credentials": [
                    row(json!({
                        "provider_ids": null,
                        "auth_method": null,
                        "refresh_adapter": null,
                        "account_id": null,
                        "email": null,
                        "org_name": null,
                        "plan_tier": null,
                        "plan_tier_source": null,
                        "plan_tier_since_ms": null,
                        "org_id": null,
                        "github_app": null,
                    })),
                    row(json!({ "plan_tier": 20 })),
                ],
                "view": "v",
            }
        }))
        .expect("listing");
        assert_eq!(
            listing.credentials.len(),
            1,
            "{:?}",
            listing.undecodable_credentials
        );
        let listed = &listing.credentials[0];
        assert!(listed.provider_ids.is_empty());
        assert!(listed.plan_tier_since_ms.is_none());
        assert!(listed.org_id.is_none());
        assert!(listed.github_app.is_none());
        assert_eq!(
            (
                &listed.auth_method,
                &listed.refresh_adapter,
                &listed.account_id,
                &listed.email,
                &listed.org_name,
                &listed.plan_tier,
                &listed.plan_tier_source,
            ),
            (&None, &None, &None, &None, &None, &None, &None)
        );
        assert_eq!(
            listing.undecodable_credentials,
            ["oauth:anthropic: plan_tier is not a string"]
        );
    }
}
