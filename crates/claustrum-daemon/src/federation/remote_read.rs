//! The remote read: how this vault serves its own consumers a rotating login whose
//! home is another member's vault.
//!
//! A remote record (`remote_records`) holds no token and no refresh token. When a
//! consumer reads one, this vault asks the home for a short-lived access token over
//! `federation.remote_token`, opens the sealed reply with its own transfer key, checks
//! it, and serves it. The token lives only in memory, in a small cache. Its times are
//! counted from one moment to another on this machine alone: two machines' wall clocks
//! are never compared.
//!
//! What is here, in the order a read meets it:
//!
//! - **Cache residence and token lifetime.** A cached token is reused only before
//!   `t0 + min(300 s, recheck_in_ms)`, where `t0` is when the fetch was sent, and only
//!   while its conservative remaining life (`expires_in_ms − 60 s − (now − t0)`) is
//!   positive and covers the caller's `min_ttl_ms`. Measuring from the send time errs
//!   early, never late.
//! - **A computer that sleeps, a clock that is set.** The monotonic clock stands still
//!   while a Linux computer or a Mac sleeps, and the wall clock moves when a person sets
//!   it. So each time span is measured on both, and the longer one counts. If they differ
//!   by more than [`CLOCK_GAP_LIMIT_MS`], in either direction, the token is dropped and
//!   the home is asked again (see [`Moment`]).
//! - **Home demand.** The home is asked for the caller's `min_ttl_ms` plus 62.5 s (the
//!   60 s skew and this vault's 2.5 s budget), saturating rather than wrapping, so a
//!   reply the home considers fresh also passes the lifetime test here.
//! - **Single-flight.** Concurrent reads of one id share one fetch when they demand the
//!   same lifetime, keyed on (id, incarnation, cache generation, demand). A read with a
//!   smaller demand doesn't join: the home answers a demand that it can't meet with a
//!   refusal instead of a token, although the token would do for the other read. The
//!   generation moves on every failure report and every applied verdict that is not
//!   `active`, so no read joins a fetch started before either.
//! - **One repeated question.** When the home answers `home_unavailable`, the fetch asks it
//!   once more inside the same budget: a home whose provider needed longer than the home
//!   may take has the new token a moment later. No other answer is asked about again, and
//!   the fetch still has one sequence number and one result.
//! - **Result ordering.** Each fetch takes a sequence number when it is sent. The last
//!   fetch outcome moves only forward in sequence; the authoritative fields (the
//!   home's description, the state, the unresolved report and the cache) move only for
//!   a result with an authoritative effect whose sequence is above the last such one
//!   applied. A later transport failure therefore cannot hide an earlier verdict.
//! - **Reply validation.** A reply that fails validation changes nothing but the last
//!   fetch outcome and one diagnostic row: a cached token is still served until its
//!   normal expiry, and the record's state and description stay as they were.
//!
//! The consumer-facing answers and their stored effects follow the federation spec's
//! table, one [`Failure`] constructor per row. Every forwarded call finishes inside
//! [`CONSUMER_FACING_DEADLINE`], this vault's own lookups included, because the Rust
//! consumer client waits 3 s for the reply.
//!
//! The other surfaces on a remote id (`list_scoped`, `watch_scoped`, `status`) read only
//! this vault's own storage and never call the home.
//!
//! This file is compiled into the daemon and into the test-only library, so it depends
//! on nothing in the daemon outside `federation`.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use credentials_core::agent_secret::{validate_name, SecretError, SecretSender};
use credentials_core::audit::{AuthEventKind, ReporterSource};
use credentials_core::federation::{
    valid_member_id, NewRemoteRecord, RemoteHomeState, RemoteHomeSuccess, RemoteRecord,
    RemoteRecordSource, RemoteRecordWrite, MEMBER_ID_PREFIX,
};
use credentials_core::plan_detection::DetectedPlan;
use credentials_core::record::RecordIdentity;
use credentials_core::secret::Secret;
use credentials_core::store::{
    AuthEventPrincipal, AuthObservation, ConditionReport, EncryptedStore, SecretHomeRole,
    StoreOpError, SECRET_RELEASE_RECEIPT_LIFETIME_MS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::watch;

use super::ingress::{
    decode_peer_transfer_key, secret_call_sha256, Lookup, CALLOSUM_MODULE_ID, OP_CLEAR_CONDITION,
    OP_REMOTE_TOKEN, OP_REPORT_AUTH_FAILURE, OP_REPORT_CONDITION, OP_SECRET_REQUEST_FLOW_APPROVAL,
    OP_SECRET_REVOKE_FLOW_GRANTS, OP_SECRET_SSH_SIGN, OP_SECRET_TARGETS, OP_SECRET_USE,
    REMOTE_TOKEN_INFO, SECRET_RELEASE_INFO, SSH_SIGN_RELEASE_INFO,
};
use super::outbound::{
    is_permanent_callosum_class, management_surface, OutboundClient, OutboundError, RouteCall,
    CONSUMER_FACING_DEADLINE, SECRET_FORWARD_DEADLINE,
};

/// The skew allowance: a token is treated as expired this long before the home said.
pub const EXPIRY_SKEW_MS: i64 = 60_000;

/// What the home is asked for on top of the caller's own `min_ttl_ms`: the skew plus
/// this vault's end-to-end budget, so a token the home considers fresh enough also
/// passes this vault's lifetime test when it arrives.
pub const HOME_DEMAND_MARGIN_MS: i64 = EXPIRY_SKEW_MS + 2_500;

/// The longest a cached token is reused, in real time on this computer. It bounds a
/// token with no expiry, and it bounds how long a revoked grant on the home can still
/// be served from here.
pub const CACHE_RESIDENCE_CAP_MS: u64 = 300_000;

/// How far this vault's wall clock and its monotonic clock may move apart while a token is
/// kept. The network's time service corrects a clock by fractions of a second in five
/// minutes, so more than this means that the computer slept or that a person set the clock.
const CLOCK_GAP_LIMIT_MS: u64 = 5_000;

/// How much earlier than its leader's deadline a fetch gives up. The fetch then
/// records its own outcome and publishes it before any waiter's deadline fires, so a
/// call that runs out of time still leaves `last_fetch_outcome` saying why, and a read
/// arriving right after never joins a fetch that is about to fail.
const FLIGHT_PUBLISH_MARGIN: Duration = Duration::from_millis(50);

/// The outbound client's binding-cache key for callosum. The same key the home side
/// uses, so both reuse one route to callosum.
const CALLOSUM_ROUTE_KEY: &str = "callosum";

/// The longest home `Error` frame code copied into a diagnostic row. A longer or
/// stranger code is recorded as `unrecognised`, so a peer cannot write text here.
const MAX_DIAGNOSTIC_CODE_LEN: usize = 48;

/// The demand this vault forwards to the home for a caller's `min_ttl_ms`: zero for an
/// absent or negative value, plus [`HOME_DEMAND_MARGIN_MS`], saturating at `i64::MAX`
/// so no wrapped (negative) demand can reach the home.
pub fn home_demand(min_ttl_ms: Option<i64>) -> i64 {
    min_ttl_ms
        .unwrap_or(0)
        .max(0)
        .saturating_add(HOME_DEMAND_MARGIN_MS)
}

/// The management-surface module a member's vault is reached at through callosum:
/// `fed:<fp>:claustrum`, with the fingerprint from the member id.
pub fn fed_provider_module(member_id: &str) -> String {
    let fingerprint = member_id
        .strip_prefix(MEMBER_ID_PREFIX)
        .unwrap_or(member_id);
    format!("fed:{fingerprint}:claustrum")
}

// ---------------------------------------------------------------------------------
// Answers
// ---------------------------------------------------------------------------------

/// A refusal this vault answers its consumer with: the `{code, class}` every read
/// refusal carries, plus `remedy_member` when a setup fault names the member whose
/// operator must fix it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRefusal {
    pub code: &'static str,
    pub class: &'static str,
    pub remedy_member: Option<String>,
}

#[derive(Serialize)]
struct RefusalBody<'a> {
    code: &'a str,
    class: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    remedy_member: Option<&'a str>,
}

impl RemoteRefusal {
    fn new(code: &'static str, class: &'static str) -> Self {
        Self {
            code,
            class,
            remedy_member: None,
        }
    }

    fn remedy(mut self, member: Option<String>) -> Self {
        self.remedy_member = member;
        self
    }

    /// The `error` member of a refusal reply. Built from a struct in the field order
    /// the local read surface uses, so a `not_found` here is the same bytes as a local
    /// one.
    pub fn body(&self) -> Value {
        serde_json::to_value(RefusalBody {
            code: self.code,
            class: self.class,
            remedy_member: self.remedy_member.as_deref(),
        })
        .unwrap_or_else(|_| json!({ "code": self.code, "class": self.class }))
    }
}

/// A token this vault serves its consumer, in the local `get_scoped` shape.
#[derive(Clone, PartialEq, Eq)]
pub struct RemoteGet {
    pub payload: Vec<u8>,
    /// This vault's wall clock when the fetch was sent, plus the home's
    /// `expires_in_ms`; absent for a token with no expiry.
    pub expires_at_ms: Option<i64>,
    /// The home's `record_version`.
    pub record_version: u64,
    /// Adapter returned in the same reply as this token, for local host lookup.
    pub(crate) refresh_adapter: Option<String>,
    pub project_id: Option<String>,
    pub account_id: Option<String>,
    pub email: Option<String>,
    pub org_name: Option<String>,
}

impl std::fmt::Debug for RemoteGet {
    // The payload is the access token; it never belongs in a log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteGet")
            .field("payload", &"<redacted>")
            .field("expires_at_ms", &self.expires_at_ms)
            .field("record_version", &self.record_version)
            .field("project_id", &self.project_id)
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

/// What a remote read answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteAnswer {
    Served(RemoteGet),
    Refused(RemoteRefusal),
}

// ---------------------------------------------------------------------------------
// The consumer table
// ---------------------------------------------------------------------------------

/// What a fetch outcome does to the stored record besides `last_fetch_outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    /// Changes nothing but `last_fetch_outcome`.
    OutcomeOnly,
    /// Sets `last_home_state` to this state and `last_home_error` to the code, drops
    /// the cache and moves the generation.
    State(RemoteHomeState),
}

/// A failed fetch: the consumer's answer, its stored effect, and the diagnostic row it
/// writes on this vault, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Failure {
    refusal: RemoteRefusal,
    effect: Effect,
    diagnostic: Option<String>,
    /// A control refusal keeps its wire code in status without exposing it to consumers.
    wire_outcome: Option<String>,
}

impl Failure {
    fn outcome_only(refusal: RemoteRefusal) -> Self {
        Self {
            refusal,
            effect: Effect::OutcomeOnly,
            diagnostic: None,
            wire_outcome: None,
        }
    }

    fn state(refusal: RemoteRefusal, state: RemoteHomeState) -> Self {
        Self {
            refusal,
            effect: Effect::State(state),
            diagnostic: None,
            wire_outcome: None,
        }
    }

    fn noting(mut self, diagnostic: impl Into<String>) -> Self {
        self.diagnostic = Some(diagnostic.into());
        self
    }

    /// Unreachable, partition, deadline, the end-to-end budget spent, or a retry-safe
    /// or outcome-unknown callosum class.
    fn home_unreachable() -> Self {
        Self::outcome_only(RemoteRefusal::new("home_unreachable", "transient"))
    }

    /// The home could not finish (its pairing lookup failed, or its refresh is still
    /// running past its budget), or answered with an `Error` frame.
    fn home_unavailable() -> Self {
        Self::outcome_only(RemoteRefusal::new("home_unavailable", "transient"))
    }

    /// A permanent callosum class: the route itself is misconfigured.
    fn federation_setup_invalid() -> Self {
        Self::outcome_only(RemoteRefusal::new("federation_setup_invalid", "permanent"))
    }

    /// This vault's own transfer key or self id is absent.
    fn transfer_key_missing(self_id: Option<String>) -> Self {
        Self::outcome_only(RemoteRefusal::new("transfer_key_missing", "permanent").remedy(self_id))
    }

    /// This vault has no announced key for the home.
    fn home_key_missing(home: &str) -> Self {
        Self::outcome_only(
            RemoteRefusal::new("remote_setup_incomplete", "permanent").remedy(Some(home.into())),
        )
    }

    /// The sealed reply would not open: aad, key or info mismatch.
    fn seal_invalid() -> Self {
        Self::state(
            RemoteRefusal::new("remote_seal_invalid", "permanent"),
            RemoteHomeState::NeedsReauth,
        )
        .noting("remote_seal_invalid")
    }

    /// The opened reply failed validation. Outcome only, by design: one bad reply must
    /// not change the record's state, its description or the cache.
    fn reply_invalid(why: &str) -> Self {
        Self::outcome_only(RemoteRefusal::new("remote_reply_invalid", "permanent"))
            .noting(format!("remote_reply_invalid:{why}"))
    }

    fn store_error() -> Self {
        Self::outcome_only(RemoteRefusal::new("store_error", "transient"))
    }
}

/// The code a fetch outcome is stored under in `last_fetch_outcome`.
fn outcome_code(fetched: &Fetched) -> &str {
    match fetched {
        Fetched::Token(_) => "ok",
        Fetched::Failed(failure) => failure
            .wire_outcome
            .as_deref()
            .unwrap_or(failure.refusal.code),
    }
}

/// A peer-chosen code, reduced to something safe to store: lowercase ASCII, digits and
/// `_` only, bounded, else `unrecognised`.
fn diagnostic_code(code: &str) -> &str {
    let safe = !code.is_empty()
        && code.len() <= MAX_DIAGNOSTIC_CODE_LEN
        && code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if safe {
        code
    } else {
        "unrecognised"
    }
}

/// The home's key in an answer to `callosum.peer_keys_read`.
fn home_key_in(answer: &Value, home: &str) -> Result<super::ingress::PeerKey, Failure> {
    match decode_peer_transfer_key(answer, home) {
        Lookup::Found(key) => Ok(key),
        Lookup::Absent => Err(Failure::home_key_missing(home)),
        Lookup::Unavailable => Err(Failure::home_unreachable()),
    }
}

fn map_outbound_error(error: OutboundError) -> Failure {
    match error {
        OutboundError::Refused { code, .. } => {
            let mut failure = map_frame_code(&code);
            failure.wire_outcome = Some(diagnostic_code(&code).to_string());
            failure
        }
        OutboundError::ModuleRefused { code, .. } => map_frame_code(&code),
        OutboundError::Unavailable(_) => Failure::home_unreachable(),
    }
}

/// Why the copy that a call began with isn't there any more. If its login went to another
/// computer meanwhile, the caller is told to come back: its next call finds the new copy, or
/// the login itself.
fn copy_is_gone(store: &EncryptedStore, record: &RemoteRecord) -> RemoteRefusal {
    let went_on = record.source == RemoteRecordSource::HomeWatch
        && store
            .copy_went_on(&record.credential_id, &record.home_member)
            .unwrap_or(false);
    if went_on {
        RemoteRefusal::new(credentials_core::store::CREDENTIAL_MOVING, "transient")
    } else {
        RemoteRefusal::new("not_found", "permanent")
    }
}

/// Map the home's `{code, class, remedy_member?}` refusal of a token fetch to this
/// vault's answer and stored effect.
fn map_home_refusal(error: &Value, home: &str, self_id: &str) -> Failure {
    let code = error.get("code").and_then(Value::as_str).unwrap_or("");
    match code {
        // Unknown id, no current-pairing grant, ineligible, projection refused, a home
        // id that is not the home's, or a refused harness on a gate-off home.
        "not_found" => Failure::state(
            RemoteRefusal::new("not_found", "permanent"),
            RemoteHomeState::NeedsReauth,
        ),
        // Every read while the home record stays `needs_reauth`.
        "needs_reauth" => Failure::state(
            RemoteRefusal::new("needs_reauth", "auth_required").remedy(Some(home.into())),
            RemoteHomeState::NeedsReauth,
        ),
        "corrupt" => Failure::state(
            RemoteRefusal::new("corrupt", "permanent"),
            RemoteHomeState::Corrupt,
        ),
        // The same code and class a local read answers; nothing authoritative.
        "refresh_failed" => {
            Failure::outcome_only(RemoteRefusal::new("refresh_failed", "transient"))
        }
        "refresh_unsupported" => {
            Failure::outcome_only(RemoteRefusal::new("refresh_unsupported", "permanent"))
        }
        "vault_locked" => Failure::outcome_only(RemoteRefusal::new("vault_locked", "transient")),
        "store_error" => Failure::outcome_only(RemoteRefusal::new("store_error", "transient")),
        // The login is moving from its home to another computer. Nothing is wrong with it.
        credentials_core::store::CREDENTIAL_MOVING => Failure::outcome_only(RemoteRefusal::new(
            credentials_core::store::CREDENTIAL_MOVING,
            "transient",
        )),
        "ttl_unsatisfiable" => {
            Failure::outcome_only(RemoteRefusal::new("ttl_unsatisfiable", "context_overflow"))
        }
        "home_unavailable" => Failure::home_unavailable(),
        // A setup fault names who must fix it. The home names itself (no transfer key
        // or self id) or names the requester as it attested it, which is this vault's
        // real member id even when this vault's own self id is wrong, so anything
        // other than the home is this vault's to fix.
        "remote_setup_incomplete" => {
            let named = error
                .get("remedy_member")
                .and_then(Value::as_str)
                .filter(|member| valid_member_id(member));
            let remedy = match named {
                Some(member) if member == home => home.to_string(),
                Some(member) => member.to_string(),
                None => self_id.to_string(),
            };
            Failure::state(
                RemoteRefusal::new("remote_setup_incomplete", "permanent").remedy(Some(remedy)),
                RemoteHomeState::NeedsReauth,
            )
        }
        // A code this vault does not know is never a credential verdict.
        other => {
            Failure::home_unavailable().noting(format!("home_refusal:{}", diagnostic_code(other)))
        }
    }
}

/// Classify a frame-level answer that is not the home's own reply: a callosum refusal
/// (`fed_*`) or an `Error` frame from the home (for example `unknown_method` from a
/// home that predates federation).
fn map_frame_code(code: &str) -> Failure {
    if code.starts_with("fed_") {
        if is_permanent_callosum_class(code) {
            Failure::federation_setup_invalid()
        } else {
            Failure::home_unreachable()
        }
    } else {
        Failure::home_unavailable().noting(format!("home_error_frame:{}", diagnostic_code(code)))
    }
}

// ---------------------------------------------------------------------------------
// Wire bodies
// ---------------------------------------------------------------------------------

/// The token `aad`, serialized once by this vault, fields in this order. The exact
/// bytes travel with the request and the reply is opened over the same bytes.
#[derive(Serialize)]
struct TokenAad<'a> {
    credential_id: &'a str,
    requester: &'a str,
    home: &'a str,
    nonce: &'a str,
    recipient_key_id: &'a str,
}

/// The sealed plaintext of a home reply. Unknown fields are refused: a field this
/// vault does not expect (a refresh token, an `oauth` struct) is a reply it must not
/// trust, whatever else it carries.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireTokenReply {
    payload: String,
    #[serde(default)]
    expires_in_ms: Option<i64>,
    #[serde(default)]
    recheck_in_ms: Option<i64>,
    record_version: u64,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    identity: RecordIdentity,
    // Seeds this vault's own category set for the id once, at `remote add`; a read
    // ignores it.
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    refresh_adapter: Option<String>,
    #[serde(default)]
    detected_plan: Option<DetectedPlan>,
}

/// A validated home reply, held in memory only.
#[derive(Clone, PartialEq, Eq)]
struct TokenReply {
    payload: String,
    expires_in_ms: Option<i64>,
    recheck_in_ms: Option<i64>,
    record_version: u64,
    project_id: Option<String>,
    account_id: Option<String>,
    identity: RecordIdentity,
    /// The home's categories, kept only to seed `remote add`.
    categories: Vec<String>,
    refresh_adapter: Option<String>,
    detected_plan: Option<DetectedPlan>,
}

impl std::fmt::Debug for TokenReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenReply")
            .field("payload", &"<redacted>")
            .field("expires_in_ms", &self.expires_in_ms)
            .field("recheck_in_ms", &self.recheck_in_ms)
            .field("record_version", &self.record_version)
            .finish_non_exhaustive()
    }
}

/// A get-projection value (`project_id`, `account_id`) is display metadata a consumer
/// copies into its own config, so it gets the same bounds as a stored identity label.
fn valid_projection_value(value: &str) -> bool {
    RecordIdentity {
        account_id: Some(value.to_string()),
        email: None,
        org_name: None,
        ..Default::default()
    }
    .validate()
    .is_ok()
}

/// Check one opened reply before anything is stored, cached or served from it: a
/// non-empty payload, a valid identity and get projection, a valid plan tier, an
/// adapter this vault registers, and non-negative durations.
fn validate_reply(
    reply: WireTokenReply,
    adapters: &BTreeSet<String>,
) -> Result<TokenReply, &'static str> {
    if reply.payload.is_empty() {
        return Err("empty_payload");
    }
    if reply.identity.validate().is_err() {
        return Err("identity");
    }
    if reply
        .project_id
        .iter()
        .chain(reply.account_id.iter())
        .any(|value| !valid_projection_value(value))
    {
        return Err("projection");
    }
    if reply
        .detected_plan
        .as_ref()
        .and_then(|plan| plan.tier.as_deref())
        .is_some_and(|tier| !credentials_core::plan_tier::valid_plan_tier(tier))
    {
        return Err("plan_tier");
    }
    match reply.refresh_adapter.as_deref() {
        Some(adapter) if adapters.contains(adapter) => {}
        _ => return Err("refresh_adapter"),
    }
    if reply.expires_in_ms.is_some_and(|ms| ms < 0) || reply.recheck_in_ms.is_some_and(|ms| ms < 0)
    {
        return Err("duration");
    }
    Ok(TokenReply {
        payload: reply.payload,
        expires_in_ms: reply.expires_in_ms,
        recheck_in_ms: reply.recheck_in_ms,
        record_version: reply.record_version,
        project_id: reply.project_id,
        account_id: reply.account_id,
        identity: reply.identity,
        categories: reply.categories,
        refresh_adapter: reply.refresh_adapter,
        detected_plan: reply.detected_plan,
    })
}

/// The outcome of one fetch.
#[derive(Debug, Clone)]
enum Fetched {
    Token(Arc<TokenReply>),
    Failed(Failure),
}

// ---------------------------------------------------------------------------------
// Per-id state
// ---------------------------------------------------------------------------------

/// One moment on both clocks of this computer.
///
/// Neither clock alone tells how much real time has passed. The monotonic one stands still
/// while a Linux computer or a Mac sleeps, and the wall clock is moved by whoever sets it.
#[derive(Debug, Clone, Copy)]
struct Moment {
    mono: u64,
    wall: i64,
}

impl Moment {
    /// The milliseconds from this moment to `now`: the longer of what the two clocks say, so
    /// even a short sleep counts. `None` when they differ by more than
    /// [`CLOCK_GAP_LIMIT_MS`]. Then the computer slept, or its clock was set forward or back,
    /// and an expiry worked out from the old wall time may be wrong, too.
    fn elapsed_ms(self, now: Self) -> Option<i64> {
        let mono = i64::try_from(now.mono.saturating_sub(self.mono)).unwrap_or(i64::MAX);
        let wall = now.wall.saturating_sub(self.wall);
        (wall.abs_diff(mono) <= CLOCK_GAP_LIMIT_MS).then(|| wall.max(mono))
    }
}

/// A cached token and the moment its fetch was sent at.
#[derive(Debug, Clone)]
struct CacheEntry {
    reply: Arc<TokenReply>,
    t0: Moment,
}

/// Whether a reply may be served `elapsed_ms` after its fetch was sent to a caller
/// demanding `min_ttl_ms`: its conservative remaining life,
/// `expires_in_ms − skew − elapsed_ms`, must be positive and at least the demand. A token
/// with no expiry passes.
fn lifetime_ok(reply: &TokenReply, elapsed_ms: i64, min_ttl_ms: i64) -> bool {
    let Some(expires_in_ms) = reply.expires_in_ms else {
        return true;
    };
    let left = expires_in_ms
        .saturating_sub(EXPIRY_SKEW_MS)
        .saturating_sub(elapsed_ms);
    left > 0 && left >= min_ttl_ms
}

impl CacheEntry {
    /// Whether the entry may be served now to a caller demanding `min_ttl_ms`.
    fn usable(&self, now: Moment, min_ttl_ms: i64) -> bool {
        self.t0.elapsed_ms(now).is_some_and(|elapsed_ms| {
            self.resident(elapsed_ms) && lifetime_ok(&self.reply, elapsed_ms, min_ttl_ms)
        })
    }

    /// Whether the entry may still be reused `elapsed_ms` after its fetch was sent: before
    /// `min(300 s, recheck_in_ms)`.
    fn resident(&self, elapsed_ms: i64) -> bool {
        let window = self
            .reply
            .recheck_in_ms
            .map_or(CACHE_RESIDENCE_CAP_MS, |recheck| {
                u64::try_from(recheck)
                    .unwrap_or(0)
                    .min(CACHE_RESIDENCE_CAP_MS)
            });
        u64::try_from(elapsed_ms).unwrap_or(0) < window
    }
}

fn served(reply: &TokenReply, t0_wall: i64) -> RemoteGet {
    RemoteGet {
        payload: reply.payload.as_bytes().to_vec(),
        expires_at_ms: reply
            .expires_in_ms
            .map(|expires_in_ms| t0_wall.saturating_add(expires_in_ms)),
        record_version: reply.record_version,
        refresh_adapter: reply.refresh_adapter.clone(),
        project_id: reply.project_id.clone(),
        account_id: reply.account_id.clone(),
        email: reply.identity.email.clone(),
        org_name: reply.identity.org_name.clone(),
    }
}

/// One finished fetch, as its waiters see it.
#[derive(Debug)]
struct FlightResult {
    fetched: Fetched,
    t0: Moment,
}

/// A fetch in progress that later readers may join.
struct Flight {
    seq: u64,
    generation: u64,
    /// The lifetime asked of the home. Only a read that asks for the same one joins.
    demand: i64,
    /// When the fetch began. If the computer has slept since then, no later read joins,
    /// because the token of this fetch will be refused.
    t0: Moment,
    done: watch::Receiver<Option<Arc<FlightResult>>>,
    /// Set as soon as the home has answered `home_unavailable` once. The result comes only
    /// after its outcome is stored, so a read that runs out of time first looks here.
    home_busy: Arc<AtomicBool>,
}

/// Everything this vault keeps in memory for one remote id. Reset when the stored
/// incarnation changes (the id was removed and added again).
struct IdState {
    incarnation: String,
    generation: u64,
    next_seq: u64,
    /// The sequence of the last fetch whose outcome was recorded.
    last_outcome_seq: u64,
    /// The sequence of the last fetch whose authoritative effect was applied.
    last_auth_seq: u64,
    cache: Option<CacheEntry>,
    flights: Vec<Flight>,
    /// How many verdicts other than `active` have been applied, and the last one. A
    /// waiter compares the count with the one it saw when it joined, so a verdict
    /// applied while it waited wins over the result it was waiting for.
    verdicts: u64,
    last_verdict: Option<RemoteRefusal>,
}

impl IdState {
    fn idle(&self) -> bool {
        self.cache.is_none() && self.flights.is_empty()
    }

    /// Forget fetches whose task ended without a result. A finished fetch leaves the list
    /// before it gives out its result, so one still here whose sender is gone never will.
    fn drop_dead_flights(&mut self) {
        self.flights
            .retain(|flight| flight.done.has_changed().is_ok());
    }

    fn new(incarnation: &str) -> Self {
        Self {
            incarnation: incarnation.to_string(),
            generation: 0,
            next_seq: 1,
            last_outcome_seq: 0,
            last_auth_seq: 0,
            cache: None,
            flights: Vec::new(),
            verdicts: 0,
            last_verdict: None,
        }
    }
}

type IdSlot = Arc<tokio::sync::Mutex<IdState>>;

/// Keeps the slot in the map while a fetch, report or waiter still needs its
/// ordering state, including while the task is suspended or being cancelled.
#[derive(Clone)]
struct IdLease {
    reader: Arc<RemoteReader>,
    credential_id: String,
    slot: Option<IdSlot>,
}

impl IdLease {
    fn slot(&self) -> &IdSlot {
        self.slot.as_ref().expect("lease has a slot until dropped")
    }
}

impl Drop for IdLease {
    fn drop(&mut self) {
        let mut ids = self.reader.lock();
        let slot = self.slot.take().expect("lease holds one slot");
        if Arc::strong_count(&slot) == 2 && slot.try_lock().is_ok_and(|state| state.idle()) {
            ids.remove(&self.credential_id);
        }
        drop(slot);
    }
}

// ---------------------------------------------------------------------------------
// The reader
// ---------------------------------------------------------------------------------

/// A wall clock in milliseconds since the epoch.
pub type WallClock = Arc<dyn Fn() -> i64 + Send + Sync>;
/// A monotonic clock in milliseconds from an arbitrary origin.
pub type MonoClock = Arc<dyn Fn() -> u64 + Send + Sync>;

fn real_wall() -> WallClock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis() as i64)
            .unwrap_or(0)
    })
}

fn real_mono() -> MonoClock {
    let origin = std::time::Instant::now();
    Arc::new(move || u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX))
}

/// A stand-in for every route a [`RemoteReader`] calls: the route key (`callosum` or
/// `home:<member>`) and the request body in, the reply's `result` member or a
/// transport error out. See [`RemoteReader::attach_route_stub`].
#[cfg(any(test, feature = "test-support"))]
pub type RouteStub = Arc<
    dyn Fn(
            &str,
            Value,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Value, OutboundError>> + Send>,
        > + Send
        + Sync,
>;

#[cfg(any(test, feature = "test-support"))]
type StoreHook = Arc<dyn Fn(&str) + Send + Sync>;

/// This vault in its role as requester: it serves its consumers the remote records
/// it holds, fetching tokens from their home vaults.
pub struct RemoteReader {
    store: Arc<EncryptedStore>,
    outbound: OnceLock<OutboundClient>,
    #[cfg(any(test, feature = "test-support"))]
    route_stub: OnceLock<RouteStub>,
    #[cfg(any(test, feature = "test-support"))]
    before_apply: OnceLock<StoreHook>,
    #[cfg(any(test, feature = "test-support"))]
    before_lookup: OnceLock<StoreHook>,
    /// How many pauses before a repeated question have begun, and how many are over.
    #[cfg(any(test, feature = "test-support"))]
    retry_pauses: [std::sync::atomic::AtomicUsize; 2],
    /// The refresh adapters this vault itself registers. A home reply naming any other
    /// adapter is refused: this vault would list a protocol it cannot describe.
    adapters: BTreeSet<String>,
    wall: WallClock,
    mono: MonoClock,
    deadline: Duration,
    ids: Mutex<HashMap<String, IdSlot>>,
    /// The last answer to a direct question about the keys, asked because the watched list
    /// had none for a home.
    confirmed_keys: tokio::sync::Mutex<Option<ConfirmedKeys>>,
}

/// How long the direct answer about the keys stands beside the same watched list.
///
/// If Connected Devices can't read its keys, its watch can say that nobody has one, and it says
/// more only at the next change. A home without a key is therefore checked once by a direct
/// question. The answer covers every home, so all reads of this time share it.
///
/// THRESHOLD: how long one such answer may be used.
const CONFIRMED_KEYS_LIMIT: Duration = Duration::from_secs(60);

struct ConfirmedKeys {
    /// The watched list that made the vault ask. A new one is believed by itself.
    watched: Arc<Value>,
    answer: Value,
    asked_at: tokio::time::Instant,
}

impl ConfirmedKeys {
    fn stands(&self, watched: &Arc<Value>, now: tokio::time::Instant) -> bool {
        Arc::ptr_eq(&self.watched, watched)
            && now.duration_since(self.asked_at) < CONFIRMED_KEYS_LIMIT
    }
}

impl std::fmt::Debug for RemoteReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteReader")
            .field("outbound", &self.outbound.get())
            .field("adapters", &self.adapters)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

impl RemoteReader {
    pub fn new(store: Arc<EncryptedStore>, adapters: impl IntoIterator<Item = String>) -> Self {
        Self {
            store,
            outbound: OnceLock::new(),
            #[cfg(any(test, feature = "test-support"))]
            route_stub: OnceLock::new(),
            #[cfg(any(test, feature = "test-support"))]
            before_apply: OnceLock::new(),
            #[cfg(any(test, feature = "test-support"))]
            before_lookup: OnceLock::new(),
            #[cfg(any(test, feature = "test-support"))]
            retry_pauses: Default::default(),
            adapters: adapters.into_iter().collect(),
            wall: real_wall(),
            mono: real_mono(),
            deadline: CONSUMER_FACING_DEADLINE,
            ids: Mutex::new(HashMap::new()),
            confirmed_keys: tokio::sync::Mutex::default(),
        }
    }

    /// Run the cache and the consumer's `expires_at_ms` on these clocks instead of the
    /// machine's. Only tests change them.
    pub fn with_clocks(mut self, wall: WallClock, mono: MonoClock) -> Self {
        self.wall = wall;
        self.mono = mono;
        self
    }

    /// Attach the outbound client home calls go through. Only the first call takes
    /// effect; returns whether this one did.
    pub fn attach_outbound(&self, client: OutboundClient) -> bool {
        self.outbound.set(client).is_ok()
    }

    /// Answer every route call (callosum lookups and home calls) from `stub` instead
    /// of the outbound client. A test seam with no production caller: it lets a test
    /// put a real home vault, or a faulty transport, behind this reader without a
    /// callosum. Only the first call takes effect; returns whether this one did.
    #[cfg(any(test, feature = "test-support"))]
    pub fn attach_route_stub(&self, stub: RouteStub) -> bool {
        self.route_stub.set(stub).is_ok()
    }

    /// Pause at the store boundary with the id's ordering slot held.
    #[cfg(any(test, feature = "test-support"))]
    pub fn before_apply_for_test(&self, hook: StoreHook) -> bool {
        self.before_apply.set(hook).is_ok()
    }

    /// Pause each time a read looks whether its copy of the login still exists.
    #[cfg(any(test, feature = "test-support"))]
    pub fn before_lookup_for_test(&self, hook: StoreHook) -> bool {
        self.before_lookup.set(hook).is_ok()
    }

    /// How many pauses before a repeated question have begun, and how many are over. A pause
    /// has its end time once it has begun.
    #[cfg(any(test, feature = "test-support"))]
    pub fn retry_pauses_for_test(&self) -> (usize, usize) {
        let [begun, over] = &self.retry_pauses;
        (begun.load(Ordering::SeqCst), over.load(Ordering::SeqCst))
    }

    /// How many reads wait for the newest running fetch of `id`. Each of them holds the
    /// fetch's `home_busy`, and so do the fetch's own task and its entry in the list.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reads_waiting_for_test(&self, id: &str) -> usize {
        let Some(slot) = self.lock().get(id).cloned() else {
            return 0;
        };
        let Ok(state) = slot.try_lock() else {
            return 0;
        };
        state.flights.last().map_or(0, |flight| {
            Arc::strong_count(&flight.home_busy).saturating_sub(2)
        })
    }

    /// One route call within `left`, through the outbound client or the test stub.
    async fn call_route(
        &self,
        route_key: &str,
        call: RouteCall,
        left: Duration,
    ) -> Result<Value, OutboundError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(stub) = self.route_stub.get() {
            return match tokio::time::timeout(left, stub(route_key, call.request)).await {
                Ok(result) => result,
                Err(_) => Err(OutboundError::Unavailable("no route reply in time".into())),
            };
        }
        let client = self
            .outbound
            .get()
            .ok_or_else(|| OutboundError::Unavailable("no outbound client".into()))?;
        client.call(route_key, call, left).await
    }

    /// The remote record stored under `credential_id`, or `None` when the id is not a
    /// remote record.
    pub fn remote_record(&self, credential_id: &str) -> Result<Option<RemoteRecord>, StoreOpError> {
        self.store.remote_record(credential_id)
    }

    /// How many remote ids this reader holds state for.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tracked_ids_for_test(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, IdSlot>> {
        self.ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lease(self: &Arc<Self>, record: &RemoteRecord) -> IdLease {
        let slot = Arc::clone(
            self.lock()
                .entry(record.credential_id.clone())
                .or_insert_with(|| {
                    Arc::new(tokio::sync::Mutex::new(IdState::new(&record.incarnation)))
                }),
        );
        IdLease {
            reader: Arc::clone(self),
            credential_id: record.credential_id.clone(),
            slot: Some(slot),
        }
    }

    fn reset_incarnation(state: &mut IdState, incarnation: &str) {
        if state.incarnation != incarnation {
            *state = IdState::new(incarnation);
        }
    }

    /// This moment on both clocks.
    fn now(&self) -> Moment {
        Moment {
            mono: (self.mono)(),
            wall: (self.wall)(),
        }
    }

    fn expire_idle_ids(&self, now: Moment) {
        // Never wait for a slot with the map locked. A busy slot cannot make a
        // cached read of another id wait behind its store writes.
        self.lock().retain(|_, slot| {
            let Ok(mut state) = slot.try_lock() else {
                return true;
            };
            state.drop_dead_flights();
            if state
                .cache
                .as_ref()
                .is_some_and(|entry| !entry.usable(now, 0))
            {
                state.cache = None;
            }
            Arc::strong_count(slot) > 1 || !state.idle()
        });
    }

    /// Serve a consumer's read of the remote record `record`, already authorized by
    /// the caller's grants. At most one home fetch is made for this call, which asks the
    /// home a second time only after `home_unavailable`, and the call finishes inside the
    /// consumer-facing deadline, both of its lookups of the copy included.
    pub async fn get(
        self: &Arc<Self>,
        record: &RemoteRecord,
        min_ttl_ms: Option<i64>,
    ) -> RemoteAnswer {
        let budget = tokio::time::Instant::now() + self.deadline;
        match tokio::time::timeout_at(budget, self.check_incarnation(record, false)).await {
            Ok(Ok(())) => {}
            Ok(Err(refusal)) => return RemoteAnswer::Refused(refusal),
            Err(_) => return RemoteAnswer::Refused(Failure::home_unreachable().refusal),
        }
        let min_ttl = min_ttl_ms.unwrap_or(0).max(0);
        let demand = home_demand(min_ttl_ms);
        self.expire_idle_ids(self.now());
        let lease = self.lease(record);
        let (mut done, home_busy, joined_at) = {
            let Ok(mut state) = tokio::time::timeout_at(budget, lease.slot().lock()).await else {
                return RemoteAnswer::Refused(Failure::home_unreachable().refusal);
            };
            // Only after the wait for the slot: the computer can sleep during it.
            let now = self.now();
            Self::reset_incarnation(&mut state, &record.incarnation);
            state.drop_dead_flights();
            if let Some(entry) = state.cache.as_ref() {
                if entry.usable(now, min_ttl) {
                    return RemoteAnswer::Served(served(&entry.reply, entry.t0.wall));
                }
            }
            let generation = state.generation;
            let joinable = state.flights.iter().find(|flight| {
                flight.generation == generation
                    && flight.demand == demand
                    && flight.t0.elapsed_ms(now).is_some()
            });
            let (done, home_busy) = match joinable {
                Some(flight) => (flight.done.clone(), Arc::clone(&flight.home_busy)),
                None => {
                    let seq = state.next_seq;
                    state.next_seq += 1;
                    let (publish, done) = watch::channel(None);
                    let home_busy = Arc::new(AtomicBool::new(false));
                    state.flights.push(Flight {
                        seq,
                        generation,
                        demand,
                        t0: now,
                        done: done.clone(),
                        home_busy: Arc::clone(&home_busy),
                    });
                    // The fetch runs on its own task so a caller that goes away does
                    // not cancel it for everyone who joined.
                    let flight_budget = budget.checked_sub(FLIGHT_PUBLISH_MARGIN).unwrap_or(budget);
                    tokio::spawn(Self::run_flight(
                        lease.clone(),
                        record.clone(),
                        seq,
                        generation,
                        demand,
                        now,
                        flight_budget,
                        Arc::clone(&home_busy),
                        publish,
                    ));
                    (done, home_busy)
                }
            };
            (done, home_busy, state.verdicts)
        };
        // What this caller hears when its time is over: that the home was reached and could
        // not finish, if it said so, even if the fetch's result isn't stored yet.
        let too_late = || {
            RemoteAnswer::Refused(if home_busy.load(Ordering::SeqCst) {
                Failure::home_unavailable().refusal
            } else {
                Failure::home_unreachable().refusal
            })
        };

        let result = match tokio::time::timeout_at(budget, done.wait_for(Option::is_some)).await {
            Ok(Ok(result)) => result.clone(),
            // The flight task ended without publishing, or this caller's own budget
            // ran out first: either way nothing definite arrived in time.
            Ok(Err(_)) | Err(_) => None,
        };
        let Some(result) = result else {
            return too_late();
        };

        // A removed mapping can leave an old flight and its waiters in memory. The
        // durable incarnation, not successful cache application, decides delivery. A token
        // is never served without this check, however little time is left for it.
        match tokio::time::timeout_at(budget, self.check_incarnation(record, false)).await {
            Ok(Ok(())) => {}
            Ok(Err(refusal)) => return RemoteAnswer::Refused(refusal),
            Err(_) => return too_late(),
        }
        let Ok(state) = tokio::time::timeout_at(budget, lease.slot().lock()).await else {
            return too_late();
        };
        if state.incarnation != record.incarnation {
            // The record was removed (and perhaps added again) while this call waited.
            return RemoteAnswer::Refused(RemoteRefusal::new("not_found", "permanent"));
        }
        Self::answer_from(&state, joined_at, &result, self.now(), min_ttl)
    }

    /// The answer for a caller that joined at `joined_at` verdicts, from its flight's
    /// `result` and the id's state after it.
    fn answer_from(
        state: &IdState,
        joined_at: u64,
        result: &FlightResult,
        now: Moment,
        min_ttl: i64,
    ) -> RemoteAnswer {
        if state.verdicts > joined_at {
            if let Some(verdict) = state.last_verdict.clone() {
                return RemoteAnswer::Refused(verdict);
            }
        }
        match &result.fetched {
            Fetched::Token(reply) => {
                let Some(elapsed_ms) = result.t0.elapsed_ms(now) else {
                    // The computer slept after the token was stored, or its clock was set. This
                    // caller is told that no answer came in time, and its next read asks again.
                    return RemoteAnswer::Refused(Failure::home_unreachable().refusal);
                };
                if lifetime_ok(reply, elapsed_ms, min_ttl) {
                    RemoteAnswer::Served(served(reply, result.t0.wall))
                } else {
                    // A fresh reply from this call's own fetch still misses the
                    // demand: the local read surface's answer, with its class.
                    RemoteAnswer::Refused(RemoteRefusal::new(
                        "ttl_unsatisfiable",
                        "context_overflow",
                    ))
                }
            }
            Fetched::Failed(failure) => RemoteAnswer::Refused(failure.refusal.clone()),
        }
    }

    async fn check_incarnation(
        &self,
        record: &RemoteRecord,
        check_home: bool,
    ) -> Result<(), RemoteRefusal> {
        let store = Arc::clone(&self.store);
        let record = record.clone();
        #[cfg(any(test, feature = "test-support"))]
        let hook = self.before_lookup.get().cloned();
        tokio::task::spawn_blocking(move || {
            #[cfg(any(test, feature = "test-support"))]
            if let Some(hook) = hook {
                hook(&record.credential_id);
            }
            match store.remote_record(&record.credential_id) {
                Ok(Some(current))
                    if current.incarnation == record.incarnation
                        && (!check_home || current.home_member == record.home_member) =>
                {
                    Ok(())
                }
                Ok(_) => Err(copy_is_gone(&store, &record)),
                Err(_) => Err(Failure::store_error().refusal),
            }
        })
        .await
        .map_err(|_| Failure::store_error().refusal)?
    }

    /// One fetch, start to finish: fetch, write its diagnostic, apply it under the two
    /// watermarks, retire the flight, then publish to every waiter.
    #[allow(clippy::too_many_arguments)]
    async fn run_flight(
        lease: IdLease,
        record: RemoteRecord,
        seq: u64,
        generation: u64,
        demand: i64,
        t0: Moment,
        budget: tokio::time::Instant,
        home_busy: Arc<AtomicBool>,
        publish: watch::Sender<Option<Arc<FlightResult>>>,
    ) {
        let reader = &lease.reader;
        let fetched = reader.fetch(&record, demand, budget, &home_busy).await;
        let mut result = FlightResult { fetched, t0 };
        let state = Arc::clone(lease.slot()).lock_owned().await;
        let applied = tokio::task::spawn_blocking(move || {
            let mut state = state;
            let reader = &lease.reader;
            #[cfg(any(test, feature = "test-support"))]
            if let Some(hook) = reader.before_apply.get() {
                hook(&record.credential_id);
            }
            // The computer slept during the fetch, or its clock was set. Every reader of this
            // token is refused, so it must not count as a success here either.
            if matches!(result.fetched, Fetched::Token(_)) && t0.elapsed_ms(reader.now()).is_none()
            {
                result.fetched = Fetched::Failed(Failure::home_unreachable());
            }
            if let Fetched::Failed(Failure {
                diagnostic: Some(detail),
                ..
            }) = &result.fetched
            {
                reader.note_event(&record.credential_id, &record.home_member, detail);
            }
            if state.incarnation == record.incarnation {
                reader.apply(&mut state, &record, seq, generation, &result);
                state.flights.retain(|flight| flight.seq != seq);
            }
            drop(state);
            drop(lease);
            Arc::new(result)
        })
        .await;
        if let Ok(result) = applied {
            publish.send_replace(Some(result));
        }
    }

    /// Apply one fetch result under the two watermarks. Called with the id's state
    /// locked, so applies for one id are serialized; the store writes are conditioned
    /// on the incarnation, so a record removed (or re-added) underneath is untouched.
    fn apply(
        &self,
        state: &mut IdState,
        record: &RemoteRecord,
        seq: u64,
        generation: u64,
        result: &FlightResult,
    ) {
        let id = record.credential_id.as_str();
        let incarnation = record.incarnation.as_str();
        if seq > state.last_outcome_seq {
            state.last_outcome_seq = seq;
            if let Ok(RemoteRecordWrite::StaleIncarnation) = self
                .store
                .remote_record_note_fetch_outcome(id, incarnation, outcome_code(&result.fetched))
            {
                return;
            }
        }
        // Authoritative effects: a success, or a row that sets a state. A fetch
        // started before a report or a verdict (an older generation) never applies
        // one, and neither does a result older than the last one applied.
        let authoritative = match &result.fetched {
            Fetched::Token(_) => true,
            Fetched::Failed(failure) => matches!(failure.effect, Effect::State(_)),
        };
        if !authoritative || seq <= state.last_auth_seq || generation != state.generation {
            return;
        }
        match &result.fetched {
            Fetched::Token(reply) => {
                let success = RemoteHomeSuccess {
                    home_version: reply.record_version,
                    refresh_adapter: reply.refresh_adapter.clone(),
                    detected_plan: reply.detected_plan.clone(),
                    identity: reply.identity.clone(),
                    recheck_pending: reply.recheck_in_ms.is_some(),
                };
                match self
                    .store
                    .remote_record_apply_success(id, incarnation, &success)
                {
                    Ok(RemoteRecordWrite::Changed | RemoteRecordWrite::Unchanged) => {}
                    Ok(RemoteRecordWrite::StaleIncarnation) | Err(_) => return,
                }
                state.last_auth_seq = seq;
                state.cache = Some(CacheEntry {
                    reply: Arc::clone(reply),
                    t0: result.t0,
                });
            }
            Fetched::Failed(failure) => {
                let Effect::State(home_state) = failure.effect else {
                    return;
                };
                match self.store.remote_record_apply_home_state(
                    id,
                    incarnation,
                    home_state,
                    failure.refusal.code,
                ) {
                    Ok(RemoteRecordWrite::Changed | RemoteRecordWrite::Unchanged) => {}
                    Ok(RemoteRecordWrite::StaleIncarnation) | Err(_) => return,
                }
                state.last_auth_seq = seq;
                state.cache = None;
                state.generation += 1;
                state.verdicts += 1;
                state.last_verdict = Some(failure.refusal.clone());
            }
        }
    }

    /// One diagnostic row on this vault naming the home. Best effort: a diagnostic
    /// that could fail the read would be worse than the gap it leaves.
    fn note_event(&self, credential_id: &str, home: &str, detail: &str) {
        let _ = self.store.record_auth_event(
            credential_id,
            AuthObservation {
                kind: AuthEventKind::ScopedReadRefusal.as_str(),
                provider_status: None,
                detail: Some(detail),
                reporter_source: None,
                principal: Some(AuthEventPrincipal::Member(home)),
            },
            None,
        );
    }

    /// This vault's own requester setup: its self id and its transfer key's private
    /// half and key id.
    fn own_setup(store: &EncryptedStore) -> Result<(String, Secret<String>, String), Failure> {
        let self_id = match store.federation_self_member() {
            Ok(Some(self_id)) => self_id,
            Ok(None) => return Err(Failure::transfer_key_missing(None)),
            Err(_) => return Err(Failure::store_error()),
        };
        match super::transfer::transfer_key(store) {
            Ok(Some(key)) => Ok((self_id, key.pem, key.key_id)),
            Ok(None) => Err(Failure::transfer_key_missing(Some(self_id))),
            Err(_) => Err(Failure::store_error()),
        }
    }

    /// The time left before `budget`, or `None` when it is spent.
    fn left(budget: tokio::time::Instant) -> Option<Duration> {
        budget
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|left| !left.is_zero())
    }

    /// A token fetch checks the watched view for the record's stored home, never a
    /// member named anywhere in a request or a reply.
    async fn home_key_for_token(
        &self,
        home: &str,
        budget: tokio::time::Instant,
    ) -> Result<super::ingress::PeerKey, Failure> {
        Self::left(budget).ok_or_else(Failure::home_unreachable)?;
        if let Some(body) = self
            .outbound
            .get()
            .and_then(OutboundClient::watched_peer_keys)
        {
            match decode_peer_transfer_key(&body, home) {
                Lookup::Found(key) => return Ok(key),
                Lookup::Absent => return self.confirmed_home_key(body, home, budget).await,
                Lookup::Unavailable => {}
            }
        }
        self.home_key(home, budget).await
    }

    /// The key of a home that the watched list doesn't have. See [`CONFIRMED_KEYS_LIMIT`].
    async fn confirmed_home_key(
        &self,
        watched: Arc<Value>,
        home: &str,
        budget: tokio::time::Instant,
    ) -> Result<super::ingress::PeerKey, Failure> {
        // Held during the question, so that reads which come meanwhile wait for its answer
        // instead of asking too.
        let mut confirmed = tokio::time::timeout_at(budget, self.confirmed_keys.lock())
            .await
            .map_err(|_| Failure::home_unreachable())?;
        let asked_at = tokio::time::Instant::now();
        if let Some(known) = confirmed
            .as_ref()
            .filter(|known| known.stands(&watched, asked_at))
        {
            return home_key_in(&known.answer, home);
        }
        // A question without an answer is asked again by the next read.
        let answer = self.read_peer_keys(budget).await?;
        let key = home_key_in(&answer, home);
        if !matches!(&key, Err(failure) if failure.refusal.class == "transient") {
            *confirmed = Some(ConfirmedKeys {
                watched,
                answer,
                asked_at,
            });
        }
        key
    }

    async fn home_key(
        &self,
        home: &str,
        budget: tokio::time::Instant,
    ) -> Result<super::ingress::PeerKey, Failure> {
        home_key_in(&self.read_peer_keys(budget).await?, home)
    }

    /// Ask Connected Devices for the keys of all paired computers. A refusal by it is an answer
    /// too, in the form that a bare refusal has.
    async fn read_peer_keys(&self, budget: tokio::time::Instant) -> Result<Value, Failure> {
        let left = Self::left(budget).ok_or_else(Failure::home_unreachable)?;
        let reply = self
            .call_route(
                CALLOSUM_ROUTE_KEY,
                RouteCall {
                    target: management_surface(CALLOSUM_MODULE_ID),
                    prelude: None,
                    request: json!({ "method": "callosum.peer_keys_read", "params": {} }),
                },
                left,
            )
            .await;
        match reply {
            Ok(body) => Ok(body),
            Err(OutboundError::ModuleRefused { code, .. }) => Ok(json!({ "code": code })),
            Err(error) => Err(map_outbound_error(error)),
        }
    }

    /// Fetch a token for `record` from its home, within `budget`.
    async fn fetch(
        &self,
        record: &RemoteRecord,
        demand: i64,
        budget: tokio::time::Instant,
        home_busy: &AtomicBool,
    ) -> Fetched {
        let (id, home) = (&record.credential_id, &record.home_member);
        match self.fetch_inner(id, home, demand, budget, home_busy).await {
            Ok(reply) => Fetched::Token(Arc::new(reply)),
            Err(failure) => Fetched::Failed(failure),
        }
    }

    /// `remote add`'s one home fetch, for an id this vault does not hold yet: the same
    /// request (repeated once after `home_unavailable`), opening and reply validation a
    /// read makes, against `home`'s announced key, within `budget`. Writes nothing (no
    /// record, no outcome, no diagnostic); the caller stores the returned description only
    /// once it has it. The token in the reply is dropped here and never leaves this
    /// function.
    pub async fn fetch_for_add(
        &self,
        credential_id: &str,
        home: &str,
        budget: tokio::time::Instant,
    ) -> Result<NewRemoteRecord, RemoteRefusal> {
        if credential_id.is_empty() || !valid_member_id(home) {
            return Err(RemoteRefusal::new("invalid_params", "permanent"));
        }
        let reply = self
            .fetch_inner(
                credential_id,
                home,
                home_demand(None),
                budget,
                &AtomicBool::new(false),
            )
            .await
            .map_err(|failure| failure.refusal)?;
        Ok(NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: credential_id.to_string(),
            home_member: home.to_string(),
            refresh_adapter: reply.refresh_adapter.clone(),
            detected_plan: reply.detected_plan.clone(),
            identity: reply.identity.clone(),
            home_version: reply.record_version,
            categories: reply.categories.clone(),
        })
    }

    /// One fetch, ending at `budget` at the latest. A home that answers
    /// `home_unavailable` is asked a second time, with the same request; that is still one
    /// fetch with one result. `home_busy` is set at that first answer.
    async fn fetch_inner(
        &self,
        credential_id: &str,
        home: &str,
        demand: i64,
        budget: tokio::time::Instant,
        home_busy: &AtomicBool,
    ) -> Result<TokenReply, Failure> {
        let store = Arc::clone(&self.store);
        let setup = async {
            let own = tokio::task::spawn_blocking(move || Self::own_setup(&store))
                .await
                .map_err(|_| Failure::store_error())??;
            Ok::<_, Failure>((own, self.home_key_for_token(home, budget).await?))
        };
        let ((self_id, pem, key_id), home_key) = tokio::time::timeout_at(budget, setup)
            .await
            .map_err(|_| Failure::home_unreachable())??;
        let nonce = random_nonce().ok_or_else(Failure::store_error)?;
        let aad = serde_json::to_string(&TokenAad {
            credential_id,
            requester: &self_id,
            home,
            nonce: &nonce,
            recipient_key_id: &key_id,
        })
        .map_err(|_| Failure::store_error())?;
        let request = json!({
            "method": OP_REMOTE_TOKEN,
            "params": { "aad": aad, "min_ttl_ms": demand },
        });
        let asked = self.ask_home(home, &request, budget, |outcome| {
            home_answered_unavailable(outcome) && !home_busy.swap(true, Ordering::SeqCst)
        });
        let outcome = match tokio::time::timeout_at(budget, asked).await {
            Ok(outcome) => outcome.map_err(map_outbound_error),
            Err(_) => Err(Failure::home_unreachable()),
        };
        let fetched = outcome.and_then(|reply| {
            self.classify_reply(&reply, &aad, pem.expose(), &home_key.public, home, &self_id)
        });
        match fetched {
            // The second question got no answer, so the home's first one stands: it was
            // reached, and it said that it could not finish.
            Err(failure)
                if home_busy.load(Ordering::SeqCst)
                    && failure.refusal.code == "home_unreachable" =>
            {
                Err(Failure::home_unavailable())
            }
            fetched => fetched,
        }
    }

    /// Turn the home's answer into a validated reply or a consumer-table row.
    fn classify_reply(
        &self,
        reply: &Value,
        aad: &str,
        pem: &str,
        home_public: &[u8],
        home: &str,
        self_id: &str,
    ) -> Result<TokenReply, Failure> {
        if let (Some(enc), Some(ciphertext)) = (
            reply.get("enc").and_then(Value::as_str),
            reply.get("ciphertext").and_then(Value::as_str),
        ) {
            let b64 = base64::engine::general_purpose::STANDARD;
            let (Ok(enc), Ok(ciphertext)) = (b64.decode(enc), b64.decode(ciphertext)) else {
                return Err(Failure::seal_invalid());
            };
            // Opened only over the aad bytes this vault sent, with the stored home's
            // announced key and the token-reply info: a reply sealed for another
            // request, by another member or for another purpose does not open.
            let plaintext = credentials_core::kem::open_auth(
                pem,
                home_public,
                &enc,
                &ciphertext,
                REMOTE_TOKEN_INFO,
                aad.as_bytes(),
            )
            .map_err(|_| Failure::seal_invalid())?;
            let wire: WireTokenReply =
                serde_json::from_slice(&plaintext).map_err(|_| Failure::reply_invalid("shape"))?;
            return validate_reply(wire, &self.adapters).map_err(Failure::reply_invalid);
        }
        if let Some(error) = reply.get("error").filter(|error| error.is_object()) {
            return Err(map_home_refusal(error, home, self_id));
        }
        if let Some(code) = reply.get("code").and_then(Value::as_str) {
            return Err(map_frame_code(code));
        }
        Err(Failure::home_unavailable().noting("home_reply_unrecognised"))
    }
}

/// The outbound client's binding-cache key for one home's route.
fn home_route_key(home: &str) -> String {
    format!("home:{home}")
}

/// 16 random bytes as 32 lowercase hex: the per-fetch token nonce.
fn random_nonce() -> Option<String> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

// ---------------------------------------------------------------------------------
// Failure reports
// ---------------------------------------------------------------------------------

/// Map the home's answer to a forwarded failure report.
fn map_report_reply(reply: &Value, home: &str) -> Result<(), RemoteRefusal> {
    if reply.get("accepted").and_then(Value::as_bool) == Some(true) {
        return Ok(());
    }
    if let Some(error) = reply.get("error").filter(|error| error.is_object()) {
        let code = error.get("code").and_then(Value::as_str).unwrap_or("");
        return Err(match code {
            "not_found" => RemoteRefusal::new("not_found", "permanent"),
            "report_status_not_credential_death" => {
                RemoteRefusal::new("report_status_not_credential_death", "permanent")
            }
            "needs_reauth" => {
                RemoteRefusal::new("needs_reauth", "auth_required").remedy(Some(home.into()))
            }
            "corrupt" => RemoteRefusal::new("corrupt", "permanent"),
            // The home could not finish (a pairing lookup, its store): nothing about
            // the credential, and a retry may succeed.
            _ => Failure::home_unavailable().refusal,
        });
    }
    if let Some(code) = reply.get("code").and_then(Value::as_str) {
        return Err(map_frame_code(code).refusal);
    }
    Err(Failure::home_unavailable().refusal)
}

fn map_condition_reply(reply: &Value, field: &str) -> Result<bool, RemoteRefusal> {
    if let Some(error) = reply.get("error") {
        let code = match error.get("code").and_then(Value::as_str) {
            Some("not_found") => "not_found",
            Some("condition_not_admitted") => "condition_not_admitted",
            Some("condition_status_refused") => "condition_status_refused",
            Some("condition_link_refused") => "condition_link_refused",
            _ => return Err(Failure::home_unavailable().refusal),
        };
        return Err(RemoteRefusal::new(code, "permanent"));
    }
    if let Some(code) = reply.get("code").and_then(Value::as_str) {
        return Err(map_frame_code(code).refusal);
    }
    reply
        .get(field)
        .and_then(Value::as_bool)
        .ok_or_else(|| Failure::home_unavailable().refusal)
}

enum OwnedPrincipal {
    Direct,
    Reserved(String),
    Enrolled(String),
    Member(String),
    Phone(String),
    Unverified,
}

impl From<AuthEventPrincipal<'_>> for OwnedPrincipal {
    fn from(principal: AuthEventPrincipal<'_>) -> Self {
        match principal {
            AuthEventPrincipal::Direct => Self::Direct,
            AuthEventPrincipal::Reserved(id) => Self::Reserved(id.into()),
            AuthEventPrincipal::Enrolled(id) => Self::Enrolled(id.into()),
            AuthEventPrincipal::Member(id) => Self::Member(id.into()),
            AuthEventPrincipal::Phone(id) => Self::Phone(id.into()),
            AuthEventPrincipal::Unverified => Self::Unverified,
        }
    }
}

impl OwnedPrincipal {
    fn borrow(&self) -> AuthEventPrincipal<'_> {
        match self {
            Self::Direct => AuthEventPrincipal::Direct,
            Self::Reserved(id) => AuthEventPrincipal::Reserved(id),
            Self::Enrolled(id) => AuthEventPrincipal::Enrolled(id),
            Self::Member(id) => AuthEventPrincipal::Member(id),
            Self::Phone(id) => AuthEventPrincipal::Phone(id),
            Self::Unverified => AuthEventPrincipal::Unverified,
        }
    }
}

impl RemoteReader {
    #[cfg(any(test, feature = "test-support"))]
    pub fn cached_generation_for_test(&self, id: &str) -> Option<(u64, bool)> {
        let slot = self.lock().get(id).cloned()?;
        let state = slot.try_lock().ok()?;
        Some((state.generation, state.cache.is_some()))
    }

    /// Dispatch one condition mutation for a copy whose scoped caller and report inputs
    /// have already been checked. A lost reply is ambiguous, so never resend it.
    pub async fn forward_condition(
        &self,
        record: &RemoteRecord,
        record_version: u64,
        report: Option<ConditionReport<'_>>,
    ) -> Result<bool, RemoteRefusal> {
        let id = record.credential_id.as_str();
        let home = record.home_member.as_str();
        let mut params = json!({ "credential_id": id, "record_version": record_version });
        let (method, field) = if let Some(report) = report {
            params["reason"] = json!(report.reason);
            params["provider_status"] = json!(report.provider_status);
            if let Some(link) = report.action_url {
                params["action_url"] = json!(link);
            }
            (OP_REPORT_CONDITION, "accepted")
        } else {
            (OP_CLEAR_CONDITION, "cleared")
        };
        let call = RouteCall {
            target: management_surface(&fed_provider_module(home)),
            prelude: None,
            request: json!({ "method": method, "params": params }),
        };
        let budget = tokio::time::Instant::now() + self.deadline;
        // The outgoing request is admitted against this lifetime and home. The
        // connection may wait, but it must never resolve the copy again.
        tokio::time::timeout_at(budget, self.check_incarnation(record, true))
            .await
            .map_err(|_| Failure::home_unreachable().refusal)??;
        let (Some(client), Some(left)) = (self.outbound.get(), Self::left(budget)) else {
            return Err(Failure::home_unreachable().refusal);
        };
        let reply = client
            .call(&home_route_key(home), call, left)
            .await
            .map_err(|error| map_outbound_error(error).refusal)?;
        map_condition_reply(&reply, field)
    }

    /// Forward a consumer's failure report on the remote record `record`, already
    /// authorized by the caller's grants.
    ///
    /// A status other than 401/403 is refused here, before anything else, as locally.
    /// Then, whatever the home answers: the cache entry is dropped if it holds the
    /// reported version (a newer one is kept), the generation moves so no later read
    /// joins a fetch started before the report, and the stored unresolved report is
    /// raised to the reported version, never lowered. Only then is the report sent.
    ///
    /// The caller's time also covers the wait for this. If it ends first, the report is
    /// still stored here, but it isn't sent, and its event says so.
    pub async fn report(
        self: &Arc<Self>,
        record: &RemoteRecord,
        record_version: u64,
        provider_status: u16,
        reporter_source: Option<&str>,
        principal: Option<AuthEventPrincipal<'_>>,
    ) -> Result<(), RemoteRefusal> {
        if !matches!(provider_status, 401 | 403) {
            return Err(RemoteRefusal::new(
                "report_status_not_credential_death",
                "permanent",
            ));
        }
        let budget = tokio::time::Instant::now() + self.deadline;
        let lease = self.lease(record);
        let source = reporter_source.map(ReporterSource::from_wire);
        let principal = principal.map(OwnedPrincipal::from);
        // Once admitted, the local report must finish even if the caller goes away or runs
        // out of time while another fetch is still applying its outcome for this id. So the
        // time limit is on the wait for this task, which goes on without it.
        let (stored, on_stored) = tokio::sync::oneshot::channel();
        let (sending, on_sending) = tokio::sync::oneshot::channel();
        let noted = tokio::spawn(Self::persist_report(
            lease,
            record.clone(),
            record_version,
            provider_status,
            source,
            principal,
            stored,
            on_sending,
        ));
        tokio::time::timeout_at(budget, on_stored)
            .await
            .map_err(|_| Failure::home_unreachable().refusal)?
            .map_err(|_| Failure::store_error().refusal)??;
        let Some(client) = self.outbound.get() else {
            return Err(Failure::home_unreachable().refusal);
        };
        let Some(left) = Self::left(budget) else {
            return Err(Failure::home_unreachable().refusal);
        };
        let mut params = json!({
            "credential_id": record.credential_id,
            "record_version": record_version,
            "provider_status": provider_status,
        });
        if let Some(source) = reporter_source {
            params["reporter_source"] = json!(source);
        }
        let home = record.home_member.as_str();
        let _ = sending.send(());
        let reply = client
            .call(
                &home_route_key(home),
                RouteCall {
                    target: management_surface(&fed_provider_module(home)),
                    prelude: None,
                    request: json!({ "method": OP_REPORT_AUTH_FAILURE, "params": params }),
                },
                left,
            )
            .await;
        // The caller finds the event once it has its answer, unless the store is slow.
        let _ = tokio::time::timeout_at(budget, noted).await;
        let reply = reply.map_err(|error| map_outbound_error(error).refusal)?;
        map_report_reply(&reply, home)
    }

    /// Store a report here, say so on `stored`, and then note its event. The caller answers
    /// on `sending` when it asks the home, or drops that if it no longer can.
    #[allow(clippy::too_many_arguments)]
    async fn persist_report(
        lease: IdLease,
        record: RemoteRecord,
        record_version: u64,
        provider_status: u16,
        source: Option<ReporterSource>,
        principal: Option<OwnedPrincipal>,
        stored: tokio::sync::oneshot::Sender<Result<(), RemoteRefusal>>,
        sending: tokio::sync::oneshot::Receiver<()>,
    ) {
        let state = Arc::clone(lease.slot()).lock_owned().await;
        let written = tokio::task::spawn_blocking(move || {
            let mut state = state;
            Self::reset_incarnation(&mut state, &record.incarnation);
            if state
                .cache
                .as_ref()
                .is_some_and(|entry| entry.reply.record_version == record_version)
            {
                state.cache = None;
            }
            state.generation += 1;
            let write = lease.reader.store.remote_record_raise_reported_version(
                &lease.credential_id,
                &record.incarnation,
                record_version,
            );
            drop(state);
            match write {
                Ok(RemoteRecordWrite::Changed | RemoteRecordWrite::Unchanged) => Ok(lease),
                Ok(RemoteRecordWrite::StaleIncarnation) => {
                    Err(copy_is_gone(&lease.reader.store, &record))
                }
                Err(_) => Err(Failure::store_error().refusal),
            }
        })
        .await
        .unwrap_or_else(|_| Err(Failure::store_error().refusal));
        let lease = match written {
            Ok(lease) => lease,
            Err(refusal) => {
                let _ = stored.send(Err(refusal));
                return;
            }
        };
        let _ = stored.send(Ok(()));
        let detail = match sending.await {
            Ok(()) => "forwarded_to_home",
            Err(_) => "stored_not_sent",
        };
        let _ = tokio::task::spawn_blocking(move || {
            // The requester records only a diagnostic. The home appends the audit
            // chain entry when it marks the credential stale.
            let _ = lease.reader.store.record_auth_event(
                &lease.credential_id,
                AuthObservation {
                    kind: AuthEventKind::ConsumerReportStale.as_str(),
                    provider_status: Some(provider_status),
                    detail: Some(detail),
                    reporter_source: source,
                    principal: principal.as_ref().map(OwnedPrincipal::borrow),
                },
                Some(record_version),
            );
        })
        .await;
    }
}

// ---------------------------------------------------------------------------------
// Forwarded secret calls
// ---------------------------------------------------------------------------------

// Every retry of one forwarded secret call must reach the home while the release
// receipt for its nonce still exists (see `SECRET_FORWARD_DEADLINE`).
const _: () =
    assert!((SECRET_FORWARD_DEADLINE.as_millis() as i64) < SECRET_RELEASE_RECEIPT_LIFETIME_MS);

/// The pause before the home is asked the same question again, so a home that is
/// restarting or still renewing is not called in a tight loop. The question is repeated
/// only while more than this is left of the call's budget.
pub const HOME_RETRY_PAUSE: Duration = Duration::from_millis(100);

/// A secret call a local sender made on this vault while its secret home is another
/// member. The sender was admitted by this vault, exactly as for a local call; the
/// params are the sender's own, unchanged.
pub enum SecretCall<'a> {
    /// AFT's `secret.ssh_sign`.
    SshSign(&'a Value),
    /// `secret.use` from AFT, Cerebellum or basal.
    Use {
        sender: SecretSender,
        call: &'a Value,
    },
    /// AFT's `secret.targets`.
    Targets(&'a Value),
    /// basal's `secret.request_flow_approval`.
    RequestFlowApproval(&'a Value),
    /// basal's `secret.revoke_flow_grants`.
    RevokeFlowGrants(&'a Value),
}

impl SecretCall<'_> {
    fn sender(&self) -> SecretSender {
        match self {
            Self::SshSign(_) | Self::Targets(_) => SecretSender::Aft,
            Self::Use { sender, .. } => *sender,
            Self::RequestFlowApproval(_) | Self::RevokeFlowGrants(_) => SecretSender::Basal,
        }
    }

    /// The secret the call names, when it is a valid secret name: the diagnostic
    /// subject. A revoke names a flow, not a secret.
    fn secret_name(&self) -> Option<&str> {
        if let Self::SshSign(params) = self {
            return params.get("key").and_then(Value::as_str).filter(|id| {
                id.starts_with("signing:")
                    && credentials_core::store::validate_deposit_credential_id(id).is_ok()
            });
        }
        let params = match self {
            Self::SshSign(_) => unreachable!(),
            Self::Use { call, .. } => call,
            Self::RequestFlowApproval(params) => params,
            Self::Targets(_) | Self::RevokeFlowGrants(_) => return None,
        };
        params
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| validate_name(name).is_ok())
    }
}

/// What the local sender is answered with for a forwarded secret call.
pub enum SecretForwardAnswer {
    /// A §15 reply body, the same shape a local call answers: `released`,
    /// `approval_required`, `revoked`, or a `{"error":{code, class, remedy_member?}}`
    /// refusal.
    Reply(Value),
    /// The sender's params are malformed (found here or by the home), which a local
    /// call answers with
    /// an `invalid_params` `Error` frame.
    InvalidParams,
}

/// Where a secret call is served, from this vault's role.
pub enum SecretRoute {
    /// The vault serves its own secrets (setting unset, or this vault is the home).
    Local,
    /// The call was forwarded to the home, or refused because the role is unusable.
    Answer(SecretForwardAnswer),
}

/// Why a forwarded secret call ends without a body from the home.
enum SecretFault {
    Refused(RemoteRefusal),
    InvalidParams,
}

impl From<Failure> for SecretFault {
    fn from(failure: Failure) -> Self {
        Self::Refused(failure.refusal)
    }
}

/// The release `aad`, serialized once per sender call, fields in this order. The exact
/// bytes travel with every retry of the call and the sealed reply is opened over them.
#[derive(Serialize)]
struct SecretAad<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_name: Option<&'a str>,
    requester: &'a str,
    home: &'a str,
    nonce: &'a str,
    recipient_key_id: &'a str,
    call_sha256: &'a str,
}

/// The `sender` a `federation.secret_use` names.
fn sender_wire(sender: SecretSender) -> &'static str {
    match sender {
        SecretSender::Aft => "aft",
        SecretSender::Cerebellum => "cerebellum",
        SecretSender::Basal => "basal",
    }
}

/// Every §15 secret refusal code, so a home refusal in that vocabulary is relayed as
/// the exact body this vault's own store would answer.
const SECRET_ERRORS: [SecretError; 17] = [
    SecretError::Ambiguous,
    SecretError::SecretPortUnsupported,
    SecretError::SecretBasicAuthDisabled,
    SecretError::SecretLocalProgramsDisabled,
    SecretError::InvalidParams,
    SecretError::LimitExceeded,
    SecretError::NotFound,
    SecretError::PairingUnavailable,
    SecretError::PhoneNotRegistered,
    SecretError::PhoneKeyConflict,
    SecretError::DepositConflict,
    SecretError::NameExists,
    SecretError::SecretSetupIncomplete,
    SecretError::ApprovalInvalid,
    SecretError::PendingLimit,
    SecretError::GrantRevocationsPending,
    SecretError::StoreError,
];

/// Map the home's `{code, class, remedy_member?}` refusal of a forwarded secret call.
/// A §15 code keeps this vault's own class for it; anything else maps as a token
/// fetch refusal does, so a code this vault does not know is `home_unavailable`.
fn map_secret_refusal(error: &Value, home: &str, self_id: &str) -> RemoteRefusal {
    let code = error.get("code").and_then(Value::as_str).unwrap_or("");
    match SECRET_ERRORS.iter().find(|known| known.code() == code) {
        Some(known) => RemoteRefusal::new(known.code(), known.class()),
        None => map_home_refusal(error, home, self_id).refusal,
    }
}

/// Whether every member of `object` is named in `required` or `optional`, every name
/// in `required` is present, and every value is a string.
fn string_members(object: &Value, required: &[&str], optional: &[&str]) -> bool {
    let Some(members) = object.as_object() else {
        return false;
    };
    required.iter().all(|key| members.contains_key(*key))
        && members.iter().all(|(key, value)| {
            (required.contains(&key.as_str()) || optional.contains(&key.as_str()))
                && value.is_string()
        })
}

/// The opened plaintext is exactly a `released` object: an API key, a site login
/// with an optional TOTP code, or a local sudo password. Anything else is refused.
fn valid_released(released: &Value) -> bool {
    match released.get("kind").and_then(Value::as_str) {
        _ if released.get("status").and_then(Value::as_str) != Some("released") => false,
        Some("agent_api_key") => {
            string_members(released, &["status", "kind", "key_b64url", "location"], &[])
        }
        Some("site_login") => string_members(
            released,
            &["status", "kind", "username", "password"],
            &["totp"],
        ),
        Some("local_program") => {
            string_members(released, &["status", "kind", "use", "value"], &[])
                && released["use"] == "sudo_password"
        }
        _ => false,
    }
}

/// The §15 `approval_required` body, with exactly its four members. It carries the
/// statement to sign and never material.
fn valid_approval_required(reply: &Value) -> bool {
    let Some(members) = reply.as_object() else {
        return false;
    };
    members.len() == 4
        && reply.get("status").and_then(Value::as_str) == Some("approval_required")
        && reply.get("request_id").is_some_and(Value::is_string)
        && reply.get("statement_b64url").is_some_and(Value::is_string)
        && reply.get("expires_at_ms").is_some_and(Value::is_i64)
}

/// Interpret a home response that is neither an approval, a revocation, nor a sealed release.
fn classify_secret_refusal(reply: &Value, home: &str, self_id: &str) -> SecretFault {
    if let Some(error) = reply.get("error").filter(|error| error.is_object()) {
        return SecretFault::Refused(map_secret_refusal(error, home, self_id));
    }
    match reply.get("code").and_then(Value::as_str) {
        // The home parsed the sender's params exactly as this vault would have and
        // refused them: the sender gets the same `Error` frame a local call gets.
        Some("invalid_params") => SecretFault::InvalidParams,
        Some(code) => map_frame_code(code).into(),
        None => Failure::home_unavailable().into(),
    }
}

/// Whether the home itself answered that it could not finish in its time.
fn home_answered_unavailable(outcome: &Result<Value, OutboundError>) -> bool {
    outcome.as_ref().is_ok_and(|reply| {
        reply
            .get("error")
            .and_then(|error| error.get("code"))
            .and_then(Value::as_str)
            == Some("home_unavailable")
    })
}

/// Whether a forwarded secret call's outcome is a transport fault worth one more try with
/// the same request bytes: the home could not be reached, or it could not finish a lookup.
fn retryable(outcome: &Result<Value, OutboundError>) -> bool {
    match outcome {
        Err(OutboundError::Unavailable(_)) => true,
        Err(OutboundError::ModuleRefused { code, .. } | OutboundError::Refused { code, .. }) => {
            map_frame_code(code).refusal.code == "home_unreachable"
        }
        Ok(reply) => {
            home_answered_unavailable(outcome)
                || reply
                    .get("code")
                    .and_then(Value::as_str)
                    .is_some_and(|code| map_frame_code(code).refusal.code == "home_unreachable")
        }
    }
}

impl RemoteReader {
    /// Serve a sender's secret call by this vault's role, read on every call. A vault
    /// that serves its own secrets answers [`SecretRoute::Local`] and the caller serves
    /// it as before. A remote-role vault serves local entry calls and forwards agent-secret
    /// calls to the home and relays the answer. A setting that names a member while this
    /// vault's self id is unset or equal to it refuses `remote_setup_incomplete`
    /// naming this vault, and an unreadable setting refuses `store_error`.
    pub async fn route_secret_call(&self, call: SecretCall<'_>) -> SecretRoute {
        if crate::secret_use::is_local_entry_call(&call) {
            return SecretRoute::Local;
        }
        // After this vault's switch to fleet permissions every computer serves its own
        // secrets: agent uses and SSH signing release under this vault's own grants, and
        // each computer removes its own installs' grants by signed removal. So nothing is
        // forwarded, whatever the secrets home.
        let role = self.store.secret_serving_role();
        let refused = |refusal: RemoteRefusal| {
            SecretRoute::Answer(SecretForwardAnswer::Reply(
                json!({ "error": refusal.body() }),
            ))
        };
        let local_revoked = match (&role, &call) {
            (
                SecretHomeRole::Remote { .. } | SecretHomeRole::RemoteSetupIncomplete { .. },
                SecretCall::RevokeFlowGrants(params),
            ) => {
                let store = Arc::clone(&self.store);
                let params = (*params).clone();
                match tokio::task::spawn_blocking(move || {
                    crate::secret_use::revoke_only_local_entries(&store, &params)
                })
                .await
                {
                    Ok(Ok(count)) => count as u64,
                    Ok(Err(error)) => {
                        return SecretRoute::Answer(SecretForwardAnswer::Reply(error.body()))
                    }
                    Err(_) => {
                        return SecretRoute::Answer(SecretForwardAnswer::Reply(
                            SecretError::StoreError.body(),
                        ))
                    }
                }
            }
            _ => 0,
        };
        match role {
            SecretHomeRole::Single | SecretHomeRole::Home { .. } => SecretRoute::Local,
            SecretHomeRole::Remote { home_member } => {
                let (sender, params, ssh) = match &call {
                    SecretCall::SshSign(params) => (SecretSender::Aft, *params, true),
                    SecretCall::Use { sender, call } => (*sender, *call, false),
                    _ => (SecretSender::Basal, &Value::Null, false),
                };
                if let Err(answer) =
                    crate::secret_use::preflight_forward(&self.store, sender, params, ssh)
                {
                    return SecretRoute::Answer(match answer {
                        crate::secret_use::UseAnswer::Reply(reply) => {
                            SecretForwardAnswer::Reply(reply)
                        }
                        crate::secret_use::UseAnswer::InvalidParams => {
                            SecretForwardAnswer::InvalidParams
                        }
                    });
                }
                let mut answer = self.forward_secret_call(&home_member, call).await;
                if local_revoked != 0 {
                    if let SecretForwardAnswer::Reply(reply) = &mut answer {
                        if let Some(home_revoked) = reply.get("grants").and_then(Value::as_u64) {
                            *reply = match home_revoked.checked_add(local_revoked) {
                                Some(total) => json!({"status":"revoked","grants":total}),
                                None => SecretError::StoreError.body(),
                            };
                        }
                    }
                }
                SecretRoute::Answer(answer)
            }
            SecretHomeRole::RemoteSetupIncomplete { self_member } => refused(
                RemoteRefusal::new("remote_setup_incomplete", "permanent").remedy(self_member),
            ),
            SecretHomeRole::StoreError => {
                SecretRoute::Answer(SecretForwardAnswer::Reply(SecretError::StoreError.body()))
            }
        }
    }

    /// Forward one sender call to `home` at `fed:<fp>:claustrum` and map its answer to
    /// the §15 shape the sender would get locally. The whole call, retries included,
    /// finishes inside [`SECRET_FORWARD_DEADLINE`]. A best-effort diagnostic row records
    /// the outcome code, never material; repeated releases are recorded once per
    /// sender and secret.
    pub async fn forward_secret_call(
        &self,
        home: &str,
        call: SecretCall<'_>,
    ) -> SecretForwardAnswer {
        let budget = tokio::time::Instant::now() + SECRET_FORWARD_DEADLINE;
        if let SecretCall::Targets(params) = &call {
            return self.forward_targets(home, params, budget).await;
        }
        let outcome = match &call {
            SecretCall::Targets(_) => unreachable!("answered above"),
            SecretCall::Use { sender, call } => {
                let params = match crate::secret_use::strip_forwarded_name_query(call) {
                    Ok(params) => params,
                    Err(()) => return SecretForwardAnswer::InvalidParams,
                };
                self.forward_use(
                    home,
                    *sender,
                    params.as_ref().unwrap_or(call),
                    budget,
                    false,
                )
                .await
            }
            SecretCall::SshSign(call) => {
                self.forward_use(home, SecretSender::Aft, call, budget, true)
                    .await
            }
            SecretCall::RequestFlowApproval(params) => {
                self.forward_flow(home, OP_SECRET_REQUEST_FLOW_APPROVAL, params, budget)
                    .await
            }
            SecretCall::RevokeFlowGrants(params) => {
                self.forward_flow(home, OP_SECRET_REVOKE_FLOW_GRANTS, params, budget)
                    .await
            }
        };
        let (mut answer, code) = match outcome {
            Ok((reply, code)) => (SecretForwardAnswer::Reply(reply), code),
            Err(SecretFault::InvalidParams)
                if matches!(
                    &call, SecretCall::Use { sender: SecretSender::Aft, call }
                        if crate::secret_use::well_formed_sudo_start(call)
                ) =>
            {
                let refusal = RemoteRefusal::new("vault_update_needed", "permanent")
                    .remedy(Some(home.to_owned()));
                (
                    SecretForwardAnswer::Reply(json!({ "error": refusal.body() })),
                    refusal.code,
                )
            }
            Err(SecretFault::Refused(refusal)) => (
                SecretForwardAnswer::Reply(json!({ "error": refusal.body() })),
                refusal.code,
            ),
            Err(SecretFault::InvalidParams) => {
                (SecretForwardAnswer::InvalidParams, "invalid_params")
            }
        };
        let local = matches!(&call, SecretCall::SshSign(_))
            || matches!(&call, SecretCall::Use { call, .. } if crate::secret_use::is_local_use(call));
        if local && code == "limit_exceeded" {
            if let SecretForwardAnswer::Reply(reply) = &mut answer {
                reply["error"]["class"] = "permanent".into();
            }
        }
        // The home owns local-use refusal diagnostics. A forwarding diagnostic for
        // these codes could expose an admission or closed-params refusal that must
        // leave no authentication-event record on either computer.
        if !(local
            && matches!(
                code,
                "secret_local_programs_disabled" | "not_found" | "invalid_params"
            ))
        {
            self.store
                .record_secret_forward(call.sender(), call.secret_name(), code);
        }
        answer
    }

    /// `secret.use` as `federation.secret_use`: one fresh aad for this sender call,
    /// sent unchanged with every retry, and a sealed release opened only over those
    /// bytes with this vault's transfer key and the home's announced key.
    async fn forward_use(
        &self,
        home: &str,
        sender: SecretSender,
        call: &Value,
        budget: tokio::time::Instant,
        ssh: bool,
    ) -> Result<(Value, &'static str), SecretFault> {
        // Bind the exact params even when the home must select the secret. Only
        // target-only AFT calls omit the name; SSH always names an enrolled key.
        // A sudo start ID stays in the call. A home that predates it rejects the
        // unknown target member; never retry the command without its binding.
        let secret_name = match call.get(if ssh { "key" } else { "name" }) {
            Some(Value::String(name)) if !name.is_empty() => Some(name.as_str()),
            None if !ssh && sender == SecretSender::Aft && call.get("target").is_some() => None,
            _ => return Err(SecretFault::InvalidParams),
        };
        let sender = sender_wire(sender);
        let call_sha256 = secret_call_sha256(sender, call).ok_or(SecretFault::InvalidParams)?;
        let (self_id, pem, key_id) = Self::own_setup(&self.store)?;
        let home_key = self.home_key(home, budget).await?;
        let nonce = random_nonce().ok_or_else(Failure::store_error)?;
        let aad = serde_json::to_string(&SecretAad {
            secret_name,
            requester: &self_id,
            home,
            nonce: &nonce,
            recipient_key_id: &key_id,
            call_sha256: &call_sha256,
        })
        .map_err(|_| Failure::store_error())?;
        let request = json!({
            "method": if ssh { OP_SECRET_SSH_SIGN } else { OP_SECRET_USE },
            "params": { "aad": aad, "sender": sender, "call": call },
        });
        let reply = self.call_home(home, &request, budget).await?;
        match reply.get("status").and_then(Value::as_str) {
            Some("sealed") => {
                let released = if ssh {
                    open_release_for(&reply, &aad, pem.expose(), &home_key.public, true)?
                } else {
                    open_release(&reply, &aad, pem.expose(), &home_key.public)?
                };
                Ok((released, if ssh { "signed" } else { "released" }))
            }
            Some("approval_required") if valid_approval_required(&reply) => {
                Ok((reply, "approval_required"))
            }
            // A release in the clear, or a status this op never answers, is not
            // passed on: material crosses only sealed.
            Some(_) => Err(Failure::reply_invalid("status").into()),
            None => Err(classify_secret_refusal(&reply, home, &self_id)),
        }
    }

    /// `secret.targets` as `federation.secret_targets`. It releases nothing, so the reply
    /// crosses in the clear, like an approval statement, and no diagnostic row is written.
    ///
    /// A home that answers `not_found` holds nothing for this computer: it is too old to
    /// store a port at all, or it doesn't let this computer use its secrets, which
    /// `secret.use` then says itself. Neither may stop commands that use ordinary keys.
    async fn forward_targets(
        &self,
        home: &str,
        params: &Value,
        budget: tokio::time::Instant,
    ) -> SecretForwardAnswer {
        let refused =
            |refusal: RemoteRefusal| SecretForwardAnswer::Reply(json!({ "error": refusal.body() }));
        let self_id = match self.store.federation_self_member() {
            Ok(Some(self_id)) => self_id,
            Ok(None) => return refused(Failure::transfer_key_missing(None).refusal),
            Err(_) => return refused(Failure::store_error().refusal),
        };
        let request = json!({ "method": OP_SECRET_TARGETS, "params": params });
        let fault = match self.call_home(home, &request, budget).await {
            Ok(reply) if valid_targets(&reply) => return SecretForwardAnswer::Reply(reply),
            Ok(reply) => classify_secret_refusal(&reply, home, &self_id),
            Err(fault) => fault,
        };
        match fault {
            SecretFault::InvalidParams => SecretForwardAnswer::InvalidParams,
            SecretFault::Refused(refusal) if refusal.code == "not_found" => {
                SecretForwardAnswer::Reply(json!({"targets": []}))
            }
            SecretFault::Refused(refusal) => refused(refusal),
        }
    }

    /// A flow consent op, forwarded with basal's params unchanged. Neither carries a
    /// sender, a stamp or material, so nothing is sealed either way.
    async fn forward_flow(
        &self,
        home: &str,
        method: &'static str,
        params: &Value,
        budget: tokio::time::Instant,
    ) -> Result<(Value, &'static str), SecretFault> {
        let self_id = match self.store.federation_self_member() {
            Ok(Some(self_id)) => self_id,
            Ok(None) => return Err(Failure::transfer_key_missing(None).into()),
            Err(_) => return Err(Failure::store_error().into()),
        };
        let request = json!({ "method": method, "params": params });
        let reply = self.call_home(home, &request, budget).await?;
        let status = reply.get("status").and_then(Value::as_str);
        match (method, status) {
            (OP_SECRET_REQUEST_FLOW_APPROVAL, Some("approval_required"))
                if valid_approval_required(&reply) =>
            {
                Ok((reply, "approval_required"))
            }
            (OP_SECRET_REVOKE_FLOW_GRANTS, Some("revoked")) => {
                let grants = reply.get("grants").and_then(Value::as_u64);
                match grants {
                    Some(grants) if reply.as_object().is_some_and(|m| m.len() == 2) => {
                        Ok((json!({ "status": "revoked", "grants": grants }), "revoked"))
                    }
                    _ => Err(Failure::reply_invalid("shape").into()),
                }
            }
            (_, Some(_)) => Err(Failure::reply_invalid("status").into()),
            (_, None) => Err(classify_secret_refusal(&reply, home, &self_id)),
        }
    }

    /// Send a forwarded secret call to the home, retrying a transport fault while
    /// `budget` allows.
    async fn call_home(
        &self,
        home: &str,
        request: &Value,
        budget: tokio::time::Instant,
    ) -> Result<Value, SecretFault> {
        self.ask_home(home, request, budget, retryable)
            .await
            .map_err(|error| match error {
                OutboundError::ModuleRefused { ref code, .. } if code == "invalid_params" => {
                    SecretFault::InvalidParams
                }
                _ => map_outbound_error(error).into(),
            })
    }

    /// Send `request` to the home, and the same request bytes again after
    /// [`HOME_RETRY_PAUSE`] while `again` says so for the outcome and `budget` has room.
    /// The last outcome is returned as it is.
    async fn ask_home(
        &self,
        home: &str,
        request: &Value,
        budget: tokio::time::Instant,
        mut again: impl FnMut(&Result<Value, OutboundError>) -> bool + Send,
    ) -> Result<Value, OutboundError> {
        loop {
            let left = Self::left(budget)
                .ok_or_else(|| OutboundError::Unavailable("no time left for the home".into()))?;
            let outcome = self
                .call_route(
                    &home_route_key(home),
                    RouteCall {
                        target: management_surface(&fed_provider_module(home)),
                        prelude: None,
                        request: request.clone(),
                    },
                    left,
                )
                .await;
            // `again` also takes note of the outcome, so it is asked even without room.
            let wanted = again(&outcome);
            let room = Self::left(budget).is_some_and(|left| left > HOME_RETRY_PAUSE);
            if !wanted || !room {
                return outcome;
            }
            let pause = tokio::time::sleep(HOME_RETRY_PAUSE);
            #[cfg(any(test, feature = "test-support"))]
            self.retry_pauses[0].fetch_add(1, Ordering::SeqCst);
            pause.await;
            #[cfg(any(test, feature = "test-support"))]
            self.retry_pauses[1].fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Whether a home's reply is exactly `{targets: [{host, port}, ...]}`.
fn valid_targets(reply: &Value) -> bool {
    reply.as_object().is_some_and(|members| members.len() == 1)
        && reply["targets"].as_array().is_some_and(|targets| {
            targets.iter().all(|target| {
                target.as_object().is_some_and(|members| members.len() == 2)
                    && target["host"].is_string()
                    && target["port"]
                        .as_u64()
                        .is_some_and(|port| (1..=u64::from(u16::MAX)).contains(&port))
            })
        })
}

/// Open the home's sealed release over the aad bytes this vault sent, with this vault's
/// transfer key and the home's announced key, under the secret-release info. A reply
/// sealed for another request, by another member or for another purpose does not open
/// and releases nothing. The opened object goes to the sender and is never stored.
fn open_release(reply: &Value, aad: &str, pem: &str, home_public: &[u8]) -> Result<Value, Failure> {
    open_release_for(reply, aad, pem, home_public, false)
}

fn open_release_for(
    reply: &Value,
    aad: &str,
    pem: &str,
    home_public: &[u8],
    ssh: bool,
) -> Result<Value, Failure> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let field = |key: &str| {
        reply
            .get(key)
            .and_then(Value::as_str)
            .and_then(|text| b64.decode(text).ok())
    };
    let (Some(enc), Some(ciphertext)) = (field("enc"), field("ciphertext")) else {
        return Err(Failure::seal_invalid());
    };
    if reply.as_object().is_some_and(|members| members.len() != 3) {
        return Err(Failure::seal_invalid());
    }
    let plaintext = credentials_core::kem::open_auth(
        pem,
        home_public,
        &enc,
        &ciphertext,
        if ssh {
            SSH_SIGN_RELEASE_INFO
        } else {
            SECRET_RELEASE_INFO
        },
        aad.as_bytes(),
    )
    .map_err(|_| Failure::seal_invalid())?;
    let released: Value =
        serde_json::from_slice(&plaintext).map_err(|_| Failure::reply_invalid("shape"))?;
    let valid = if ssh {
        string_members(&released, &["status", "signature_b64url"], &[])
            && released["status"] == "signed"
            && released["signature_b64url"].as_str().is_some_and(|s| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(s)
                    .is_ok_and(|b| b.len() == 64)
            })
    } else {
        valid_released(&released)
    };
    if valid {
        Ok(released)
    } else {
        Err(Failure::reply_invalid("shape"))
    }
}

// ---------------------------------------------------------------------------------
// Status and list
// ---------------------------------------------------------------------------------

/// The `credential.status` body for a remote record: the local fields, read from
/// this vault's storage only, plus `remote_home` and `last_fetch_outcome`.
///
/// `ready` follows the local rule (`!fenced_out && state == active`).
/// `last_error_code` is the code behind the last authoritative home answer, which
/// survives later transport failures, invalid replies and restarts. `stale_pending` is
/// true while a forwarded report is unresolved. Status never calls the home, so it
/// cannot see a repair made only there: a consumer waiting for one polls `get_scoped`.
pub fn status_body(record: &RemoteRecord, fenced_out: bool) -> Value {
    let mut body = json!({
        "ready": !fenced_out && record.last_home_state == RemoteHomeState::Active,
        "last_error_code": record.last_home_error,
        "lease_held": !fenced_out,
        "credential_id": record.credential_id,
        "record_version": record.last_home_version,
        "stale_pending": record.reported_version.is_some(),
        "remote_home": record.home_member,
    });
    if let Some(outcome) = record.last_fetch_outcome.as_deref() {
        body["last_fetch_outcome"] = json!(outcome);
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_direct_answer_about_the_keys_stands_just_under_60_seconds_and_for_one_list() {
        let asked_at = tokio::time::Instant::now();
        let watched = Arc::new(json!({"peers": []}));
        let confirmed = ConfirmedKeys {
            watched: Arc::clone(&watched),
            answer: Value::Null,
            asked_at,
        };
        let after = |ms| asked_at + Duration::from_millis(ms);
        assert!(confirmed.stands(&watched, after(59_999)));
        assert!(!confirmed.stands(&watched, after(60_000)));
        // The next notice of the watch may say the same.
        assert!(!confirmed.stands(&Arc::new(json!({"peers": []})), after(0)));
    }

    #[test]
    fn optional_secret_name_preserves_the_existing_named_aad_golden_bytes() {
        let doc = include_str!("../../../../docs/wire-contract-v1.md");
        let block = doc
            .split("<!-- golden:federation.secret_use.aad -->\n```json\n")
            .nth(1)
            .unwrap()
            .split("\n```")
            .next()
            .unwrap();
        let bytes: String = serde_json::from_str(block).unwrap();
        let value: Value = serde_json::from_str(&bytes).unwrap();
        let text = |key: &str| value[key].as_str().unwrap();
        let mut aad = SecretAad {
            secret_name: Some(text("secret_name")),
            requester: text("requester"),
            home: text("home"),
            nonce: text("nonce"),
            recipient_key_id: text("recipient_key_id"),
            call_sha256: text("call_sha256"),
        };
        assert_eq!(
            serde_json::to_string(&aad).unwrap().as_bytes(),
            bytes.as_bytes()
        );
        aad.secret_name = None;
        let target_only = serde_json::to_value(aad).unwrap();
        assert!(target_only.get("secret_name").is_none());
        let mut expected = value;
        expected.as_object_mut().unwrap().remove("secret_name");
        assert_eq!(target_only, expected);
    }

    #[test]
    fn the_home_demand_adds_the_margin_and_saturates_instead_of_wrapping() {
        assert_eq!(home_demand(None), 62_500);
        assert_eq!(home_demand(Some(-5)), 62_500);
        assert_eq!(home_demand(Some(600_000)), 662_500);
        assert_eq!(home_demand(Some(i64::MAX - 1)), i64::MAX);
        assert_eq!(home_demand(Some(i64::MAX)), i64::MAX);
    }

    fn reply(expires_in_ms: Option<i64>, recheck_in_ms: Option<i64>) -> TokenReply {
        TokenReply {
            payload: "token".into(),
            expires_in_ms,
            recheck_in_ms,
            record_version: 1,
            project_id: None,
            account_id: None,
            identity: RecordIdentity::default(),
            categories: Vec::new(),
            refresh_adapter: Some("anthropic".into()),
            detected_plan: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn next_remote_read_releases_unusable_cached_replies() {
        use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
        use credentials_core::test_support::open_ready_sqlite;
        use credentials_core::{
            federation::NewRemoteRecord, key::MasterKey, test_support::TestTempDir,
        };

        let root = TestTempDir::new("remote-read-cache-sweep");
        let sqlite = open_ready_sqlite(&StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        EncryptedStore::migrate(&sqlite).unwrap();
        let store =
            Arc::new(EncryptedStore::open(sqlite, MasterKey::from_bytes([77; 32])).unwrap());
        let active = store
            .remote_add_audited(&NewRemoteRecord {
                provider_ids: Vec::new(),
                credential_id: "oauth:still-active".into(),
                home_member: HOME.into(),
                refresh_adapter: Some("anthropic".into()),
                detected_plan: None,
                identity: RecordIdentity::default(),
                home_version: 1,
                categories: Vec::new(),
            })
            .unwrap();
        let origin = tokio::time::Instant::now();
        let reader = Arc::new(RemoteReader::new(store, ["anthropic".into()]).with_clocks(
            Arc::new(move || origin.elapsed().as_millis() as i64),
            Arc::new(move || origin.elapsed().as_millis() as u64),
        ));
        let make_entry = |expires, recheck| CacheEntry {
            reply: Arc::new(reply(expires, recheck)),
            t0: Moment { mono: 0, wall: 0 },
        };
        let mut expired_replies = Vec::new();
        let waiting_record = RemoteRecord {
            credential_id: "oauth:short-recheck".into(),
            ..active.clone()
        };
        let waiting = reader.lease(&waiting_record);
        let serving = reader.lease(&active);
        serving.slot().try_lock().unwrap().cache = Some(make_entry(None, None));
        drop(serving);
        {
            let mut ids = reader.lock();
            // A caller still waiting on the first id keeps its ordering state; the
            // second has no flight, cache or waiter left once its reply is released.
            for (id, entry) in [
                ("oauth:short-recheck", make_entry(None, Some(1))),
                ("oauth:expires", make_entry(Some(EXPIRY_SKEW_MS + 1), None)),
            ] {
                expired_replies.push(Arc::downgrade(&entry.reply));
                let slot = ids.entry(id.into()).or_insert_with(|| {
                    Arc::new(tokio::sync::Mutex::new(IdState::new("test-incarnation")))
                });
                let mut state = slot.try_lock().unwrap();
                state.verdicts = 7;
                state.cache = Some(entry);
            }
        }

        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(matches!(
            reader.get(&active, None).await,
            RemoteAnswer::Served(_)
        ));
        assert!(expired_replies
            .iter()
            .all(|reply| reply.upgrade().is_none()));
        let ids = reader.lock();
        assert_eq!(waiting.slot().try_lock().unwrap().verdicts, 7);
        assert!(!ids.contains_key("oauth:expires"));
        assert!(ids[&active.credential_id]
            .try_lock()
            .unwrap()
            .cache
            .is_some());
    }

    #[test]
    fn the_lifetime_test_measures_from_the_send_time_and_subtracts_the_skew() {
        let hour = reply(Some(3_600_000), None);
        assert!(lifetime_ok(&hour, 0, 600_000));
        // 3600 s − 60 s skew − 2940 s elapsed = 600 s left: exactly the demand.
        assert!(lifetime_ok(&hour, 2_940_000, 600_000));
        assert!(!lifetime_ok(&hour, 2_940_001, 600_000));
        // Nothing left past the skew is never served, whatever the demand.
        assert!(!lifetime_ok(&reply(Some(60_000), None), 0, 0));
        // No expiry: no lifetime bound (the residence cap bounds it instead).
        assert!(lifetime_ok(&reply(None, None), i64::MAX, i64::MAX));
    }

    #[test]
    fn residence_is_capped_at_300_s_and_by_recheck_in_ms() {
        let entry = |recheck| CacheEntry {
            reply: Arc::new(reply(None, recheck)),
            t0: Moment { mono: 0, wall: 0 },
        };
        assert!(entry(None).resident(299_999));
        assert!(!entry(None).resident(300_000));
        assert!(!entry(None).resident(300_001));
        assert!(entry(Some(300_000)).resident(299_999));
        assert!(!entry(Some(300_000)).resident(300_000));
        assert!(entry(Some(300_001)).resident(299_999));
        assert!(!entry(Some(300_001)).resident(300_000));
        assert!(entry(Some(40_000)).resident(39_999));
        assert!(!entry(Some(40_000)).resident(40_000));
        assert!(!entry(Some(900_000)).resident(300_000));
        assert!(!entry(Some(0)).resident(0));
    }

    #[test]
    fn the_two_clocks_may_move_5000_ms_apart_and_not_5001() {
        let start = Moment {
            mono: 10_000,
            wall: 1_800_000_000_000,
        };
        let elapsed = |mono_ms: u64, wall_ms: i64| {
            start.elapsed_ms(Moment {
                mono: start.mono + mono_ms,
                wall: start.wall + wall_ms,
            })
        };
        assert_eq!(elapsed(60_000, 60_000), Some(60_000));
        // The longer time counts, so a short sleep isn't lost.
        assert_eq!(elapsed(60_000, 65_000), Some(65_000));
        assert_eq!(elapsed(60_000, 65_001), None);
        assert_eq!(elapsed(60_000, 55_000), Some(60_000));
        assert_eq!(elapsed(60_000, 54_999), None);
        // The clock was set back to before the start.
        assert_eq!(elapsed(1_000, -3_600_000), None);
    }

    #[test]
    fn diagnostic_codes_keep_48_bytes_and_replace_one_byte_over() {
        let at_cap = "a".repeat(48);
        assert_eq!(diagnostic_code(&at_cap), at_cap);
        assert_eq!(diagnostic_code(&format!("{at_cap}a")), "unrecognised");
    }

    const HOME: &str = "fed-computer:aa11bb22cc33dd44ee55ff6600112233";
    const SELF: &str = "fed-computer:11223344556677889900112233445566";

    fn row(error: Value) -> (String, &'static str, Option<String>, Effect) {
        let failure = map_home_refusal(&error, HOME, SELF);
        (
            failure.refusal.code.to_string(),
            failure.refusal.class,
            failure.refusal.remedy_member,
            failure.effect,
        )
    }

    /// One assertion per home-outcome row of the consumer table: code, class,
    /// `remedy_member` and stored effect.
    #[test]
    fn every_home_refusal_row_maps_to_its_answer_and_stored_effect() {
        use RemoteHomeState::{Corrupt, NeedsReauth};
        let state = Effect::State;
        assert_eq!(
            row(json!({"code": "not_found", "class": "permanent"})),
            ("not_found".into(), "permanent", None, state(NeedsReauth))
        );
        assert_eq!(
            row(json!({"code": "needs_reauth", "class": "auth_required"})),
            (
                "needs_reauth".into(),
                "auth_required",
                Some(HOME.into()),
                state(NeedsReauth)
            )
        );
        assert_eq!(
            row(json!({"code": "corrupt", "class": "permanent"})),
            ("corrupt".into(), "permanent", None, state(Corrupt))
        );
        for (code, class) in [
            ("refresh_failed", "transient"),
            ("refresh_unsupported", "permanent"),
            ("vault_locked", "transient"),
            ("store_error", "transient"),
            ("ttl_unsatisfiable", "context_overflow"),
        ] {
            assert_eq!(
                row(json!({"code": code, "class": class})),
                (code.to_string(), class, None, Effect::OutcomeOnly),
                "{code}"
            );
        }
        assert_eq!(
            row(
                json!({"code": "remote_setup_incomplete", "class": "permanent", "remedy_member": HOME})
            ),
            (
                "remote_setup_incomplete".into(),
                "permanent",
                Some(HOME.into()),
                state(NeedsReauth)
            )
        );
        // The home names the requester as it attested it, which may differ from this
        // vault's (wrong) self id; either way it is this vault's to fix.
        let attested = "fed-computer:99999999999999999999999999999999";
        assert_eq!(
            row(
                json!({"code": "remote_setup_incomplete", "class": "permanent", "remedy_member": attested})
            ),
            (
                "remote_setup_incomplete".into(),
                "permanent",
                Some(attested.into()),
                state(NeedsReauth)
            )
        );
        assert_eq!(
            row(json!({"code": "home_unavailable", "class": "transient"})),
            (
                "home_unavailable".into(),
                "transient",
                None,
                Effect::OutcomeOnly
            )
        );
        let unknown = map_home_refusal(&json!({"code": "Weird Code!"}), HOME, SELF);
        assert_eq!(unknown.refusal.code, "home_unavailable");
        assert_eq!(unknown.effect, Effect::OutcomeOnly);
        assert_eq!(
            unknown.diagnostic.as_deref(),
            Some("home_refusal:unrecognised")
        );
    }

    #[test]
    fn frame_codes_split_into_callosum_classes_and_home_error_frames() {
        for code in [
            "fed_not_exposed",
            "fed_unknown_module",
            "fed_bad_call",
            "fed_payload_too_big",
        ] {
            let failure = map_frame_code(code);
            assert_eq!(failure.refusal.code, "federation_setup_invalid", "{code}");
            assert_eq!(failure.refusal.class, "permanent");
            assert_eq!(failure.effect, Effect::OutcomeOnly);
        }
        for code in [
            "fed_busy",
            "fed_ledger_full",
            "fed_target_unavailable",
            "fed_internal",
            "fed_partition",
            "fed_deadline",
            "fed_shutdown",
            "fed_internal [effect:applied]",
            "fed_something_new",
        ] {
            let failure = map_frame_code(code);
            assert_eq!(failure.refusal.code, "home_unreachable", "{code}");
            assert_eq!(failure.refusal.class, "transient");
        }
        let frame = map_frame_code("unknown_method");
        assert_eq!(frame.refusal.code, "home_unavailable");
        assert_eq!(
            frame.diagnostic.as_deref(),
            Some("home_error_frame:unknown_method")
        );
    }

    fn wire(adapter: Option<&str>) -> WireTokenReply {
        serde_json::from_value(json!({
            "payload": "token",
            "expires_in_ms": 1000,
            "record_version": 2,
            "identity": {"account_id": "acct"},
            "categories": ["llm-provider"],
            "refresh_adapter": adapter,
            "detected_plan": {"tier": "max_20x", "raw": null, "observed_at_ms": 1},
        }))
        .expect("wire reply")
    }

    #[test]
    fn reply_validation_refuses_each_listed_fault() {
        let adapters: BTreeSet<String> = ["anthropic".to_string()].into();
        assert!(validate_reply(wire(Some("anthropic")), &adapters).is_ok());
        assert_eq!(
            validate_reply(wire(Some("unregistered")), &adapters).err(),
            Some("refresh_adapter")
        );
        assert_eq!(
            validate_reply(wire(None), &adapters).err(),
            Some("refresh_adapter")
        );
        let mut empty = wire(Some("anthropic"));
        empty.payload.clear();
        assert_eq!(
            validate_reply(empty, &adapters).err(),
            Some("empty_payload")
        );
        let mut control = wire(Some("anthropic"));
        control.identity.email = Some("me\u{7}@example.com".into());
        assert_eq!(validate_reply(control, &adapters).err(), Some("identity"));
        let mut tier = wire(Some("anthropic"));
        tier.detected_plan.as_mut().unwrap().tier = Some("MAX!".into());
        assert_eq!(validate_reply(tier, &adapters).err(), Some("plan_tier"));
        assert!(
            serde_json::from_value::<WireTokenReply>(json!({
                "payload": "token",
                "record_version": 1,
                "refresh_token": "never",
            }))
            .is_err(),
            "a field outside the list refuses the whole reply"
        );
    }
}
