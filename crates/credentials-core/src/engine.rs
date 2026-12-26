//! The crash-safe OAuth refresh engine: single-flight refresh-on-read and startup
//! reconciliation, built on the store's durable intent log.
//!
//! ## The refresh state machine (per credential)
//!
//! 1. **Intent (txn1, fsynced):** before calling the provider, durably record a
//!    `refresh_intent` (the version refreshed from + a hash of the refresh token).
//! 2. **Call:** the adapter exchanges the refresh token at the provider; the new
//!    tokens are staged in memory only.
//! 3. **Commit (txn2, fenced + fsynced):** write the new tokens at `version + 1`
//!    and clear the intent in ONE transaction. Only post-commit is the new payload
//!    visible to a `get`.
//!
//! A crash between step 1 and step 3 leaves a dangling intent that reconciliation
//! resolves at the next start. A lease handover that fences step 3 (`StoreError::Fenced`)
//! leaves the EXACT same durable state as that crash — a dangling intent + the old
//! tokens — so a single reconciliation path covers both (the convergence property).
//! If the store refuses step 3, the engine tries again for a few seconds while it still
//! holds the tokens. A commit that fails for good leaves the same uncertainty. Reads that observe
//! an intent recheck it under the single-flight lock and refuse until reconciliation
//! or an admin replacement resolves it, even if the access token has not expired. One read
//! need not wait: when the intent belongs to an early renewal (below) that is still
//! running, and the read itself wants no renewal, it is served the stored token at once.
//!
//! ## Single-flight
//!
//! Per `credential_id`, an in-process async lock ensures N concurrent `get`s that
//! all see a stale token trigger EXACTLY ONE upstream refresh: the first holder
//! refreshes and commits `version + 1`; every waiter then observes the bumped
//! version and returns the fresh record without a second upstream call. After a
//! retryable failure, queued reads share the refusal if the record is unchanged.
//! A read arriving after that attempt can retry, except while the provider has asked for a
//! pause.
//!
//! ## Rate limits
//!
//! If a provider answers a renewal with 429 (too many requests), the login isn't renewed
//! again until the time in its `Retry-After`, or for a short while if it names none. Reads
//! that want a renewal meanwhile get the same retryable failure without another request,
//! and all others are served as usual. Only a refusal that the adapter returns as
//! `Status(429, _)` starts a pause. A lost or unreadable reply doesn't, because it leaves
//! open whether the provider already used up the refresh token.
//!
//! A renewal that the vault's own stop interrupted counts as such a pause too, from the time
//! it began: a vault that is restarted again and again, and stops in every renewal, asks the
//! provider at most once in that time.
//!
//! ## Early renewal
//!
//! A token that was just served to another computer and ends within minutes is renewed
//! in the background (`RefreshEngine::renew_ahead`), so that the computer's next question
//! doesn't have to wait for the provider. It takes the same lock, intent and commit as a
//! read's renewal, so no refresh token is ever sent twice at once. A read that wants a
//! renewal meanwhile joins it and shares its result. Every other read keeps getting the
//! old token, which is good for minutes: an early renewal must not delay or fail a read
//! that would have worked without it.
//!
//! ## Startup reconciliation (boot gate)
//!
//! On boot, before the read surface serves any `get`, reconciliation scans the
//! intent log and resolves every dangling intent. Nobody knows whether the provider had
//! already replaced the refresh token. If it had, only the lost reply held the new one, so
//! the login is dead whatever the vault does. Trying the stored token once more therefore
//! costs nothing, and it keeps a login that the provider never touched. So the intent is
//! cleared, exactly as after a reply that got lost while the vault was running: the next read
//! that needs a new token renews once, and only the provider's clear refusal ends the login.
//! Reconciliation itself never sends a refresh token. Two cases are decided on the spot: an
//! adapter that can check a login without renewing it says whether it is still good, and a
//! stored refresh token that isn't the one of the intent needs a new sign-in, because
//! something wrote the record without clearing the intent.
//!
//! This is safe because the vault's
//! single-writer lease means a replacement instance cannot acquire the database
//! (and thus cannot serve) until the previous instance has released it — so every
//! intent a crashed/superseded instance left is on disk before this scan runs, and
//! no `get` is served until each is resolved. Runtime intents (a refresh in flight
//! right now) are never touched by reconciliation; they are governed purely by
//! single-flight.

use std::collections::HashMap;
use std::future::{poll_fn, Future};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use crate::audit::{AlarmReason, AuditCtx, AuditOp, AuthEventKind};
use crate::granted_scopes::ReportedScope;
use crate::oauth::OAuthCredential;
use crate::record::{ClaudeOrgIdentity, VaultRecord};
use crate::refresh_adapters::{
    record_renewal, HttpTransport, RefreshAdapter, RefreshError, Renewal, ValidityOutcome,
};
use crate::store::{
    refresh_token_hash, AuthObservation, ClaudeProfileProbe, EncryptedStore, RefreshIntent,
    StoreOpError,
};

#[path = "engine_renewals.rs"]
mod renewals;
use renewals::{Renewals, RenewedRow};
pub use renewals::{EARLY_RENEWAL_LIMIT_MS, EARLY_RENEWAL_MIN_AGE_MS};
#[path = "engine_rate_limits.rs"]
mod rate_limits;
use rate_limits::{RateLimits, RenewalHttp};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProfileAfterRefresh {
    Hold,
    Skip,
}

/// When a read renews the token before it answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RenewWhen {
    /// The token is ending, too short for the caller, or reported as refused.
    Needed,
    /// Always, if the login can be renewed.
    Forced,
    /// The token ends within [`EARLY_RENEWAL_LIMIT_MS`] and has used up a part of its life.
    /// Nobody waits for the answer.
    Early,
}

impl RenewWhen {
    fn forced(force_refresh: bool) -> Self {
        if force_refresh {
            Self::Forced
        } else {
            Self::Needed
        }
    }
}

/// Default clock skew (ms) treated as "about to expire": a token within this of
/// its expiry is refreshed proactively so a call does not start on a token that
/// expires mid-flight.
pub const DEFAULT_EXPIRY_SKEW_MS: i64 = 60_000;

/// How long after a credential's current version was written a consumer's stale
/// report may NOT force a refresh.
///
/// A report (`credential.report_auth_failure`) marks the token `stale_pending`, and
/// the next read would refresh it. A consumer that misreads provider refusals as bad
/// tokens reports every one, and each report used to cost an upstream exchange:
/// measured, 43 refreshes of one ChatGPT login in a day, 11 of them in 22 seconds.
/// OpenAI, Anthropic and antigravity rotate the refresh token on every exchange and
/// revoke the whole token family on reuse, so a burst endangers the login itself.
///
/// Inside the window a stale-marked read serves the current token and makes no
/// upstream call; the mark is kept, so the first read after the window refreshes
/// without the consumer reporting again. Only the report path is held back: a token
/// that is expiring, empty, or shorter than the caller's `min_ttl_ms` refreshes as
/// before. The window is half-open: a version written exactly this long ago
/// refreshes.
pub const REPORT_REFRESH_COOLDOWN_MS: i64 = 60_000;

/// How long the engine tries to save new tokens that the store refused.
///
/// The provider may already have withdrawn the old refresh token, and the new one
/// exists only in memory until it is saved, so giving up costs the person a sign-in.
/// The credential's readers wait meanwhile.
pub const SAVE_RETRY_LIMIT: Duration = Duration::from_secs(10);
const SAVE_RETRY_PAUSE: Duration = Duration::from_millis(250);

/// What the diagnostics call a renewal that the vault's own stop interrupted, beside the
/// names of the provider's failures.
const INTERRUPTED: &str = "interrupted";

/// How a dangling intent was resolved by reconciliation. Returned so the caller
/// (the module) can drive the audit log / alarms; the resolution itself is already
/// applied to the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reconciliation {
    /// A non-mutating validity check proved the stored refresh state still valid;
    /// the intent was cleared and the record left active.
    ClearedValid { credential_id: String },
    /// Resolved to `needs_reauth` and the intent cleared: a check proved the login invalid,
    /// or the stored refresh token isn't the one of the intent. Carries why, for the audit
    /// alarm.
    NeedsReauth {
        credential_id: String,
        reason: ReauthReason,
    },
    /// Nobody could tell whether the interrupted renewal reached the provider. The intent
    /// was cleared and the record is active, so the next read that needs a new token asks
    /// the provider, whose answer decides.
    LeftToNextRead { credential_id: String },
    /// The intent referenced a credential that no longer exists (or was already
    /// resolved); the orphan intent was cleared, nothing else to do.
    OrphanCleared { credential_id: String },
}

/// Why a dangling intent resolved to `needs_reauth` (for the audit alarm).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReauthReason {
    // Note for anyone adding a variant: [`ReauthReason::as_str`] is written to a
    // durable diagnostics row, so a name here becomes a stored value an operator
    // reads after an incident. Keep them short and descriptive of the CAUSE.
    /// A non-mutating check ran and proved the stored refresh state invalid.
    CheckInvalid,
    /// The stored refresh token's hash did not match the intent's — a write
    /// occurred without clearing the intent (rogue / corruption guard).
    HashMismatch,
}

impl ReauthReason {
    /// The stable string recorded for this reason.
    ///
    /// Distinct from `Debug` because this value is persisted: a rename of the variant
    /// must not silently change what past rows meant.
    pub fn as_str(self) -> &'static str {
        match self {
            ReauthReason::CheckInvalid => "check_invalid",
            ReauthReason::HashMismatch => "hash_mismatch",
        }
    }
}

/// A refresh-on-read failure surfaced to the read surface.
#[derive(Debug)]
pub enum EngineError {
    /// The underlying store failed (typed; includes `Fenced`, `NeedsReauth`, ...).
    Store(StoreOpError),
    /// The refresh adapter named by the record is not registered.
    UnknownAdapter(String),
    /// The provider refused or the refresh could not complete. The stored record
    /// is unchanged (or marked `needs_reauth` on a definitively dead token).
    RefreshFailed(RefreshError),
}

/// A credential served by [`RefreshEngine::get_with_refresh_status`].
///
/// `refreshed_for_min_ttl` lets the caller check its floor against a freshly
/// exchanged token. A read can perform that exchange or join another reader's
/// exchange. A higher record version alone does not establish that one occurred.
#[derive(Debug)]
pub struct GetWithRefreshStatus {
    /// Internal lifetime of the row read; never projected onto consumer replies.
    pub incarnation: String,
    pub record: VaultRecord,
    pub refreshed_for_min_ttl: bool,
    /// An unmapped plan stored by this read's successful refresh commit. Diagnostic
    /// data for the daemon only; never projected onto consumer replies.
    pub unmapped_plan: Option<UnmappedPlanObservation>,
    /// On the engine clock, when a refresh this read wanted becomes allowed: set only
    /// when the report cooldown held that refresh back. A caller that can only answer
    /// with durations subtracts engine-clock now to get the time left.
    pub refresh_deferred_until_ms: Option<i64>,
    /// Lowercase-hex SHA-256 of the exact encrypted bytes this read served, taken from
    /// the same row read as `record`.
    ///
    /// It identifies one stored VERSION of the material, not just a version number: a
    /// delete and re-create of the id restarts `record_version` at 1, so a caller that
    /// must recognise "the same bytes I already accounted for" needs this digest. Read
    /// beside the record and never recomputed from it, so the two cannot describe
    /// different rows.
    pub stored_digest_hex: String,
}

/// Provider plan metadata only: no tokens, headers or account identity. The raw
/// string is untrusted provider text; the daemon must escape and bound its output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmappedPlanObservation {
    pub credential_id: String,
    pub provider: &'static str,
    pub raw: String,
}

impl UnmappedPlanObservation {
    fn committed(credential_id: &str, record: &VaultRecord) -> Option<Self> {
        let provider = match record.refresh_adapter.as_deref()? {
            "anthropic" => "anthropic",
            "openai" => "chatgpt",
            "xai" => "xai",
            _ => return None,
        };
        let plan = record.detected_plan.as_ref()?;
        if plan.tier.is_some() {
            return None;
        }
        Some(Self {
            credential_id: credential_id.to_owned(),
            provider,
            raw: plan.raw.clone()?,
        })
    }
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::Store(e) => write!(f, "{e}"),
            EngineError::UnknownAdapter(n) => write!(f, "no refresh adapter named '{n}'"),
            EngineError::RefreshFailed(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<StoreOpError> for EngineError {
    fn from(e: StoreOpError) -> Self {
        EngineError::Store(e)
    }
}

/// The refresh engine: owns the encrypted store, the adapter registry, the HTTP
/// transport, and the per-credential single-flight locks.
#[derive(Clone)]
pub struct RefreshEngine {
    store: Arc<EncryptedStore>,
    adapters: Arc<HashMap<String, Arc<dyn RefreshAdapter>>>,
    http: Arc<dyn HttpTransport>,
    skew_ms: i64,
    // The wall clock used for a record's age (report cooldown, early renewal), the pause
    // after a provider's rate limit and outage diagnostics. Real time in production;
    // replaceable through `with_clock` so a test can stand at an exact offset from a
    // record's write time. Expiry checks have their own clock, so a test pinning the age
    // cannot move expiry.
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    // The wall clock a token's remaining life is measured on. Always real time in production.
    expiry_clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    // Per-credential single-flight locks, created on demand. The map mutex is held
    // only to prune/look up/insert a lock handle (never across an await); the per-id
    // tokio mutex is the one held across the refresh await. Weak entries let unused
    // ids be reclaimed without evicting locks still owned by holders or waiters.
    inflight: Arc<Mutex<HashMap<String, InflightEntry>>>,
    renewals: Arc<Renewals>,
    rate_limits: Arc<RateLimits>,
    // Test-only crash seam: fired AFTER the intent is durably committed and the new
    // tokens are staged, but BEFORE the commit transaction. The kill-9 conformance
    // helper sets this to a closure that signals readiness and parks forever, so a
    // parent test can SIGKILL it at exactly the response->commit gap. Compiled in
    // ONLY under the `kill9-test-seam` feature, so the release vault has no
    // block-before-commit path at all.
    #[cfg(feature = "kill9-test-seam")]
    pre_commit: Arc<Mutex<Option<PreCommitHook>>>,
    #[cfg(test)]
    after_snapshot: Arc<Mutex<Option<AfterSnapshotHook>>>,
    #[cfg(any(test, feature = "test-support"))]
    before_flight_wait: Arc<Mutex<Option<BeforeFlightWaitHook>>>,
    #[cfg(test)]
    credential_opens: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    plan_observation_finished: Arc<tokio::sync::Notify>,
}

#[cfg(feature = "kill9-test-seam")]
type PreCommitHook = Box<dyn Fn() + Send + Sync>;
#[cfg(test)]
type AfterSnapshotHook = Box<dyn FnOnce() + Send>;
#[cfg(any(test, feature = "test-support"))]
type BeforeFlightWaitHook = Box<dyn FnOnce() + Send>;

struct InflightEntry {
    lock: Weak<tokio::sync::Mutex<()>>,
    last_refresh: Option<(String, u64)>,
    // Readers already queued when an exchange begins can share its failure, even
    // if they first queued behind an admin operation. Completion detaches the slot
    // so readers that queue later cannot see the failure. Waiters also match the
    // record version and the incarnation, which distinguishes a deleted row from
    // a new credential created under the same ID.
    failure_slot: Option<Arc<OnceLock<FailedRefresh>>>,
}

struct GetFlight {
    incarnation: String,
    initial_version: u64,
    failure_slot: Option<Arc<OnceLock<FailedRefresh>>>,
}

struct FailedRefresh {
    incarnation: String,
    version: u64,
    refusal: RetryableRefusal,
}

/// Only the failure classification is shared. Provider text can contain secrets.
#[derive(Clone, Copy)]
enum RetryableRefusal {
    Transport,
    Decode,
    Status(u16),
}

impl RetryableRefusal {
    fn from_error(error: &EngineError) -> Option<Self> {
        let EngineError::RefreshFailed(error) = error else {
            return None;
        };
        match error {
            RefreshError::Transport(_) => Some(Self::Transport),
            RefreshError::Decode(_) => Some(Self::Decode),
            RefreshError::Status(status, _) => Some(Self::Status(*status)),
            RefreshError::InvalidGrant(_) | RefreshError::SubscriptionRequired => None,
        }
    }

    fn into_error(self) -> EngineError {
        EngineError::RefreshFailed(match self {
            Self::Transport => RefreshError::Transport(String::new()),
            Self::Decode => RefreshError::Decode(String::new()),
            Self::Status(status) => RefreshError::Status(status, String::new()),
        })
    }
}

impl RefreshEngine {
    /// Build an engine over a store, an adapter registry, and an HTTP transport.
    pub fn new(
        store: Arc<EncryptedStore>,
        adapters: Vec<Arc<dyn RefreshAdapter>>,
        http: Arc<dyn HttpTransport>,
    ) -> Self {
        let adapters = adapters
            .into_iter()
            .map(|a| (a.name().to_string(), a))
            .collect();
        RefreshEngine {
            store,
            adapters: Arc::new(adapters),
            http,
            skew_ms: DEFAULT_EXPIRY_SKEW_MS,
            clock: Arc::new(now_ms),
            expiry_clock: Arc::new(now_ms),
            inflight: Arc::default(),
            renewals: Arc::default(),
            rate_limits: Arc::default(),
            #[cfg(feature = "kill9-test-seam")]
            pre_commit: Arc::default(),
            #[cfg(test)]
            after_snapshot: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            before_flight_wait: Arc::default(),
            #[cfg(test)]
            credential_opens: Arc::default(),
            #[cfg(test)]
            plan_observation_finished: Arc::default(),
        }
    }

    /// Install the test-only pre-commit hook (see the field docs). Available only
    /// under the `kill9-test-seam` feature; the kill-9 helper uses it to park.
    #[cfg(feature = "kill9-test-seam")]
    pub fn set_pre_commit_hook(&self, hook: Box<dyn Fn() + Send + Sync>) {
        *self.pre_commit.lock().unwrap_or_else(|p| p.into_inner()) = Some(hook);
    }

    #[cfg(test)]
    pub(crate) fn set_after_snapshot_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self.after_snapshot.lock().unwrap() = Some(Box::new(hook));
    }

    #[cfg(test)]
    pub(crate) fn credential_opens_for_test(&self) -> usize {
        self.credential_opens
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) async fn wait_for_plan_observation_for_test(&self) {
        self.plan_observation_finished.notified().await;
    }

    /// Signal when a get queues for a held single-flight lock.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_before_flight_wait_hook_for_test(&self, hook: impl FnOnce() + Send + 'static) {
        *self.before_flight_wait.lock().unwrap() = Some(Box::new(hook));
    }

    /// Override the expiry skew (mostly for tests).
    pub fn with_skew_ms(mut self, skew_ms: i64) -> Self {
        self.skew_ms = skew_ms;
        self
    }

    /// Replace the clock for a record's age, the pause after a provider's rate limit and
    /// outage diagnostics (for tests). It returns Unix milliseconds, the unit of the store's
    /// `updated_at_ms`.
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    pub fn clock_ms(&self) -> i64 {
        (self.clock)()
    }

    /// Replace the clock that a token's remaining life is measured on.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_expiry_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.expiry_clock = clock;
        self
    }

    /// The time that a token's remaining life is measured from, in Unix milliseconds.
    pub fn expiry_clock_ms(&self) -> i64 {
        (self.expiry_clock)()
    }

    /// The underlying store (for the module's read/admin surfaces).
    pub fn store(&self) -> &Arc<EncryptedStore> {
        &self.store
    }

    /// Refuse new renewals and wait for the running ones, `limit` at most. Call it before
    /// the process ends: a provider may already have replaced a token whose new value
    /// only the running renewal holds. Returns how many didn't finish.
    pub async fn finish_renewals(&self, limit: Duration) -> usize {
        self.renewals.finish(limit).await
    }

    /// Whether a renewal of this credential ended without a stored result. Reads refuse
    /// such a credential with `needs_reauth`, although its record still says `active`
    /// until the next start resolves it.
    pub fn renewal_lost(&self, credential_id: &str) -> Result<bool, StoreOpError> {
        self.renewals.has_ownerless_intent(credential_id, || {
            self.store.has_refresh_intent(credential_id)
        })
    }

    async fn blocking_store<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&EncryptedStore) -> Result<T, StoreOpError> + Send + 'static,
    ) -> Result<T, StoreOpError> {
        let store = Arc::clone(&self.store);
        #[cfg(test)]
        let credential_opens = Arc::clone(&self.credential_opens);
        tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            let before = crate::store::CREDENTIAL_OPEN_COUNT.get();
            let result = operation(&store);
            #[cfg(test)]
            credential_opens.fetch_add(
                crate::store::CREDENTIAL_OPEN_COUNT.get() - before,
                std::sync::atomic::Ordering::Relaxed,
            );
            result
        })
        .await
        .map_err(|_| StoreOpError::Store("vault store task failed".into()))?
    }

    /// Read a credential, refreshing first if it is stale (or `force_refresh`).
    ///
    /// `min_ttl_ms`: if set, a token with less than this remaining is refreshed.
    /// Refresh is single-flight per credential. A non-refreshable record is served
    /// as-is unless it carries a consumer report marker, which must terminally latch
    /// because no refresh path can recover it. A refreshable record carrying that
    /// marker refreshes unless its current version was written inside
    /// [`REPORT_REFRESH_COOLDOWN_MS`]; then it is served as-is until the window passes.
    /// Fails closed on a
    /// `needs_reauth`/quarantined record (the store's typed errors propagate).
    pub async fn get(
        &self,
        credential_id: &str,
        min_ttl_ms: Option<i64>,
        force_refresh: bool,
    ) -> Result<VaultRecord, EngineError> {
        self.get_with_refresh_status(credential_id, min_ttl_ms, force_refresh)
            .await
            .map(|result| result.record)
    }

    /// Read a credential and report whether its minimum-TTL demand was evaluated
    /// against an exchange, including one shared with another reader. An admin
    /// replacement is not an exchange.
    pub async fn get_with_refresh_status(
        &self,
        credential_id: &str,
        min_ttl_ms: Option<i64>,
        force_refresh: bool,
    ) -> Result<GetWithRefreshStatus, EngineError> {
        self.get_for_incarnation(
            credential_id,
            None,
            None,
            min_ttl_ms,
            RenewWhen::forced(force_refresh),
            ProfileAfterRefresh::Hold,
        )
        .await
    }

    /// Whether [`Self::renew_ahead`] may have work for a token just served from `record`:
    /// the login can be renewed and the token ends within [`EARLY_RENEWAL_LIMIT_MS`].
    pub fn ends_soon(&self, record: &VaultRecord) -> bool {
        self.renewal(record) == Some(Renewal::Renewable)
            && renewals::ends_soon(record, self.expiry_clock_ms())
    }

    /// How a sign-in goes on when its token ends, or `None` for any other record. An adapter
    /// that nobody knows reads as renewable: the renewal then says that it is missing.
    fn renewal(&self, record: &VaultRecord) -> Option<Renewal> {
        let oauth = record.oauth.as_ref().filter(|_| record.is_refreshable())?;
        let own = record
            .refresh_adapter
            .as_ref()
            .and_then(|name| self.adapters.get(name))
            .map(|adapter| adapter.renewal(oauth));
        Some(
            own.or_else(|| record_renewal(record))
                .unwrap_or(Renewal::Renewable),
        )
    }

    /// Renew a login whose token ends soon, before a read needs it.
    ///
    /// Does nothing unless the token ends within [`EARLY_RENEWAL_LIMIT_MS`], was stored at
    /// least [`EARLY_RENEWAL_MIN_AGE_MS`] ago and has used up an eighth of its life, nor
    /// while another early renewal of the login is under way, nor once the vault is stopping.
    /// Returns a plan the renewal reported that the vault doesn't know, which the caller logs
    /// as after a read.
    ///
    /// A failure is recorded as any renewal's is, and has the same consequences. If the
    /// provider couldn't be reached, or its adapter takes the answer for a passing failure,
    /// the stored token stays in service. But if the adapter takes the answer for the end of
    /// the login, or if the new token can't be saved, the login needs a new sign-in from then
    /// on, although its old token still had minutes left. An MCP adapter does that also for a
    /// success without usable tokens, because the old refresh token may be used up.
    ///
    /// The login counts as being renewed from this call on, not only once the returned future
    /// is polled. The vault calls this before it hands a token to another computer, so once
    /// that computer has the token, a renewal that isn't under way any more has ended.
    pub fn renew_ahead(
        &self,
        credential_id: &str,
        incarnation: &str,
    ) -> impl Future<Output = Option<UnmappedPlanObservation>> + Send {
        let claim = self.renewals.claim_early(credential_id);
        let engine = self.clone();
        let (id, incarnation) = (credential_id.to_owned(), incarnation.to_owned());
        async move {
            let _claim = claim?;
            engine
                .get_for_incarnation(
                    &id,
                    Some(&incarnation),
                    None,
                    None,
                    RenewWhen::Early,
                    ProfileAfterRefresh::Hold,
                )
                .await
                .ok()?
                .unmapped_plan
        }
    }

    /// Whether a [`Self::renew_ahead`] of this login is under way, also one that will find
    /// nothing to do.
    #[cfg(any(test, feature = "test-support"))]
    pub fn renews_ahead_for_test(&self, credential_id: &str) -> bool {
        self.renewals.is_claimed_early(credential_id)
    }

    /// Serve only the row lifetime admitted by handle resolution or authorization.
    pub async fn get_in_incarnation(
        &self,
        credential_id: &str,
        incarnation: &str,
        min_ttl_ms: Option<i64>,
        force_refresh: bool,
    ) -> Result<GetWithRefreshStatus, EngineError> {
        self.get_for_incarnation(
            credential_id,
            Some(incarnation),
            None,
            min_ttl_ms,
            RenewWhen::forced(force_refresh),
            ProfileAfterRefresh::Hold,
        )
        .await
    }

    pub async fn get_in_settings_record(
        &self,
        credential_id: &str,
        pin: &crate::store::SettingsReadPin,
        min_ttl_ms: Option<i64>,
    ) -> Result<GetWithRefreshStatus, EngineError> {
        self.get_for_incarnation(
            credential_id,
            Some(&pin.incarnation),
            Some(pin),
            min_ttl_ms,
            RenewWhen::Needed,
            ProfileAfterRefresh::Hold,
        )
        .await
    }

    /// Get a profile snapshot only for a Claude login still missing organization
    /// identity. Use the normal rotation path for expiring tokens, but do not
    /// launch the refresh's extra profile read: the start pass reads it directly.
    pub async fn prepare_claude_identity_probe(
        &self,
        credential_id: &str,
    ) -> Result<Option<ClaudeProfileProbe>, EngineError> {
        let id = credential_id.to_owned();
        let Some(mut probe) = self
            .blocking_store(move |store| store.claude_profile_probe(&id))
            .await?
        else {
            return Ok(None);
        };
        if probe.record.identity.has_claude_org_identity() {
            return Ok(None);
        }
        if self.renewal(&probe.record) == Some(Renewal::Renewable)
            && self.is_stale(&probe.record, None)
        {
            let result = self
                .get_for_incarnation(
                    credential_id,
                    Some(&probe.incarnation),
                    None,
                    None,
                    RenewWhen::Needed,
                    ProfileAfterRefresh::Skip,
                )
                .await?;
            probe.record = result.record;
            if !probe.record.is_claude_login()
                || probe.record.oauth.is_none()
                || probe.record.identity.has_claude_org_identity()
            {
                return Ok(None);
            }
        }
        Ok(Some(probe))
    }

    pub async fn commit_startup_claude_identity(
        &self,
        probe: ClaudeProfileProbe,
        identity: ClaudeOrgIdentity,
    ) -> Result<bool, StoreOpError> {
        // Do not advance the version between a refresh's snapshot and intent.
        // The slow profile request is already over before taking this lock.
        let lock = self.inflight_lock(&probe.credential_id);
        let guard = lock.lock_owned().await;
        self.blocking_store(move |store| {
            let _guard = guard;
            store.commit_claude_profile(probe, Some(identity), None)
        })
        .await
    }

    async fn get_for_incarnation(
        &self,
        credential_id: &str,
        expected_incarnation: Option<&str>,
        settings_read: Option<&crate::store::SettingsReadPin>,
        min_ttl_ms: Option<i64>,
        renew: RenewWhen,
        profile: ProfileAfterRefresh,
    ) -> Result<GetWithRefreshStatus, EngineError> {
        // Retain the entry before reading SQLite so a refresh that finishes
        // before we can wait still leaves its committed version for us to check.
        let lock = self.inflight_lock(credential_id);
        let id = credential_id.to_owned();
        let expected = expected_incarnation.map(str::to_owned);
        let initial_pin = settings_read.cloned();
        #[cfg(test)]
        let after_snapshot = Arc::clone(&self.after_snapshot);
        let initial = self
            .blocking_store(move |store| {
                let snapshot = match (initial_pin, expected) {
                    (Some(pin), _) => store.get_pinned_snapshot(&id, &pin)?,
                    (None, Some(incarnation)) => store.get_snapshot(&id, &incarnation)?,
                    (None, None) => store.get_with_stale_pending_and_digest(&id)?,
                };
                #[cfg(test)]
                {
                    let hook = after_snapshot.lock().unwrap().take();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                Ok(snapshot)
            })
            .await?;
        if initial.leaving {
            // No lock: nothing can start a renewal of this login, so there is nothing to
            // wait for.
            return self.serve_leaving(initial, min_ttl_ms, renew);
        }
        let incarnation = initial.incarnation.clone();
        // Use the intent from the record snapshot: a later lookup could observe it
        // cleared by a refresh that just invalidated the record we read.
        let wants_refresh = self.wants_renewal(&initial, min_ttl_ms, renew);
        let row = RenewedRow {
            incarnation: incarnation.clone(),
            version: initial.record.record_version,
        };
        // An intent normally puts the stored token in doubt, so the read must wait for its
        // outcome. An early renewal still running from this very row is the exception: it
        // began while the token had minutes left, and serving that token calls no provider.
        if !wants_refresh
            && (!initial.has_refresh_intent || self.renewals.runs_early(credential_id, &row))
        {
            return Ok(GetWithRefreshStatus {
                incarnation,
                record: initial.record,
                refreshed_for_min_ttl: false,
                unmapped_plan: None,
                refresh_deferred_until_ms: None,
                stored_digest_hex: initial.stored_digest_hex,
            });
        }
        let mut failure_slot = None;
        let mut waiting = std::pin::pin!(lock.lock_owned());
        let guard = poll_fn(|cx| {
            let result = if failure_slot.is_some() {
                waiting.as_mut().poll(cx)
            } else {
                // Join the wait and capture its slot together so a refresh can't
                // publish its result between those two steps.
                let mut map = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
                let result = waiting.as_mut().poll(cx);
                if result.is_pending() {
                    let entry = map
                        .get_mut(credential_id)
                        .expect("a held flight cannot be pruned");
                    failure_slot = Some(Arc::clone(
                        entry.failure_slot.get_or_insert_with(Arc::default),
                    ));
                }
                result
            };
            #[cfg(any(test, feature = "test-support"))]
            if result.is_pending() {
                let hook = self.before_flight_wait.lock().unwrap().take();
                if let Some(hook) = hook {
                    hook();
                }
            }
            result
        })
        .await;
        let flight = GetFlight {
            incarnation,
            initial_version: initial.record.record_version,
            failure_slot,
        };
        let engine = self.clone();
        let id = credential_id.to_owned();
        let settings_read = settings_read.cloned();
        // An admitted exchange owns the lock through the intent, provider call,
        // commit and version stamp. Dropping the reader must not drop that flight.
        tokio::spawn(async move {
            let _guard = guard;
            engine
                .get_locked(&id, flight, settings_read, min_ttl_ms, renew, profile)
                .await
        })
        .await
        .map_err(|_| StoreOpError::Store("vault refresh task failed".into()))?
    }

    async fn get_locked(
        &self,
        credential_id: &str,
        flight: GetFlight,
        settings_read: Option<crate::store::SettingsReadPin>,
        min_ttl_ms: Option<i64>,
        renew: RenewWhen,
        profile: ProfileAfterRefresh,
    ) -> Result<GetWithRefreshStatus, EngineError> {
        let GetFlight {
            incarnation,
            initial_version,
            failure_slot,
        } = flight;
        let id = credential_id.to_owned();
        let admitted = incarnation.clone();
        let locked_pin = settings_read.clone();
        let initial = self
            .blocking_store(move |store| match locked_pin {
                Some(pin) => store.get_pinned_snapshot(&id, &pin),
                None => store.get_snapshot(&id, &admitted),
            })
            .await?;
        // The login may have started its way while this read waited for the lock.
        if initial.leaving {
            return self.serve_leaving(initial, min_ttl_ms, renew);
        }
        // An intent that outlives its renewal means that the new token came and could not be
        // saved, or that the renewal died. A fresh access token cannot prove that the stored
        // refresh token survived. The next start clears the intent and lets the provider
        // decide.
        if initial.has_refresh_intent {
            return Err(StoreOpError::NeedsReauth.into());
        }
        let locked_version = initial.record.record_version;
        if let Some(failure) = failure_slot.as_deref().and_then(OnceLock::get) {
            if failure.incarnation == incarnation
                && failure.version == initial_version
                && failure.version == locked_version
            {
                return Err(failure.refusal.into_error());
            }
        }
        // Only the exact record committed by a prior refresh can share its
        // exchange. An admin replacement must be evaluated on its own merits.
        if locked_version != initial_version
            && self.is_last_refresh(credential_id, &incarnation, locked_version)
        {
            return Ok(GetWithRefreshStatus {
                incarnation,
                record: initial.record,
                refreshed_for_min_ttl: min_ttl_ms.is_some(),
                unmapped_plan: None,
                refresh_deferred_until_ms: None,
                stored_digest_hex: initial.stored_digest_hex,
            });
        }
        let stale_pending = initial.mark.pending;
        let renewal = self.renewal(&initial.record);
        let can_refresh = renewal == Some(Renewal::Renewable);
        // An early renewal only ever renews; ending the login is left to a read.
        if renew != RenewWhen::Early && stale_pending && !can_refresh {
            // A stale marker means that the provider already refused this exact token to a
            // consumer. A non-refreshable record cannot replace it, so defer to the existing
            // version-fenced terminal transition rather than serving it again.
            let id = credential_id.to_owned();
            let admitted = incarnation.clone();
            let version = initial.record.record_version;
            let replacement = self
                .blocking_store(move |store| {
                    store.invalidate_in_incarnation(
                        &id,
                        version,
                        &admitted,
                        AuditCtx::vault(AuditOp::Invalidate),
                        Some(AuthObservation {
                            kind: AuthEventKind::StaleNonrefreshableLatch.as_str(),
                            provider_status: None,
                            detail: None,
                            reporter_source: None,
                            principal: None,
                        }),
                    )?;
                    // If a concurrent write moved the version, return the replacement.
                    match settings_read {
                        Some(pin) => store.get_pinned_snapshot(&id, &pin),
                        None => store.get_snapshot(&id, &admitted),
                    }
                })
                .await?;
            return Ok(GetWithRefreshStatus {
                incarnation,
                record: replacement.record,
                refreshed_for_min_ttl: false,
                unmapped_plan: None,
                refresh_deferred_until_ms: None,
                stored_digest_hex: replacement.stored_digest_hex,
            });
        }
        // Over by this computer's clock. The read is refused, but nothing is written: the
        // clock may be wrong, and then the login works again as soon as the clock is right.
        // Health and the lists compare the end with the clock each time they are asked.
        if matches!(renewal, Some(Renewal::SignInAgainAt(end)) if self.expiry_clock_ms() >= end) {
            return Err(StoreOpError::NeedsReauth.into());
        }
        let record_written_at_ms = initial.mark.record_written_at_ms;
        let served = initial;

        let refresh_requested_by_min_ttl = self.is_below_min_ttl(&served.record, min_ttl_ms);
        if !self.wants_renewal(&served, min_ttl_ms, renew) || !can_refresh {
            return Ok(GetWithRefreshStatus {
                incarnation,
                record: served.record,
                refreshed_for_min_ttl: false,
                unmapped_plan: None,
                refresh_deferred_until_ms: None,
                stored_digest_hex: served.stored_digest_hex,
            });
        }

        // The report cooldown holds back ONLY a refresh the stale mark alone asks for:
        // never a forced read, and never a token that is empty, expiring, or short of
        // the caller's `min_ttl_ms`. The mark stays set, so the first read after the
        // window refreshes.
        if stale_pending
            && renew == RenewWhen::Needed
            && !self.is_stale(&served.record, min_ttl_ms)
            && self.within_report_cooldown(record_written_at_ms)
        {
            // Best-effort: a diagnostic write must never fail the read it explains.
            let id = credential_id.to_owned();
            let version = served.record.record_version;
            let _ = self
                .blocking_store(move |store| store.record_stale_refresh_deferred(&id, version))
                .await;
            // The deferral ends exactly when the cooldown does, computed on the same
            // clock the cooldown test just ran on, so a caller that reports it as a
            // duration cannot drift from this read's own decision by clock skew.
            let deferred_until_ms = record_written_at_ms + REPORT_REFRESH_COOLDOWN_MS;
            return Ok(GetWithRefreshStatus {
                incarnation,
                record: served.record,
                refreshed_for_min_ttl: false,
                unmapped_plan: None,
                refresh_deferred_until_ms: Some(deferred_until_ms),
                stored_digest_hex: served.stored_digest_hex,
            });
        }

        // The same answer as the failure that started the pause. It opens no intent and adds
        // nothing to the outage record, because no renewal was tried.
        let row = RenewedRow {
            incarnation: incarnation.clone(),
            version: locked_version,
        };
        if let Some(refusal) = self
            .rate_limits
            .holds_back(credential_id, &row, self.clock_ms())
        {
            return Err(refusal.into_error());
        }

        let result = self
            .do_refresh(credential_id, &incarnation, &served.record, renew, profile)
            .await;
        self.finish_refresh(credential_id, &incarnation, locked_version, &result);
        let (record, stored_digest_hex) = result?;
        let unmapped_plan = UnmappedPlanObservation::committed(credential_id, &record);
        Ok(GetWithRefreshStatus {
            incarnation,
            record,
            refreshed_for_min_ttl: refresh_requested_by_min_ttl,
            unmapped_plan,
            refresh_deferred_until_ms: None,
            stored_digest_hex,
        })
    }

    /// Answer a read of a login that is on its way to another vault. Only that vault may
    /// renew it now, so this one serves the access token it has until the token ends. A
    /// read that needs a newer one is told to come back.
    ///
    /// There is no newer token of a login that no vault can renew. Its token is served as at
    /// home: until the login is over, whatever the read asked for.
    fn serve_leaving(
        &self,
        read: crate::store::StoredRead,
        min_ttl_ms: Option<i64>,
        renew: RenewWhen,
    ) -> Result<GetWithRefreshStatus, EngineError> {
        let now_ms = self.expiry_clock_ms();
        let fresh_enough = |oauth: &crate::oauth::OAuthCredential| match self.renewal(&read.record)
        {
            Some(Renewal::SignInAgainAt(end)) => now_ms < end,
            Some(Renewal::UntilReported(_)) => true,
            Some(Renewal::Renewable) | None => {
                renew != RenewWhen::Forced
                    && !self.is_below_min_ttl(&read.record, min_ttl_ms)
                    && !oauth.is_access_expired(now_ms, 0)
            }
        };
        let usable = !read.mark.pending
            && read.record.oauth.as_ref().is_some_and(|oauth| {
                !oauth.access_token.expose().is_empty() && fresh_enough(oauth)
            });
        if !usable {
            return Err(StoreOpError::CredentialMoving.into());
        }
        Ok(GetWithRefreshStatus {
            incarnation: read.incarnation,
            record: read.record,
            refreshed_for_min_ttl: false,
            unmapped_plan: None,
            refresh_deferred_until_ms: None,
            stored_digest_hex: read.stored_digest_hex,
        })
    }

    /// Whether this vault has the provider of a login of this kind.
    pub fn knows_adapter(&self, name: &str) -> bool {
        self.adapters.contains_key(name)
    }

    /// Whether this read of a login wants its token renewed before the answer.
    fn wants_renewal(
        &self,
        read: &crate::store::StoredRead,
        min_ttl_ms: Option<i64>,
        renew: RenewWhen,
    ) -> bool {
        match renew {
            RenewWhen::Forced => true,
            RenewWhen::Needed => read.mark.pending || self.is_stale(&read.record, min_ttl_ms),
            RenewWhen::Early => {
                let age_ms = (self.clock)().saturating_sub(read.mark.record_written_at_ms);
                self.ends_soon(&read.record)
                    && renewals::old_enough(&read.record, self.expiry_clock_ms(), age_ms)
            }
        }
    }

    /// Whether a record written at `written_at_ms` is still inside
    /// [`REPORT_REFRESH_COOLDOWN_MS`]. Half-open: exactly the cooldown later is outside.
    ///
    /// A write time AHEAD of the clock (the clock stepped backwards) counts as outside,
    /// so the read refreshes as it did before the cooldown existed. Counting it as
    /// inside would hold every reported token for as long as the clock was wrong.
    fn within_report_cooldown(&self, written_at_ms: i64) -> bool {
        let elapsed = (self.clock)().saturating_sub(written_at_ms);
        (0..REPORT_REFRESH_COOLDOWN_MS).contains(&elapsed)
    }

    /// Whether a record's access token is stale: empty, expired (within skew), or
    /// below the caller's `min_ttl_ms`.
    fn is_stale(&self, record: &VaultRecord, min_ttl_ms: Option<i64>) -> bool {
        let Some(oauth) = record.oauth.as_ref() else {
            return false;
        };
        // An empty access token is ALWAYS stale: a zero-byte token can never be served,
        // so it must trigger a refresh regardless of expiry. This is the first-get case
        // for a refresh-only login artifact (e.g. an antigravity account that stores
        // only the refresh token + lets the client mint the access token on first use).
        // Without this, a record with an empty access token AND no recorded expiry
        // falls through both checks below (is_access_expired treats no-expiry as
        // not-expired; the min_ttl branch needs Some(expires_at_ms)) and the empty
        // token is served as-is. `get` still checks whether this record can refresh.
        // The read surface quarantines a non-refreshable empty record instead of
        // returning a successful zero-byte credential.
        if oauth.access_token.expose().is_empty() {
            return true;
        }
        if oauth.is_access_expired(self.expiry_clock_ms(), self.skew_ms) {
            return true;
        }
        self.is_below_min_ttl(record, min_ttl_ms)
    }

    /// Whether a known expiry is at or below the caller's stated minimum. Credentials
    /// without an expiry do not make this claim: their lifetime is unknown, not proven
    /// too short.
    fn is_below_min_ttl(&self, record: &VaultRecord, min_ttl_ms: Option<i64>) -> bool {
        let Some(oauth) = record.oauth.as_ref() else {
            return false;
        };
        let (Some(min_ttl), Some(expires_at_ms)) = (min_ttl_ms, oauth.expires_at_ms) else {
            return false;
        };
        self.expiry_clock_ms().saturating_add(min_ttl) >= expires_at_ms
    }

    /// Record a retryable failure without letting diagnostics mask the provider error.
    async fn record_transient_refresh_failure(
        &self,
        credential_id: &str,
        incarnation: &str,
        version: u64,
        error: &RefreshError,
    ) -> Result<(), EngineError> {
        let id = credential_id.to_owned();
        let admitted = incarnation.to_owned();
        let error_kind = error.variant_name();
        let status = error.provider_status();
        let now = (self.clock)();
        let onset = self
            .blocking_store(move |store| {
                store.clear_intent(&id)?;
                Ok(store
                    .record_transient_refresh_failure(
                        &id, &admitted, version, error_kind, status, now,
                    )
                    .unwrap_or(false))
            })
            .await?;
        log_refresh_failure_onset(credential_id, error_kind, onset);
        Ok(())
    }

    /// Run ONE refresh (the leader path): txn1 intent → adapter call → txn2 commit.
    /// The caller holds the single-flight lock.
    async fn do_refresh(
        &self,
        credential_id: &str,
        incarnation: &str,
        record: &VaultRecord,
        renew: RenewWhen,
        profile: ProfileAfterRefresh,
    ) -> Result<(VaultRecord, String), EngineError> {
        let oauth = record
            .oauth
            .as_ref()
            .expect("is_refreshable guaranteed oauth is present");
        let adapter_name = record
            .refresh_adapter
            .as_deref()
            .expect("is_refreshable guaranteed an adapter name");
        let adapter = self
            .adapters
            .get(adapter_name)
            .ok_or_else(|| EngineError::UnknownAdapter(adapter_name.to_string()))?;

        // Counted before the intent exists, until the result is saved or given up.
        let early_from = (renew == RenewWhen::Early).then(|| RenewedRow {
            incarnation: incarnation.to_owned(),
            version: record.record_version,
        });
        let Some(_renewal) = self.renewals.begin(credential_id, early_from) else {
            return Err(EngineError::RefreshFailed(RefreshError::Transport(
                "the vault is stopping".into(),
            )));
        };

        // txn1: durably record the intent BEFORE any network call.
        let old_hash = refresh_token_hash(oauth.refresh_token.expose());
        let id = credential_id.to_owned();
        let version = record.record_version;
        self.blocking_store(move |store| store.open_intent(&id, version, &old_hash))
            .await?;

        // The provider call (rotating). Tokens are staged in memory only.
        let http = RenewalHttp::new(Arc::clone(&self.http));
        match adapter
            .refresh_for_record_with_metadata(
                credential_id,
                oauth,
                record.resource.as_deref(),
                &http,
            )
            .await
        {
            Ok((tokens, _)) if tokens.access_token.expose().is_empty() => {
                // A successful provider response with no access token is not a valid
                // rotation. Clear the intent while preserving the old record and version; otherwise
                // the sealed record would later decrypt to a successful zero-byte read.
                let error = RefreshError::Decode("provider returned an empty access token".into());
                self.record_transient_refresh_failure(credential_id, incarnation, version, &error)
                    .await?;
                Err(EngineError::RefreshFailed(error))
            }
            Ok((tokens, github_app)) => {
                // Only GitHub App mints return this vendor-specific diagnostic. Keep the
                // field out of every other refresh path even if an adapter is miswired.
                let is_github_app =
                    adapter_name == crate::refresh_adapters::github_app::ADAPTER_NAME;
                let github_app_permissions = is_github_app
                    .then(|| tokens.github_app_permissions.clone())
                    .flatten();
                let new_record = apply_refreshed(record, oauth, tokens);
                let is_anthropic = adapter_name == "anthropic";
                let first_try = tokio::time::Instant::now();
                let (new_record, digest, recovered) = loop {
                    let id = credential_id.to_owned();
                    let admitted = incarnation.to_owned();
                    let previous = record.clone();
                    let new_record = new_record.clone();
                    let github_app = github_app.clone();
                    #[cfg(feature = "kill9-test-seam")]
                    let pre_commit = Arc::clone(&self.pre_commit);
                    let saved = self
                        .blocking_store(move |store| {
                            let mut new_record = new_record;
                            if is_anthropic {
                                // Profiles survive a restart in a side table, but still ride the
                                // next token commit: a separate sealed write would invalidate a
                                // consumer's report_auth_failure version for the just-served token.
                                match store.held_claude_profile(&id, &previous) {
                                    Ok(Some(held)) => {
                                        // The stored binding is checked when reading the held
                                        // profile; check the person again before changing identity.
                                        if held.identity.is_none_or(|identity| {
                                            identity.observe(&mut new_record.identity).is_ok()
                                        }) {
                                            new_record.detected_plan = Some(held.plan);
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(error) => {
                                        eprintln!(
                                    "credential vault: could not read held detected plan: {error}"
                                );
                                    }
                                }
                            }

                            // Test-only crash seam: the intent is durably committed and the new
                            // tokens are staged, but the commit transaction has NOT run. The
                            // kill-9 helper parks here so a parent test can SIGKILL it at exactly
                            // this point. No-op (and absent entirely) in a release build.
                            #[cfg(feature = "kill9-test-seam")]
                            {
                                let hook = pre_commit.lock().unwrap_or_else(|p| p.into_inner());
                                if let Some(hook) = hook.as_ref() {
                                    hook();
                                }
                            }

                            // A failed fence or version check discards the staged tokens and leaves the current row alone.
                            store.commit_refresh_with_previous(
                                &id,
                                version,
                                &admitted,
                                Some(&previous),
                                new_record,
                                github_app.as_ref().filter(|_| is_github_app),
                            )
                        })
                        .await;
                    match saved {
                        Err(StoreOpError::Store(_))
                            if first_try.elapsed() + SAVE_RETRY_PAUSE < SAVE_RETRY_LIMIT =>
                        {
                            tokio::time::sleep(SAVE_RETRY_PAUSE).await;
                        }
                        Err(error) => {
                            if matches!(error, StoreOpError::Store(_)) {
                                let credential_id: String =
                                    credential_id.escape_debug().take(128).collect();
                                tracing::error!(
                                    target: "claustrum.refresh",
                                    credential_id = %credential_id,
                                    %error,
                                    "renewed tokens could not be saved; the login needs a new sign-in"
                                );
                            }
                            return Err(error.into());
                        }
                        Ok(saved) => break saved,
                    }
                };
                if let Some(outage) = recovered {
                    let credential_id: String = credential_id.escape_debug().take(128).collect();
                    let duration_ms = (self.clock)().saturating_sub(outage.started_at_ms).max(0);
                    tracing::info!(
                        target: "claustrum.refresh",
                        credential_id = %credential_id,
                        duration_ms,
                        attempts = outage.attempts,
                        "credential refresh recovered"
                    );
                }
                let record_version = new_record.record_version;
                if let ("anthropic", Some(new_oauth), ProfileAfterRefresh::Hold) =
                    (adapter_name, new_record.oauth.as_ref(), profile)
                {
                    let http = self.http.clone();
                    let store = self.store.clone();
                    let id = credential_id.to_owned();
                    let access = new_oauth.access_token.clone();
                    let identity = new_record.identity.clone();
                    #[cfg(test)]
                    let finished = Arc::clone(&self.plan_observation_finished);
                    tokio::spawn(async move {
                        match crate::plan_detection::fetch_anthropic_profile(
                            &*http,
                            access.expose(),
                        )
                        .await
                        {
                            Ok(profile) => match profile.identity_for(&identity) {
                                Ok(observed) => {
                                    let _ = tokio::task::spawn_blocking(move || {
                                        if let Err(error) = store.hold_claude_profile(
                                            &id, record_version, &refresh_token_hash(access.expose()),
                                            &identity, &profile.plan, observed,
                                        ) {
                                            eprintln!("credential vault: could not persist held detected plan: {error}");
                                        }
                                    }).await;
                                }
                                Err(_) => {
                                    warn_claude_profile(&id, "identity mismatch", None);
                                }
                            },
                            Err(error) => {
                                warn_claude_profile(&id, error.reason(), error.status());
                            }
                        }
                        #[cfg(test)]
                        finished.notify_one();
                    });
                }
                if let Some(permissions) = github_app_permissions {
                    // Diagnostic persistence is deliberately non-fallible: a valid
                    // token has already committed and must be served even if this
                    // extra observation cannot be recorded.
                    let id = credential_id.to_owned();
                    let _ = self
                        .blocking_store(move |store| {
                            store.observe_github_app_permissions(&id, record_version, &permissions);
                            Ok(())
                        })
                        .await;
                }
                Ok((new_record, digest))
            }
            // The provider's verdict applies only to the version and incarnation it
            // saw. The admin lock prevents route admin writes during an exchange;
            // the store guard also protects replacements made without that lock.
            Err(e @ (RefreshError::InvalidGrant(_) | RefreshError::SubscriptionRequired)) => {
                let id = credential_id.to_owned();
                let admitted = incarnation.to_owned();
                let error_kind = e.variant_name();
                let now = (self.clock)();
                let onset = self
                    .blocking_store(move |store| {
                        store.invalidate_after_refresh_failure(
                            &id, version, &admitted, error_kind, now,
                        )
                    })
                    .await?;
                log_refresh_failure_onset(credential_id, error_kind, onset);
                Err(EngineError::RefreshFailed(e))
            }
            // A transient/ambiguous failure (transport, decode, unexpected status):
            // No usable tokens were received. Clear the intent so a later exchange
            // can recover if the provider did not consume the stored token. If the
            // provider rotated it and the reply was lost, the stored token is dead.
            // Even if reuse revokes the whole token family, its only live member is
            // the new refresh token the vault never received.
            Err(other) => {
                if matches!(other, RefreshError::Status(429, _)) {
                    self.rate_limits.pause(
                        credential_id,
                        RenewedRow {
                            incarnation: incarnation.to_owned(),
                            version,
                        },
                        self.clock_ms(),
                        http.retry_after_ms(),
                    );
                }
                self.record_transient_refresh_failure(credential_id, incarnation, version, &other)
                    .await?;
                Err(EngineError::RefreshFailed(other))
            }
        }
    }

    /// Reconcile all dangling intents at boot (the boot gate). Resolves each per
    /// the decision table and returns the outcomes for the audit log. Call once,
    /// before the read surface serves any `get`.
    pub async fn reconcile(&self) -> Result<Vec<Reconciliation>, EngineError> {
        let intents = self.blocking_store(EncryptedStore::list_intents).await?;
        let mut outcomes = Vec::with_capacity(intents.len());
        for intent in intents {
            outcomes.push(self.reconcile_one(&intent).await?);
        }
        Ok(outcomes)
    }

    async fn reconcile_one(&self, intent: &RefreshIntent) -> Result<Reconciliation, EngineError> {
        let id = intent.credential_id.as_str();

        // A pending intent on the same needs_reauth version means that an earlier version of
        // the vault could not run its check. It remains eligible for reconciliation.
        let candidate = intent.clone();
        let (record, incarnation) = match self
            .blocking_store(move |store| store.get_for_reconciliation(&candidate))
            .await
        {
            Ok(snapshot) => snapshot,
            Err(StoreOpError::NotFound)
            | Err(StoreOpError::NeedsReauth)
            | Err(StoreOpError::Quarantined)
            | Err(StoreOpError::Decrypt(_))
            | Err(StoreOpError::Corrupt(_)) => {
                let orphan = id.to_owned();
                self.blocking_store(move |store| store.clear_intent(&orphan))
                    .await?;
                return Ok(Reconciliation::OrphanCleared {
                    credential_id: id.to_string(),
                });
            }
            Err(e) => return Err(EngineError::Store(e)),
        };

        // Corruption guard: a normal interrupted rotation leaves the stored record
        // unchanged (still the old refresh token), so its hash MUST match the
        // intent's. A mismatch means a write landed without clearing the intent —
        // fail closed regardless of any adapter check.
        if let Some(oauth) = record.oauth.as_ref() {
            let stored_hash = refresh_token_hash(oauth.refresh_token.expose());
            if stored_hash != intent.old_refresh_hash {
                // A write landed without clearing the intent — the rogue-write /
                // interrupted-rotation corruption guard. Invalidate AND record a loud,
                // durable alarm entry (ReconcileHashMismatch) atomically, so this tamper
                // signal survives in the audit chain rather than reading as a silent
                // generic invalidate.
                let damaged = id.to_owned();
                self.blocking_store(move |store| {
                    store.invalidate_audited(
                        &damaged,
                        AuditCtx {
                            op: AuditOp::Invalidate,
                            actor: "vault-reconcile",
                            alarm: Some(AlarmReason::ReconcileHashMismatch),
                        },
                    )
                })
                .await?;
                return Ok(Reconciliation::NeedsReauth {
                    credential_id: id.to_string(),
                    reason: ReauthReason::HashMismatch,
                });
            }
        }

        // The resolution NEVER calls the rotating refresh endpoint — recovery has
        // access only to the adapter's optional non-mutating check. A login that can't
        // be renewed has no refresh grant to check, even if an old intent exists.
        let renewable = self.renewal(&record) == Some(Renewal::Renewable);
        let adapter = record
            .refresh_adapter
            .as_deref()
            .and_then(|n| self.adapters.get(n));
        let check = match (adapter, record.oauth.as_ref()) {
            (Some(adapter), Some(oauth)) if renewable => {
                adapter.non_mutating_check(oauth, &*self.http).await
            }
            _ => None,
        };

        if renewable && !matches!(check, Some(Ok(_))) {
            // Counted from the interrupted attempt, not from this start, so a read after an
            // ordinary restart seldom has to wait.
            self.rate_limits.pause_after_stop(
                id,
                RenewedRow {
                    incarnation: incarnation.clone(),
                    version: record.record_version,
                },
                intent.started_at_ms,
            );
        }
        let intent = intent.clone();
        let now = (self.clock)();
        let (outcome, onset) = self
            .blocking_store(move |store| {
                let id = intent.credential_id.as_str();
                let mut onset = None;
                let outcome = match check {
                    // There is no check, or it could not run. Clear the intent as after a reply
                    // that got lost while the vault was running, and record the failure alike.
                    None | Some(Err(_)) => {
                        store.settle_refresh_intent(
                            &intent,
                            &incarnation,
                            record.record_version,
                        )?;
                        if renewable {
                            // Diagnostics only: they must not keep the vault from starting.
                            onset = store
                                .record_transient_refresh_failure(
                                    id,
                                    &incarnation,
                                    record.record_version,
                                    INTERRUPTED,
                                    None,
                                    now,
                                )
                                .ok();
                        }
                        Reconciliation::LeftToNextRead {
                            credential_id: id.to_string(),
                        }
                    }
                    // The check proved the stored grant still valid, including if an
                    // earlier check left it in needs_reauth.
                    Some(Ok(ValidityOutcome::Valid)) => {
                        store.settle_refresh_intent(
                            &intent,
                            &incarnation,
                            record.record_version,
                        )?;
                        Reconciliation::ClearedValid {
                            credential_id: id.to_string(),
                        }
                    }
                    // The check proved it invalid: needs_reauth.
                    Some(Ok(ValidityOutcome::Invalid)) => {
                        store.invalidate(id)?;
                        Reconciliation::NeedsReauth {
                            credential_id: id.to_string(),
                            reason: ReauthReason::CheckInvalid,
                        }
                    }
                };
                Ok((outcome, onset))
            })
            .await?;
        if let Some(onset) = onset {
            log_refresh_failure_onset(id, INTERRUPTED, onset);
        }
        Ok(outcome)
    }

    /// Run an admin mutation for one credential UNDER that credential's single-flight
    /// lock — the same lock a refresh holds across its network call and commit.
    ///
    /// This is the load-bearing serializer for module-driven admin ops. The store's
    /// connection mutex only serializes individual transactions, not the
    /// read-modify-write sequence an admin op and a refresh each perform; taking the
    /// per-id lock makes admin-write and refresh-for-the-same-credential strictly
    /// mutually exclusive end-to-end, so an admin replace can never interleave with a
    /// refresh's commit. Gets that observe an intent also take this lock before
    /// serving, so they cannot bypass an unresolved intent from a failed commit; only a
    /// get that finds a running early renewal behind the intent is served without it.
    /// Fresh reads with no intent do not wait for admin operations on the same id.
    ///
    /// The closure receives the store; it must perform exactly one credential-scoped
    /// admin mutation. Different credential ids use different locks, so admin ops for
    /// distinct credentials still run concurrently.
    pub async fn with_admin_lock<T>(
        &self,
        credential_id: &str,
        f: impl FnOnce(&EncryptedStore) -> Result<T, StoreOpError>,
    ) -> Result<T, StoreOpError> {
        let _guard = self.acquire_admin_lock(credential_id).await;
        f(&self.store)
    }

    /// Hold the same lock across a store mutation and its outbound follow-up.
    /// The caller must bound the wait and keep the guard until that follow-up ends.
    pub async fn acquire_admin_lock(
        &self,
        credential_id: &str,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        self.inflight_lock(credential_id).lock_owned().await
    }

    /// The same lock for work that can be done later: `None` if anyone has it now.
    pub fn try_admin_lock(&self, credential_id: &str) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        self.inflight_lock(credential_id).try_lock_owned().ok()
    }

    /// Look up or create the single-flight lock for a credential.
    fn inflight_lock(&self, credential_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(lock) = map
            .get(credential_id)
            .and_then(|entry| entry.lock.upgrade())
        {
            return lock;
        }
        map.retain(|_, entry| entry.lock.strong_count() != 0);
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        map.insert(
            credential_id.to_string(),
            InflightEntry {
                lock: Arc::downgrade(&lock),
                last_refresh: None,
                failure_slot: None,
            },
        );
        lock
    }

    fn is_last_refresh(&self, id: &str, incarnation: &str, version: u64) -> bool {
        self.inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .and_then(|entry| entry.last_refresh.as_ref())
            .is_some_and(|(committed_incarnation, committed_version)| {
                committed_incarnation == incarnation && *committed_version == version
            })
    }

    fn finish_refresh(
        &self,
        id: &str,
        incarnation: &str,
        version: u64,
        result: &Result<(VaultRecord, String), EngineError>,
    ) {
        let mut map = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        let entry = map.get_mut(id).expect("a held flight cannot be pruned");
        let slot = entry.failure_slot.take();
        match result {
            Ok((record, _)) => {
                entry.last_refresh = Some((incarnation.to_owned(), record.record_version));
            }
            Err(error) => {
                if let (Some(slot), Some(refusal)) = (slot, RetryableRefusal::from_error(error)) {
                    let _ = slot.set(FailedRefresh {
                        incarnation: incarnation.to_owned(),
                        version,
                        refusal,
                    });
                }
            }
        }
    }
}

/// Build the new record to commit from a successful refresh, carrying forward the
/// canonical OAuth metadata and replacing only the rotated token fields + expiry.
/// The new payload is the new access token bytes (what a consumer receives).
fn apply_refreshed(
    record: &VaultRecord,
    old_oauth: &OAuthCredential,
    tokens: crate::refresh_adapters::RefreshedTokens,
) -> VaultRecord {
    let payload = crate::secret::SecretBytes::new(tokens.access_token.expose().as_bytes().to_vec());
    let new_oauth = OAuthCredential {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        expires_at_ms: tokens.expires_at_ms,
        token_url: old_oauth.token_url.clone(),
        client_id: old_oauth.client_id.clone(),
        client_secret: old_oauth.client_secret.clone(),
        service_resource: old_oauth.service_resource.clone(),
        scopes: old_oauth.scopes.clone(),
    };
    let mut new_record = record.clone();
    // A refresh doesn't ask for scopes, so a reply that names none says nothing new
    // about the grant. One that names them states what the new token may do.
    if let ReportedScope::Named(scopes) = tokens.scope {
        if !scopes.is_empty() {
            new_record.granted_scopes = Some(scopes);
        }
    }
    let reported = record.refresh_adapter.as_deref().and_then(|adapter| {
        crate::plan_detection::access_token_plan(adapter, new_oauth.access_token.expose())
    });
    if reported.is_some() {
        new_record.detected_plan = reported;
    }
    new_record.expires_at_ms = tokens.expires_at_ms;
    new_record.payload = payload;
    new_record.oauth = Some(new_oauth);
    new_record
}

fn log_refresh_failure_onset(credential_id: &str, error_kind: &'static str, onset: bool) {
    if onset {
        let credential_id: String = credential_id.escape_debug().take(128).collect();
        tracing::warn!(
            target: "claustrum.refresh",
            credential_id = %credential_id,
            error_kind,
            "credential refresh started failing"
        );
    }
}

/// Profile diagnostics carry a fixed reason and optional HTTP status, never a body.
pub fn warn_claude_profile(credential_id: &str, reason: &'static str, status: Option<u16>) {
    let credential_id: String = credential_id.escape_debug().take(128).collect();
    tracing::warn!(target: "claustrum.profile", credential_id = %credential_id, reason, status, "Claude profile observation failed");
}

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod lock_registry_tests {
    use super::*;
    use crate::test_support::open_ready_sqlite;
    use crate::{
        engine_tests::{
            engine as stub_engine, open_store, tmp_descriptor, unexpired_oauth_record, StubAdapter,
        },
        key::MasterKey,
        refresh_adapters::fixture::FixtureTransport,
        test_support::TestTempDir,
    };
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn engine() -> (TestTempDir, RefreshEngine) {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = TestTempDir::new(format!(
            "lock-registry-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let raw = open_ready_sqlite(&StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        EncryptedStore::migrate(&raw).unwrap();
        let store = EncryptedStore::open(raw, MasterKey::from_bytes([23; 32])).unwrap();
        (
            dir,
            RefreshEngine::new(
                Arc::new(store),
                vec![],
                Arc::new(FixtureTransport::new(vec![])),
            ),
        )
    }

    #[test]
    fn single_flight_registry_prunes_removed_credential_ids() {
        let (_dir, engine) = engine();
        for index in 0..128 {
            let id = format!("test:{index}");
            let record = VaultRecord::new_static(
                crate::record::CredentialKind::ApiKey,
                "test",
                b"key".to_vec(),
                None,
            );
            engine.store.create(&id, &record).unwrap();
            let lock = engine.inflight_lock(&id);
            engine
                .store
                .remove_audited(&id, AuditCtx::vault(AuditOp::Remove))
                .unwrap();
            drop(lock);
        }
        assert!(engine.inflight.lock().unwrap().len() <= 1);
    }

    #[tokio::test]
    async fn single_flight_pruning_preserves_holders_and_queued_waiters() {
        let (_dir, engine) = engine();
        let holder = engine.inflight_lock("same").lock_owned().await;
        let waiting_lock = engine.inflight_lock("same");
        let waiter = waiting_lock.clone().lock_owned();
        tokio::pin!(waiter);
        // Poll once to establish a queued waiter without relying on scheduling or time.
        std::future::poll_fn(|cx| {
            assert!(waiter.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(engine.inflight_lock("churn"));
        assert!(Arc::ptr_eq(&waiting_lock, &engine.inflight_lock("same")));
        drop(waiting_lock);
        drop(holder);
        // Only the pending lock future now owns the original lock.
        drop(engine.inflight_lock("churn"));
        assert!(engine.inflight_lock("same").try_lock().is_err());
        let waiter_guard = waiter.await;
        drop(engine.inflight_lock("churn"));
        assert!(engine.inflight_lock("same").try_lock().is_err());
        drop(waiter_guard);
    }

    #[tokio::test]
    async fn a_last_refresh_stamp_cannot_satisfy_a_new_forced_read() {
        let (_root, descriptor) = tmp_descriptor();
        let store = open_store(&descriptor, 155);
        let id = "oauth:stub";
        store.create(id, &unexpired_oauth_record()).unwrap();
        let (engine, calls) = stub_engine(store, StubAdapter::new("stub"));
        let _entry = engine.inflight_lock(id);
        assert_eq!(engine.get(id, None, true).await.unwrap().record_version, 2);
        assert_eq!(engine.get(id, None, true).await.unwrap().record_version, 3);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_last_refresh_stamp_cannot_satisfy_a_replaced_record() {
        for recreate in [false, true] {
            let (_root, descriptor) = tmp_descriptor();
            let store = open_store(&descriptor, 155);
            let id = "oauth:stub";
            let record = unexpired_oauth_record();
            store.create(id, &record).unwrap();
            let (engine, calls) = stub_engine(store, StubAdapter::new("stub"));
            let _entry = engine.inflight_lock(id);
            assert_eq!(engine.get(id, None, true).await.unwrap().record_version, 2);

            let admin = engine.acquire_admin_lock(id).await;
            if recreate {
                engine
                    .store()
                    .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
                    .unwrap();
                engine.store().create(id, &record).unwrap();
            }
            let (queued, waiting) = tokio::sync::oneshot::channel();
            engine.set_before_flight_wait_hook_for_test(move || queued.send(()).unwrap());
            let flight = engine.clone();
            let read = tokio::spawn(async move { flight.get(id, None, true).await });
            waiting.await.unwrap();
            engine
                .store()
                .overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite))
                .unwrap();
            drop(admin);

            let refreshed = read.await.unwrap().unwrap();
            assert_eq!(
                refreshed.record_version,
                if recreate { 3 } else { 4 },
                "recreate={recreate}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        }
    }

    #[tokio::test]
    async fn engine_snapshot_work_does_not_park_the_executor() {
        let (_dir, engine) = engine();
        engine
            .store
            .create(
                "apikey:test",
                &VaultRecord::new_static(
                    crate::record::CredentialKind::ApiKey,
                    "test",
                    b"test-key".to_vec(),
                    None,
                ),
            )
            .unwrap();
        let (entered, worker) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let executor = std::thread::current().id();
        engine.set_after_snapshot_hook(move || {
            let blocking_worker = std::thread::current().id() != executor;
            entered.send(blocking_worker).unwrap();
            // If the snapshot ran inline, report the failure without deadlocking
            // the only runtime thread that can release the gate.
            if blocking_worker {
                released.recv().unwrap();
            }
        });
        let get = tokio::spawn(async move { engine.get("apikey:test", None, false).await });
        assert!(
            worker.await.unwrap(),
            "snapshot work ran on the async executor"
        );
        assert!(!get.is_finished());
        release.send(()).unwrap();
        assert_eq!(get.await.unwrap().unwrap().payload.expose(), b"test-key");
    }

    #[tokio::test]
    async fn aborted_waiter_does_not_cancel_admitted_refresh() {
        use crate::refresh_adapters::RefreshedTokens;
        use tokio::sync::Notify;

        struct PausedProvider {
            entered: Notify,
            release: Notify,
        }

        #[async_trait::async_trait]
        impl RefreshAdapter for PausedProvider {
            fn name(&self) -> &str {
                "paused-provider"
            }

            async fn refresh(
                &self,
                _: &OAuthCredential,
                _: &dyn HttpTransport,
            ) -> Result<RefreshedTokens, RefreshError> {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(RefreshedTokens {
                    access_token: "new-access".to_string().into(),
                    refresh_token: "new-refresh".to_string().into(),
                    expires_at_ms: Some(i64::MAX),
                    github_app_permissions: None,
                    scope: Default::default(),
                })
            }
        }

        let (_dir, engine) = engine();
        let provider = Arc::new(PausedProvider {
            entered: Notify::new(),
            release: Notify::new(),
        });
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(engine.store()),
            vec![provider.clone()],
            Arc::new(FixtureTransport::new(vec![])),
        ));
        let id = "oauth:cancel-test";
        engine
            .store
            .create(
                id,
                &VaultRecord::new_oauth(
                    "test",
                    provider.name(),
                    OAuthCredential {
                        access_token: "old-access".to_string().into(),
                        refresh_token: "old-refresh".to_string().into(),
                        expires_at_ms: Some(0),
                        token_url: crate::refresh_adapters::xai::TOKEN_URL.into(),
                        client_id: None,
                        client_secret: None,
                        service_resource: None,
                        scopes: vec![],
                    },
                    b"old-access".to_vec(),
                ),
            )
            .unwrap();
        let reader = Arc::clone(&engine);
        let waiter = tokio::spawn(async move { reader.get(id, None, false).await });
        provider.entered.notified().await;
        assert!(engine.store.read_intent(id).unwrap().is_some());
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        provider.release.notify_one();
        // The same lock serializes the refresh commit and any following admin write.
        let _after_refresh = engine.acquire_admin_lock(id).await;
        assert!(
            engine.store.read_intent(id).unwrap().is_none(),
            "aborted reader left a dangling intent"
        );
        let record = engine.store.get(id).unwrap();
        assert_eq!(record.payload.expose(), b"new-access");
        assert_eq!(record.oauth.unwrap().refresh_token.expose(), "new-refresh");
    }

    #[tokio::test]
    async fn fresh_read_does_not_wait_for_a_lock_without_an_intent() {
        let (_dir, engine) = engine();
        let record = VaultRecord::new_oauth(
            "test",
            "unused",
            OAuthCredential {
                access_token: "fresh-access".to_string().into(),
                refresh_token: "fresh-refresh".to_string().into(),
                expires_at_ms: Some(i64::MAX),
                token_url: crate::refresh_adapters::xai::TOKEN_URL.into(),
                client_id: None,
                client_secret: None,
                service_resource: None,
                scopes: vec![],
            },
            b"fresh-access".to_vec(),
        );
        engine.store.create("oauth:fresh", &record).unwrap();
        let lock = engine.inflight_lock("oauth:fresh");
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let holder = tokio::spawn(async move {
            let _guard = lock.lock_owned().await;
            entered_tx.send(()).unwrap();
            let _ = release_rx.await;
        });
        entered_rx.await.unwrap();
        assert!(engine.store.read_intent("oauth:fresh").unwrap().is_none());
        // The read can await its blocking snapshot, but must finish before the
        // other operation releases this credential's single-flight lock.
        let served = engine.get("oauth:fresh", None, false).await.unwrap();
        assert_eq!(served.payload.expose(), b"fresh-access");
        release_tx.send(()).unwrap();
        holder.await.unwrap();
    }
}
