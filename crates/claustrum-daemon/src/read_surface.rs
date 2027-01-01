//! The capability-handle read surface plus its separate principal-scoped operation.
//!
//! Credential reads remain read-only. The enrollment proposal, poll, and rotation
//! operations are the narrow exceptions: they write only bounded enrollment state and
//! are kept out of the untrimmable audit chain except for successful token rotation.
//! Cookie deposit is a separately granted write that commits its data and audit together.
//! Handle operations take a capability HANDLE, never a
//! public alias, and resolve it to a credential id before anything else; an unknown or
//! revoked handle is a uniform `not_found` so a probe cannot enumerate.
//!
//! Operations:
//! - `credential.get { handle, min_ttl_ms?, force_refresh? }` → the opaque payload,
//!   refreshed first if stale (single-flight, vault-owned).
//! - `credential.public_key { handle }` or `{ credential_id }` → public Ed25519 material
//!   for a signing key; a credential id requires a route-bound principal's read grant and
//!   never serves the private payload.
//! - `credential.get_scoped { credential_id }` → the same ordinary payload body, only
//!   for a route-bound reserved principal with a literal-prefix read grant.
//! - `credential.get_many { items: [...] }` → capped at [`limiter::GET_MANY_MAX`].
//! - `credential.status { handle? | credential_id? }` → non-secret health, never bytes.
//! - `credential.report_auth_failure { handle, provider_status, record_version, reporter_source? }` →
//!   marks the token STALE on a refreshable credential so the next get REFRESHES it,
//!   and latches `needs_reauth` only for a non-refreshable one. A refresh that then
//!   returns `invalid_grant` latches through the path that already existed. Measured
//!   in production 2026-08-24: a report declined to kill a live credential, the vault
//!   attempted recovery, the provider refused, and only then did it latch.
//!   `record_version` is the version the consumer was SERVED, and the mark only lands
//!   if the store still holds it: a report about a version the vault has already
//!   replaced is a silent no-op, so a slow consumer's stale 401 cannot invalidate a
//!   credential that has since been repaired.
//!
//!   For a STATIC api-key record this call is not an accelerator, it is the only
//!   automatic path to `needs_reauth` — see [`credentials_core::credential_id`].
//!
//! Every fetch passes through the per-connection [`FetchLimiter`]; an anomaly raises
//! a durable audit alarm (the first crossing per connection). Refresh-triggering
//! reads (`force_refresh` / a tight `min_ttl_ms`) and `report_auth_failure` are the
//! rate-sensitive paths the limiter watches.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use credentials_core::audit::{
    AlarmReason, AuditCtx, AuditOp, AuditRecord, AuthEventKind, ReporterSource,
};
use credentials_core::catalog::{inventory_provider, InventoryProvider};
use credentials_core::credential_id::{default_refresh_adapter, parse_credential_id};
use credentials_core::engine::{EngineError, RefreshEngine};
use credentials_core::enrollment::{
    EnrollmentError, EnrollmentPoll, EnrollmentProposal, EnrollmentRotation,
};
use credentials_core::health::VaultHealth;
use credentials_core::push_key;
use credentials_core::recovery::lock_row::RecoveryLockHealth;
use credentials_core::recovery::RecoveryHealError;
use credentials_core::refresh_adapters::RefreshError;
use credentials_core::store::{
    AuthEventPrincipal, GrantOperation, RegisteredProvider, ScopedCoverage, ScopedInventoryCaller,
    ScopedInventorySnapshot, ScopedListRow, ScopedListSnapshot, ScopedReadRefusal, StoreOpError,
};
use credentials_core::StoredGatewaySettings;
use subc_protocol::Principal;

use crate::app_causes::recovery_lock_finding;
use crate::causes::{code, fact};
use crate::federation::sync_status::{self, HealthNotice};
use crate::limiter::{Admission, FetchLimiter, GET_MANY_MAX};
use cortexkit_causes::Cause;

#[path = "account_token.rs"]
mod account_token;
#[path = "copilot_usage.rs"]
pub(super) mod copilot_usage;
#[path = "own_record_state.rs"]
pub(super) mod own_record_state;
#[path = "token_key_read.rs"]
mod token_key_read;
pub use account_token::AccountTokenParams;
pub(crate) use account_token::{
    confirmed as confirmed_account_token, warnings as account_warnings,
};

#[path = "consumer_conditions.rs"]
mod consumer_conditions;
pub(crate) use consumer_conditions::{ClearConditionParams, ReportConditionParams};

/// Cookie-only write parameters. The route-bound module's deposit grant authorizes
/// creation and replacement of its own cookies, but never reading them.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DepositCookieParams {
    pub id: String,
    pub cookie: credentials_core::secret::Secret<String>,
    pub consent_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DepositCookieResult {
    pub id: String,
    pub outcome: &'static str,
    pub record_version: u64,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DepositCookieError {
    InvalidId,
    InvalidPayload,
    NotFound,
    NotPermitted,
    StoreError,
    GrantRevocationsPending,
}

impl DepositCookieError {
    pub fn class(self) -> &'static str {
        if matches!(self, Self::StoreError | Self::GrantRevocationsPending) {
            "transient"
        } else {
            "permanent"
        }
    }
}

fn valid_deposit_cookie_payload(params: &DepositCookieParams) -> bool {
    (1..=16384).contains(&params.cookie.expose().len())
        && params
            .cookie
            .expose()
            .bytes()
            .all(|b| b == 9 || (b >= 32 && b != 127))
        && (1..=128).contains(&params.consent_ref.len())
        && params.consent_ref.bytes().all(|b| (33..=126).contains(&b))
        && params.email.as_ref().is_none_or(|email| {
            (1..=254).contains(&email.len())
                && !email.trim().is_empty()
                && !email.chars().any(char::is_control)
        })
}

/// Exact parameters for `auth.enroll_propose`.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollProposeParams {
    pub proposed_name: String,
    pub request_secret_hash: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "credentials_core::display_name::deserialize_optional_display_name"
    )]
    pub display_name: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "credentials_core::enrollment::deserialize_optional_requested_grants"
    )]
    pub requested_grants: Option<Vec<credentials_core::enrollment::RequestedGrant>>,
}

/// Exact parameters for `auth.enroll_poll`. The request secret is the only resumption
/// value besides the request id; neither the proposed name nor any host identity belongs here.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollPollParams {
    pub request_id: String,
    pub request_secret: String,
}

/// Exact parameters for `auth.enroll_rotate`.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRotateParams {
    pub token: String,
    pub expected_token_generation: u64,
}

/// A `credential.get` request.
///
/// `force_refresh` and `min_ttl_ms` can both reach the upstream exchange. The latter is
/// caller-supplied and deliberately unclamped: a demand larger than a token's lifetime
/// otherwise behaves like `force_refresh` on every get, silently consuming a shared
/// provider budget.
///
/// A pre-refresh lifetime clamp is unsound. The only available proxy,
/// `expires_at_ms - updated_at_ms`, mistakes the last record write for the token issue
/// time. Imported tokens can have lived for a while before that write, so the proxy
/// underestimates their lifetime and can refuse satisfiable requests.
///
/// Shipped behavior is therefore post-refresh. When this request's supplied
/// `min_ttl_ms` performs one exchange and the fresh token still misses that demand,
/// `credential.get` returns `ttl_unsatisfiable` / `context_overflow`. It evaluates once
/// after the exchange, never before it or in a retry loop. If no exchange occurred,
/// including for a static credential, there is no fresh-token proof and the read is
/// served as before.
///
/// TWO CONSULTATION RESULTS ARE BINDING ON THE WIRE SHAPE:
///
/// 1. The refusal fires only when `min_ttl_ms` is present. There is no default or
///    implicit floor: a caller without a demand cannot have one unsatisfied. In
///    particular, `github_app` installation tokens live one hour, so an implicit
///    30-minute floor would make otherwise ordinary gets timing-dependent.
///
/// 2. The class is `context_overflow`, not `permanent`. `permanent` describes a
///    credential that cannot serve, while this credential remains usable for callers
///    with a smaller demand. The wrong value is one request field, so retrying the
///    identical request is futile but re-login or handle reaping is the wrong remedy.
///
/// WHAT THIS REFUSAL STILL CANNOT SEE, recorded because a consumer named it and the
/// boundary is not obvious. A demand that is SATISFIABLE but tight -- say 9 minutes
/// against a 10-minute token -- refreshes on almost every get while never once being
/// unsatisfiable, so it never reaches this arm. That is the same upstream cost as the
/// pathology this refuses, wearing a legal demand.
///
/// The split on who could detect it, since neither side can alone:
///   VISIBLE HERE      the numerator. A credential refreshing far above its own token
///                     lifetime shows as an elevated `refresh_commit` rate in the chain.
///   NOT VISIBLE HERE  the denominator. THIS VAULT DOES NOT RECORD READS, only
///                     refreshes, so refreshes-per-read -- the ratio that actually names
///                     the pathology -- is not computable from this side at any cost
///                     short of writing a row per read on the hot path.
///   NOT VISIBLE HERE  attribution. `refresh_commit` records `actor=vault` because the
///                     vault performs the refresh; nothing names the triggering caller.
///
/// So it is detectable per-credential as a rate anomaly and not attributable to a
/// consumer. Deliberately not built: no consumer has exhibited it (the one with the
/// highest volume -- 1,114 admissions in 24h, one get each -- passes a 10-minute const
/// against multi-hour tokens), and building a detector whose denominator does not exist
/// would mean deciding to log every read first. That is a different argument.
///
/// Reachable only through a capability handle. [`GetScopedParams`] deliberately carries
/// no refresh controls, so the principal-scoped grant path cannot express either lever.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
pub struct GetParams {
    pub handle: String,
    #[serde(default)]
    pub min_ttl_ms: Option<i64>,
    #[serde(default)]
    pub force_refresh: bool,
}

/// A principal-scoped credential-id read. This deliberately has no refresh controls:
/// a grant authorizes the same ordinary serving path as `credential.get`, not a mint
/// or force-refresh capability.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
pub struct GetScopedParams {
    /// Present for a host-launched consumer; absent for a supervised module, which is
    /// identified by its bus principal instead. A presented token takes precedence
    /// and a bad token never falls back to the ambient identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_token: Option<String>,
    /// The caller's guaranteed-life demand, identical in meaning to `credential.get`'s.
    ///
    /// NOT A NICETY, AND THE REASON IS A CONSUMER'S, NOT MINE. A caller that treats a
    /// served-bearer 401 as evidence the credential is dead needs "alive when I started"
    /// to imply "alive when the upstream answered". The insula seat fences that with
    /// `min_ttl_ms` 120s against a 35s fetch deadline: 85s of margin is what makes the
    /// implication hold. Without a floor, a token with a second left is servable, the
    /// upstream answers 401 mid-request, and the consumer cannot distinguish that from a
    /// revoked credential -- so it reports a HEALTHY credential dead and the account
    /// needs an operator re-login for what was a race.
    ///
    /// That failure is self-concealing: it presents as "this account randomly needs
    /// re-auth", which is the shape people blame on the provider for months.
    ///
    /// This op shipped WITHOUT it (hardcoded `None`) and the omission was invisible from
    /// in here: nine of their call sites pass 120s and none of them could reach this op
    /// yet. It was found by the consumer pricing a cutover, not by any test.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_ttl_ms: Option<i64>,
    pub credential_id: String,
    #[serde(
        default,
        deserialize_with = "token_key_read::Scope::deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub scope: Option<token_key_read::Scope>,
}

/// A quota reading relayed only after the caller's ordinary scoped read check.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
pub struct UsageReportScopedParams {
    pub credential_id: String,
    pub reading: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_token: Option<String>,
}

/// `credential.list_scoped` lists every row covered by the caller's grants.
///
/// `enrollment_token` is how a host-launched consumer says who it is. A supervised module
/// omits it and is identified by its bus principal; a consumer that holds a token presents
/// it and is identified by that. There is no third way in.
///
/// `deny_unknown_fields` does real work on the compatibility edge: a daemon predating this
/// field REFUSES a token-bearing call rather than ignoring the token and answering from
/// whatever ambient principal the connection carries. A silently ignored token would
/// return a list computed for the wrong grants, which reads as "my grants are wrong"
/// rather than "this daemon is too old".
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListScopedParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ListScopedCredential {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_key: Option<String>,
    /// Catalog service key, never a routing id. Unknown services serialize as null.
    pub provider: Option<String>,
    pub incarnation: String,
    pub plan_tier_observed_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_tier_since_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<ScopedCondition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub github_app: Option<credentials_core::store::ListedGitHubApp>,
    pub categories: Vec<String>,
    #[serde(rename = "type")]
    pub credential_type: String,
    pub serves: Vec<String>,
    /// Which provider protocol this credential speaks, from the record itself.
    ///
    /// `serves` AND `refresh_adapter` ANSWER DIFFERENT QUESTIONS AND A CONSUMER NEEDS
    /// BOTH. `serves` names the model vendors reachable through a credential; the adapter
    /// names the protocol it speaks. On this vault eight rows serve Anthropic models and
    /// only five are Claude OAuth: `apikey:openrouter`, `antigravity:google` and
    /// `oauth:cursor` reach Anthropic models through their own APIs. A consumer sending a
    /// token to Anthropic's native endpoints must select on the adapter; one choosing
    /// where a model can be reached selects on `serves`.
    ///
    /// Absent for static credentials, which have no refresh protocol at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_adapter: Option<String>,
    pub state: String,
    pub record_version: u64,
    pub operations: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub person_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// The catalog provider ids the operator mapped to this credential, in ascending byte
    /// order. Present on EVERY row, including a sign-only row whose record stays sealed,
    /// because the ids live beside the record and reading them opens nothing. Empty when
    /// unset. Catalog defaults are stored at creation, never inferred on read.
    pub provider_ids: Vec<String>,
    /// The subscription tier to price this account by: the operator's `set-plan` value
    /// when one is set, otherwise the tier detected from the provider. Like identity, it
    /// is returned only on rows the caller can read or list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_tier_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub charge_basis: Option<credentials_core::charge_basis::ChargeBasis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub charge_basis_source: Option<credentials_core::charge_basis::ChargeBasisSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub charge_allowance: Option<credentials_core::charge_basis::ChargeAllowance>,
    /// Current end date for a local token the caller may read or list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_ends_at_ms: Option<i64>,
    /// How this credential authenticates, from the closed set `apikey`, `chatgpt`,
    /// `antigravity`, `oauth`, `gateway`. A gateway settings row takes precedence;
    /// otherwise derived from the unsealed record's kind and refresh adapter, not its id.
    ///
    /// Absent, not null and not `""`, on a row the caller can only `sign`/`open` (the
    /// record is not unsealed for it) and on a record whose kind and adapter map to no
    /// value, such as a GitHub App.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    /// Read-time provider-card join key, distinct from stored routing `provider_ids`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fusiform_provider_id: Option<String>,
    /// Receiving hosts from the same descriptor served by `credential.get_scoped`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
    /// Exact OAuth audience of an MCP login.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Sorted granted scopes of a Google Workspace, Slack or MCP sign-in, where known;
    /// present only with read or list coverage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// When a person's OAuth sign-in was last saved in this vault. Unlike
    /// `record_version`, a token refresh doesn't change it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_in_at_ms: Option<i64>,
    /// `true` on a login that lives on another computer, which renews it. This vault holds a
    /// copy, so it can serve a token for long only while that computer can be reached. Left
    /// out on every other row, never `false`. It doesn't say which computer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_copy: Option<bool>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ScopedCondition {
    pub reason: String,
    pub since_ms: u64,
}

type ScopedConditions = HashMap<String, (String, ScopedCondition)>;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GrantTuple {
    pub selector_kind: String,
    pub selector: String,
    pub operation: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ListScopedResult {
    pub credentials: Vec<ListScopedCredential>,
    pub grants: usize,
    pub grant_tuples: Vec<GrantTuple>,
    pub view: String,
}

// Agents and Projects is the only producer of this prefix (its fleet_record.rs format).
// The raw signing route admits only its domains, not the fleet signer's record layouts.
const ENTORHINAL_FLEET_SIGNING_PREFIXES: &[&[u8]] = &[b"ck-fleet-record/v1\n"];

/// A `credential.sign` request: sign exact bytes with a signing-key credential.
///
/// A capability handle and a principal-scoped credential id are deliberately
/// separate authorization forms. Exactly one must be present: a handle keeps the
/// operator ceremony intact, while a credential id is authorized by a route-bound
/// principal's sign grant.
///
/// The payload is base64 because JSON cannot carry raw bytes, and the SIGNATURE
/// COVERS THE DECODED BYTES -- not the base64 text. A verifier that signed the
/// encoded form would break the moment a caller re-encoded with a different
/// alphabet or padding, which is the canonicalization mismatch this whole design
/// avoids by carrying exact bytes.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
pub struct SignParams {
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub credential_id: Option<String>,
    /// The exact bytes to sign, base64 (standard alphabet).
    pub payload_b64: String,
    /// An enrollment token, for the consumer class that holds no handle. See the note on
    /// [`StatusParams::enrollment_token`]: this field arrived on the scoped surfaces one
    /// caller at a time, and the ones that lagged were the ones nobody had asked from yet.
    #[serde(default)]
    pub enrollment_token: Option<String>,
}

enum SignAuthorization<'a> {
    Handle(&'a str),
    Scoped(&'a str),
}

impl SignParams {
    pub(crate) fn has_exactly_one_authorization(&self) -> bool {
        self.authorization().is_some()
    }

    fn authorization(&self) -> Option<SignAuthorization<'_>> {
        match (self.handle.as_deref(), self.credential_id.as_deref()) {
            (Some(handle), None) => Some(SignAuthorization::Handle(handle)),
            (None, Some(credential_id)) => Some(SignAuthorization::Scoped(credential_id)),
            (None, None) | (Some(_), Some(_)) => None,
        }
    }
}

/// A `credential.sign` result: a detached signature and the key that made it.
#[derive(Debug, Serialize)]
pub struct SignResult {
    pub signature_b64: String,
    /// Derived from the public key, so a holder of the public half can recompute it
    /// and check that an envelope names the key that actually signed.
    pub key_id: String,
}

/// Signing keeps bad protocol input on the classless transport-refusal lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    InvalidParams,
    Credential(ReadError),
}

impl From<ReadError> for SignError {
    fn from(error: ReadError) -> Self {
        Self::Credential(error)
    }
}

/// A `credential.public_key` request.
///
/// A capability handle and a principal-scoped credential id are deliberately separate
/// authorization forms. Exactly one must be present: a handle retains the operator
/// ceremony, while a credential id is authorized by a route-bound principal's read
/// grant because the returned material is public.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
pub struct PublicKeyParams {
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub credential_id: Option<String>,
    /// An enrollment token, for the consumer class that holds no handle. See the note on
    /// [`StatusParams::enrollment_token`]: this field arrived on the scoped surfaces one
    /// caller at a time, and the ones that lagged were the ones nobody had asked from yet.
    #[serde(default)]
    pub enrollment_token: Option<String>,
}

enum PublicKeyAuthorization<'a> {
    Handle(&'a str),
    Scoped(&'a str),
}

impl PublicKeyParams {
    pub(crate) fn has_exactly_one_authorization(&self) -> bool {
        self.authorization().is_some()
    }

    fn authorization(&self) -> Option<PublicKeyAuthorization<'_>> {
        match (self.handle.as_deref(), self.credential_id.as_deref()) {
            (Some(handle), None) => Some(PublicKeyAuthorization::Handle(handle)),
            (None, Some(credential_id)) => Some(PublicKeyAuthorization::Scoped(credential_id)),
            (None, None) | (Some(_), Some(_)) => None,
        }
    }
}

/// Parameters for the X25519 base-mode receiver. Unknown fields are refused before decoding.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenParams {
    pub credential_id: String,
    pub enc_b64: String,
    pub ciphertext_b64: String,
    pub info_b64: String,
    pub aad_b64: String,
    #[serde(default)]
    pub enrollment_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct OpenResult {
    pub plaintext_b64: credentials_core::secret::Secret<String>,
    pub key_id: String,
}

/// Parameters for `credential.seal`, the RFC 9180 Auth-mode sender. Every byte field is
/// strict standard base64. Unknown fields, including `handle`, are refused before
/// decoding: a seal is authorized only by a principal's exact `seal` grant.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealParams {
    pub credential_id: String,
    /// The recipient's 32-byte X25519 public key (pkR).
    pub recipient_public_key_b64: String,
    pub info_b64: String,
    pub aad_b64: String,
    pub plaintext_b64: String,
    #[serde(default)]
    pub enrollment_token: Option<String>,
    /// Names the phone whose alert secret goes into the seal, only for a sender key for
    /// phone alerts and only with the `info` that is reserved for it.
    #[serde(
        default,
        deserialize_with = "present_phone",
        skip_serializing_if = "Option::is_none"
    )]
    pub phone: Option<SealPhone>,
}

#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealPhone {
    /// The paired phone's fingerprint, 32 lowercase hex characters.
    pub fingerprint: String,
    /// Which secret the phone holds for this key, 16 lowercase hex characters.
    pub psk_id: String,
}

const ALERT_AAD_RULE: &str = "with phone, aad is 0x03 and the key's id";

/// `null` is a malformed `phone`, not an absent one.
fn present_phone<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<SealPhone>, D::Error> {
    SealPhone::deserialize(decoder).map(Some)
}

/// The decoded `phone` of a seal request.
struct NamedPhone {
    fingerprint: [u8; push_key::FINGERPRINT_LEN],
    psk_id: [u8; 8],
}

impl SealParams {
    /// Check everything about `phone` that needs no key. A request that has neither
    /// `phone` nor its `info` passes unseen, so its later checks keep their order.
    fn named_phone(&self) -> Result<Option<NamedPhone>, SealRefusal> {
        let encode = |bytes| base64::engine::general_purpose::STANDARD.encode(bytes);
        // The byte fields are strict base64, so one text is the only spelling of a value.
        let reserved_info = self.info_b64 == encode(push_key::AUTH_PSK_INFO);
        let phone = match (&self.phone, reserved_info) {
            (None, false) => return Ok(None),
            (Some(phone), true) => phone,
            (None, true) => return Err(SealRefusal::InvalidParams("this info needs phone")),
            (Some(_), false) => return Err(SealRefusal::InvalidParams("phone needs its own info")),
        };
        if push_key::sender_number(&self.credential_id).is_none() {
            return Err(SealRefusal::InvalidParams(
                "phone is only for a phone alert key",
            ));
        }
        let malformed = SealRefusal::InvalidParams("malformed phone");
        let (Some(fingerprint), Some(psk_id)) = (
            push_key::lower_hex(&phone.fingerprint),
            push_key::lower_hex(&phone.psk_id),
        ) else {
            return Err(malformed);
        };
        Ok(Some(NamedPhone {
            fingerprint,
            psk_id,
        }))
    }
}

/// Why a seal was refused. Wrong parameters are a transport error without a class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealRefusal {
    InvalidParams(&'static str),
    Credential(ReadError),
}

impl From<ReadError> for SealRefusal {
    fn from(code: ReadError) -> Self {
        Self::Credential(code)
    }
}

/// A `credential.seal` result. `key_id` names the vault key that sealed, in the same
/// format `credential.public_key` returns, so the recipient can pick the sender public
/// half to open with.
#[derive(Debug, Serialize)]
pub struct SealResult {
    pub enc_b64: String,
    pub ciphertext_b64: String,
    pub key_id: String,
}

/// The public material of an Ed25519 signing key.
///
/// `credential.get` returns a record payload verbatim, and a signing-key payload is
/// PKCS#8 private material. This separate response exists so publishing a verifier's
/// key cannot accidentally publish the signing key to every ordinary read consumer.
#[derive(Debug, Serialize)]
pub struct PublicKeyResult {
    pub public_key_hex: String,
    pub key_id: String,
    pub algorithm: &'static str,
}

/// A `credential.get_many` request: a capped batch of get items.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
pub struct GetManyParams {
    pub items: Vec<GetParams>,
}

/// A `credential.status` request. An absent address means overall vault health.
///
/// A capability handle and a principal-scoped credential id are separate addressing forms.
/// They must not be combined because the two forms use different authorization paths.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
pub struct StatusParams {
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub credential_id: Option<String>,
    /// An enrollment token, for the consumer class that holds no handle.
    ///
    /// WITHOUT THIS, STATUS WAS THE ONE SCOPED SURFACE AN ENROLLED CONSUMER COULD NOT
    /// REACH. `get_scoped`, `list_scoped` and `report_auth_failure` all take a token, so
    /// a host-launched consumer could discover credentials, fetch them, and say one was
    /// dead -- and could not ask after the health of a single credential it already held
    /// and was already entitled to read. The asymmetry was an oversight rather than a
    /// decision: the field was added to three of four surfaces as each one needed it.
    ///
    /// Ignored when `handle` is used, for the same reason as on the failure report: a
    /// handle holder is anonymous by design, and presenting both claims two identities
    /// for one question.
    #[serde(default)]
    pub enrollment_token: Option<String>,
}

impl StatusParams {
    pub(crate) fn has_mutually_exclusive_addressing(&self) -> bool {
        self.handle.is_none() || self.credential_id.is_none()
    }
}

/// A `credential.report_auth_failure` request.
#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
pub struct ReportAuthFailureParams {
    /// The capability handle the consumer was served through. Anonymous addressing,
    /// unchanged. Exactly one of this and [`Self::credential_id`] must be present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    /// The credential id, for a caller holding a `Read` grant covering it and no
    /// handle at all.
    ///
    /// WHY THIS EXISTS. Enrollment creates a consumer that holds a bearer token and a
    /// category grant and ZERO capability handles. Without this address it could
    /// discover credentials and fetch them and then had no way to say one was dead --
    /// the recovery loop broken for exactly the consumer class enrollment creates, with
    /// the credential looking healthy until a background refresh happened to fail. The
    /// gap was found by the anthropic-auth seat tracing one consumer through its whole
    /// lifecycle INCLUDING failure; enrollment, discovery and fetch each look complete
    /// on their own.
    ///
    /// The gate is `GrantOperation::Read`, not a new operation: reporting that a
    /// credential you may read was refused upstream is strictly LESS authority than
    /// reading it, because the report is version-fenced and can only mark stale
    /// something the caller was already entitled to fetch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// An enrollment token, for the consumer class that holds no handle.
    ///
    /// WITHOUT THIS THE RECOVERY LOOP IS BROKEN FOR EXACTLY THE CALLER ENROLLMENT
    /// CREATES. A host-launched consumer binds as `Principal::Direct`, so the
    /// `credential_id` path's grant check cannot authorize it, and it holds no handle
    /// because not needing one is the entire point. It could discover credentials with
    /// `list_scoped`, fetch them with `get_scoped`, and then had no way to say "this one
    /// is dead" -- a revoked credential retried until an operator noticed.
    ///
    /// Reported by the openai-auth seat while reading the contract, before writing a line
    /// against it. Ignored when `handle` is used: a handle holder is anonymous by design,
    /// and presenting both would be claiming two identities for one report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_token: Option<String>,
    pub provider_status: u16,
    /// The `record_version` the consumer was SERVED for this handle (from the `get`
    /// result it acted on). Required: the vault invalidates only if this still matches
    /// the current version, so a stale report for a since-refreshed credential is a
    /// no-op instead of falsely killing the fresh token. A consumer that omits it is
    /// rejected (`invalid_params`) rather than silently invalidating whatever is current.
    pub record_version: u64,
    /// Optional consumer-asserted observation-path label from the closed [`ReporterSource`]
    /// vocabulary. Unknown labels are recorded as `unrecognised`, never stored raw; older
    /// consumers may omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reporter_source: Option<String>,
}

/// A successful `get` result. `payload` is opaque to the consumer.
#[derive(Serialize)]
pub struct GetResult {
    pub payload: Vec<u8>,
    pub expires_at_ms: Option<i64>,
    pub record_version: u64,
    /// The credential id this request resolved to. This field is FOR VERIFYING A BINDING
    /// the caller already holds: a consumer that stored `{label, handle, credential_id}`
    /// in its own manifest can refuse the handle when this vault-side id disagrees with
    /// that row.
    ///
    /// IT IS NOT A ROUTING KEY. Account-scoped routing pools capacity on the provider
    /// account (`account_id`, with the refresh adapter from `list_scoped`), never on
    /// `record_version`, which moves on every token refresh. A credential id is an
    /// OPERATOR-CHOSEN LABEL: it is hand-written,
    /// can differ between two records holding the same provider account, and means
    /// nothing to the provider. A consumer routing on it will drift silently.
    ///
    /// This discloses nothing new. A handle holder already receives the payload itself,
    /// plus `account_id`, `email`, and `org_name` where captured. The id is only the
    /// operator's name for material the caller is already being given.
    ///
    /// A principal-scoped `get_scoped` caller supplied the id, so echoing it adds no
    /// information. It is populated there too so successful get shapes stay consistent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// The Code-Assist project id for an antigravity credential, a NON-secret value
    /// the consumer freezes into its render config (it is in the request path).
    /// Absent for every non-antigravity credential. Never the refresh token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// The provider account identity the served token executes under (e.g. the OpenAI
    /// ChatGPT-Account-Id), a NON-secret value parsed live from the served access token
    /// via the per-provider claim table, falling back to the identity stored at login for
    /// providers whose tokens are opaque (Anthropic). It answers "which account would a
    /// send with this token execute under", which is the key an account-scoped router
    /// pools on. Do NOT pair it with `record_version` in a pool key: that bumps on every
    /// token refresh, so a pool keyed on it would split one account into a new pool per
    /// refresh. A `--replace` re-login CAN re-point a credential id at a different
    /// account, and this field changing is how a router detects that. Absent when the
    /// provider has no known account claim and no identity was captured. This field
    /// never contains the operator's credential id or the bearer handle; it contains only
    /// the provider's account identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub person_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// The account email, when captured at login (Anthropic discloses it in the token
    /// exchange; opaque-token providers have no live-parse path, so this is stored
    /// identity). NON-secret display metadata for account-labeled consumers (ck-quota
    /// usage panels). Absent for records minted before identity capture existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Human-readable organization/workspace name (the subscription the token draws
    /// limits from), when captured at login. NON-secret display metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_name: Option<String>,
    /// Read-time gateway, catalog or registry metadata, only for `credential.get_scoped`.
    /// API keys serve a full descriptor; login tokens can serve just receiving hosts.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub scoped_descriptor: Option<Box<ScopedDescriptor>>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum ScopedDescriptor {
    Key(ScopedKeyDescriptor),
    Login { hosts: Vec<String> },
}

fn mcp_resource_hosts(resource: Option<&str>) -> Option<Vec<String>> {
    let resource =
        credentials_core::refresh_adapters::mcp::Resource::parse(resource?.to_owned()).ok()?;
    Some(vec![resource.host().to_owned()])
}

#[derive(Debug, Serialize)]
pub struct ScopedKeyDescriptor {
    auth: ScopedKeyAuth,
    hosts: Vec<String>,
    // A descriptor with no observed bogus-key refusal still emits explicit null.
    invalid_key: Option<credentials_core::catalog::InvalidKeyEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    headers: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Debug, Serialize)]
struct ScopedKeyAuth {
    header: String,
    scheme: String,
}

impl ScopedDescriptor {
    /// The descriptor of a login or key read by its id. A generic MCP login serves only
    /// the host of its own server address, whether the login is local or a shared copy;
    /// without a known address it serves none, because no catalog knows that server.
    fn for_scoped_read(
        credential_id: &str,
        login_adapter: Option<&str>,
        mcp_resource: Option<&str>,
        gateway: Option<&credentials_core::StoredGatewaySettings>,
        providers: &[credentials_core::store::RegisteredProvider],
    ) -> Option<Self> {
        if login_adapter == Some(credentials_core::refresh_adapters::mcp::GENERIC_ADAPTER_NAME) {
            return mcp_resource_hosts(mcp_resource).map(|hosts| Self::Login { hosts });
        }
        Self::for_record(credential_id, login_adapter, gateway, providers, None)
    }

    fn for_record(
        credential_id: &str,
        login_adapter: Option<&str>,
        gateway: Option<&credentials_core::StoredGatewaySettings>,
        providers: &[credentials_core::store::RegisteredProvider],
        token_key: Option<&credentials_core::catalog::TokenKeyProvider>,
    ) -> Option<Self> {
        if let Some(row) = token_key {
            return token_key_read::descriptor(row);
        }
        if let Some(gateway) = gateway {
            return Some(Self::Key(ScopedKeyDescriptor::for_gateway(gateway)));
        }
        if let Some(hosts) = login_adapter
            .and_then(|adapter| credentials_core::catalog::login_hosts(credential_id, adapter))
        {
            return Some(Self::Login {
                hosts: hosts.iter().map(|host| (*host).into()).collect(),
            });
        }
        ScopedKeyDescriptor::for_id(credential_id, providers).map(Self::Key)
    }
}

impl ScopedKeyDescriptor {
    fn for_gateway(gateway: &credentials_core::StoredGatewaySettings) -> Self {
        Self {
            auth: ScopedKeyAuth {
                header: gateway.settings.auth.header.clone(),
                scheme: gateway.settings.auth.scheme.clone(),
            },
            hosts: vec![gateway.host.clone()],
            invalid_key: None,
            base_url: Some(gateway.settings.base_url.clone()),
            headers: Some(
                gateway
                    .settings
                    .headers
                    .iter()
                    .map(|header| (header.name.clone(), header.value.clone()))
                    .collect(),
            ),
        }
    }

    fn for_id(
        credential_id: &str,
        providers: &[credentials_core::store::RegisteredProvider],
    ) -> Option<Self> {
        credentials_core::catalog::api_key_provider_for_credential(credential_id)
            .and_then(|row| {
                if row.hosts.is_empty() {
                    return None;
                }
                let auth = row.auth?;
                Some(Self {
                    auth: ScopedKeyAuth {
                        header: auth.header.into(),
                        scheme: auth.scheme.wire_name().into(),
                    },
                    hosts: row.hosts.iter().map(|host| (*host).into()).collect(),
                    invalid_key: row.invalid_key,
                    base_url: None,
                    headers: None,
                })
            })
            .or_else(|| {
                let row =
                    credentials_core::store::RegisteredProvider::for_id(providers, credential_id)?;
                if row.hosts.is_empty() {
                    return None;
                }
                Some(Self {
                    auth: ScopedKeyAuth {
                        header: row.auth_header.clone()?,
                        scheme: row.auth_scheme.clone()?,
                    },
                    hosts: row.hosts.clone(),
                    invalid_key: None,
                    base_url: None,
                    headers: None,
                })
            })
    }
}

#[cfg(test)]
mod get_scoped_tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use credentials_core::record::{CredentialKind, VaultRecord};
    use credentials_core::store::{EncryptedStore, SelectorKind};
    use ring::signature::{UnparsedPublicKey, ED25519};
    use serde_json::{json, Value};

    const BUS_FEDERATION_ACCOUNT: &str = "signing:bus-federation-account:1";
    const BUS_HUB_ACCOUNT: &str = "signing:bus-hub-account:1";

    fn ckbus_caller() -> crate::federation::ingress::ScopedCaller {
        crate::federation::ingress::ScopedCaller::hand_only(Some(Principal::Reserved {
            module_id: "ckbus".into(),
        }))
    }

    fn grant_ckbus(store: &EncryptedStore, id: &str, operation: GrantOperation) {
        store
            .create_read_grant_audited(
                "reserved",
                "ckbus",
                SelectorKind::Exact,
                id,
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    fn scoped_bus_sign_params(id: &str, payload: &[u8]) -> SignParams {
        SignParams {
            handle: None,
            credential_id: Some(id.into()),
            payload_b64: STANDARD.encode(payload),
            enrollment_token: None,
        }
    }

    fn seed_bus_account_keys(store: &EncryptedStore) {
        for id in [BUS_HUB_ACCOUNT, BUS_FEDERATION_ACCOUNT] {
            let pem = crate::tests::test_ed25519_pem();
            let record = VaultRecord::new_static(
                CredentialKind::SigningKey,
                "vault",
                pem.into_bytes(),
                None,
            );
            store.create(id, &record).unwrap();
        }
    }

    #[tokio::test]
    async fn bus_federation_account_ckbus_can_read_and_sign_jwt() {
        let (surface, store, _db, _root) = crate::tests::tmp_surface_with_store(213);
        store.ensure_fleet_keys(1).unwrap();
        let caller = ckbus_caller();
        grant_ckbus(&store, BUS_FEDERATION_ACCOUNT, GrantOperation::Read);
        grant_ckbus(&store, BUS_FEDERATION_ACCOUNT, GrantOperation::Sign);
        let audit = store.read_audit(None).unwrap();
        let (valid, _) = credentials_core::test_support::bus_signing_inputs(BUS_HUB_ACCOUNT);
        let payload = &valid[0];
        let signed = surface
            .sign(
                213,
                &caller,
                &scoped_bus_sign_params(BUS_FEDERATION_ACCOUNT, payload),
            )
            .await
            .expect("ckbus can sign a NATS JWT with the startup federation account key");
        let public = surface
            .public_key(
                213,
                &caller,
                &PublicKeyParams {
                    handle: None,
                    credential_id: Some(BUS_FEDERATION_ACCOUNT.into()),
                    enrollment_token: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(public.algorithm, "ed25519");
        assert_eq!(signed.key_id, public.key_id);
        let public: Vec<_> = (0..public.public_key_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&public.public_key_hex[i..i + 2], 16).unwrap())
            .collect();
        let signature = STANDARD.decode(signed.signature_b64).unwrap();
        UnparsedPublicKey::new(&ED25519, public)
            .verify(payload, &signature)
            .unwrap();
        assert_eq!(store.read_audit(None).unwrap(), audit);
    }

    #[tokio::test]
    async fn bus_federation_account_refuses_malformed_jwt_like_hub_account() {
        let (surface, store, _db, _root) = crate::tests::tmp_surface_with_store(213);
        // A valid key record isolates purpose validation from startup provisioning.
        seed_bus_account_keys(&store);
        let caller = ckbus_caller();
        for id in [BUS_HUB_ACCOUNT, BUS_FEDERATION_ACCOUNT] {
            grant_ckbus(&store, id, GrantOperation::Sign);
            let audit = store.read_audit(None).unwrap();
            let result = surface
                .sign(
                    213,
                    &caller,
                    &scoped_bus_sign_params(id, b"not a JWT signing input"),
                )
                .await;
            assert_eq!(result.err(), Some(SignError::InvalidParams), "{id}");
            assert_eq!(store.read_audit(None).unwrap(), audit);
        }
    }

    #[tokio::test]
    async fn bus_federation_account_refuses_stale_grants_and_handles_like_hub_account() {
        use crate::federation::ingress::ScopedCaller;
        use credentials_core::enrollment::{enrollment_secret_hash, EnrollmentPoll};
        let (surface, store, db, _root) = crate::tests::tmp_surface_with_store(213);
        seed_bus_account_keys(&store);
        let secret = "ab".repeat(32);
        let request = store
            .propose_enrollment("ckbus", &enrollment_secret_hash(&secret).unwrap())
            .unwrap();
        store
            .approve_enrollment(&request.request_id, "ckbus", "operator")
            .unwrap();
        let EnrollmentPoll::Approved { token, .. } =
            store.poll_enrollment(&request.request_id, &secret).unwrap()
        else {
            panic!("expected an approved enrollment");
        };
        let reserved = ScopedCaller::hand_only(Some(Principal::Reserved {
            module_id: "other".into(),
        }));
        let unbound = ScopedCaller::hand_only(None);
        let (valid, _) = credentials_core::test_support::bus_signing_inputs(BUS_HUB_ACCOUNT);
        for id in [BUS_HUB_ACCOUNT, BUS_FEDERATION_ACCOUNT] {
            // Insert the rows directly to verify that signing is refused even when a grant or handle exists.
            let handle = credentials_core::store::mint_handle().unwrap();
            {
                let conn = rusqlite::Connection::open(&db).unwrap();
                conn.execute(
                    "INSERT INTO read_grants (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms) \
                     VALUES ('reserved', 'other', 'exact', ?1, 'sign', 0), ('enrolled', 'ckbus', 'exact', ?1, 'sign', 0)",
                    [id],
                ).unwrap();
                conn.execute(
                    "INSERT INTO handles (handle_hash, credential_id, created_at_ms, revoked) VALUES (?1, ?2, 0, 0)",
                    rusqlite::params![handle.hash, id],
                ).unwrap();
            }
            let scoped = scoped_bus_sign_params(id, &valid[0]);
            let enrolled = SignParams {
                enrollment_token: Some(token.clone()),
                ..scoped_bus_sign_params(id, &valid[0])
            };
            let bearer = SignParams {
                handle: Some(handle.raw),
                credential_id: None,
                ..scoped_bus_sign_params(id, &valid[0])
            };
            let refusals = [
                surface.sign(213, &reserved, &scoped).await.err(),
                surface.sign(213, &unbound, &enrolled).await.err(),
                surface.sign(213, &unbound, &bearer).await.err(),
            ];
            assert_eq!(
                refusals,
                [Some(SignError::from(ReadError::NotFound)); 3],
                "{id}"
            );
        }
    }

    #[tokio::test]
    async fn consumer_bus_signing_checks_purpose_and_preserves_unaudited_keys() {
        let (surface, store, _db, _root) = crate::tests::tmp_surface_with_store(213);
        store.ensure_fleet_keys(1).unwrap();
        let caller = ckbus_caller();
        for id in credentials_core::signing::BUS_SIGNING_KEY_IDS {
            grant_ckbus(&store, id, GrantOperation::Sign);
            let record = store.get(id).unwrap();
            let public = credentials_core::signing::public_key_ed25519(
                std::str::from_utf8(record.payload.expose()).unwrap(),
            )
            .unwrap();
            let public: Vec<_> = (0..public.public_key_hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&public.public_key_hex[i..i + 2], 16).unwrap())
                .collect();
            let params = |payload: &[u8]| scoped_bus_sign_params(id, payload);
            let (accepted, refused) = credentials_core::test_support::bus_signing_inputs(id);
            let audit_before = store.read_audit(None).unwrap();
            let events_before = store.recent_auth_events(1000).unwrap().len();
            for payload in refused {
                assert_eq!(
                    surface
                        .sign(213, &caller, &params(&payload))
                        .await
                        .unwrap_err(),
                    SignError::InvalidParams,
                    "{id}: {} bytes",
                    payload.len()
                );
                assert_eq!(store.read_audit(None).unwrap(), audit_before);
                assert_eq!(
                    store.recent_auth_events(1000).unwrap().len(),
                    events_before,
                    "refused input must not record first use"
                );
            }
            for payload in accepted {
                let signed = surface.sign(213, &caller, &params(&payload)).await.unwrap();
                let signature = base64::engine::general_purpose::STANDARD
                    .decode(signed.signature_b64)
                    .unwrap();
                UnparsedPublicKey::new(&ED25519, &public)
                    .verify(&payload, &signature)
                    .unwrap();
                assert_eq!(
                    store.read_audit(None).unwrap(),
                    audit_before,
                    "consumer signatures must not flood the audit chain"
                );
            }
            // Opting into history must not allow malformed input to append a row.
            let mut record = store.get(id).unwrap();
            record.audit_each_signature = true;
            store
                .overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite))
                .unwrap();
            let before = store.read_audit(None).unwrap();
            assert_eq!(
                surface
                    .sign(213, &caller, &params(b"wrong purpose"))
                    .await
                    .unwrap_err(),
                SignError::InvalidParams
            );
            assert_eq!(store.read_audit(None).unwrap(), before);
        }
        let mut ordinary = store.get("signing:bus-leaf:1").unwrap();
        ordinary.audit_each_signature = false;
        store.create("signing:ordinary:1", &ordinary).unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "ckbus",
                SelectorKind::Exact,
                "signing:ordinary:1",
                GrantOperation::Sign,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let payload = [0, 0xff, b'.', b'\n'];
        let signed = surface
            .sign(
                213,
                &caller,
                &SignParams {
                    handle: None,
                    credential_id: Some("signing:ordinary:1".into()),
                    payload_b64: base64::engine::general_purpose::STANDARD.encode(payload),
                    enrollment_token: None,
                },
            )
            .await
            .unwrap();
        let public = credentials_core::signing::public_key_ed25519(
            std::str::from_utf8(ordinary.payload.expose()).unwrap(),
        )
        .unwrap();
        let public: Vec<_> = (0..public.public_key_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&public.public_key_hex[i..i + 2], 16).unwrap())
            .collect();
        let signature = base64::engine::general_purpose::STANDARD
            .decode(signed.signature_b64)
            .unwrap();
        UnparsedPublicKey::new(&ED25519, public)
            .verify(&payload, &signature)
            .unwrap();
    }

    #[test]
    fn typesafe_scoped_key_descriptor_has_receiving_host_and_bearer_auth() {
        let descriptor = ScopedKeyDescriptor::for_id("apikey:typesafe", &[])
            .expect("TypeSafe must have a scoped descriptor");
        assert_eq!(
            serde_json::to_value(descriptor).unwrap(),
            json!({
                "hosts": ["api.typesafe.ai"],
                "auth": { "header": "authorization", "scheme": "bearer" },
                "invalid_key": null
            })
        );
    }

    fn openai_descriptor() -> Value {
        json!({
            "auth": {"header": "authorization", "scheme": "bearer"},
            "hosts": ["api.openai.com"],
            "invalid_key": {
                "status": 401,
                "error_code": "invalid_api_key",
                "error_code_field": "/error/code"
            }
        })
    }

    fn golden_reply(id: &str, version: u64, descriptor: Value) -> Value {
        let mut reply = json!({
            "payload": [107],
            "expires_at_ms": null,
            "record_version": version,
            "credential_id": id
        });
        reply
            .as_object_mut()
            .unwrap()
            .extend(descriptor.as_object().unwrap().clone());
        reply
    }

    fn registered_descriptor() -> Value {
        json!({"auth": {"header": "x-api-key", "scheme": "raw"}, "hosts": ["api.example.com"], "invalid_key": null})
    }

    fn gateway_settings(base_url: &str, with_headers: bool) -> credentials_core::GatewaySettings {
        credentials_core::GatewaySettings {
            base_url: base_url.into(),
            auth: credentials_core::GatewayAuth {
                header: "x-portkey-api-key".into(),
                scheme: "raw".into(),
            },
            headers: if with_headers {
                vec![
                    credentials_core::GatewayHeader {
                        name: "x-route".into(),
                        value: "company".into(),
                    },
                    credentials_core::GatewayHeader {
                        name: "x-team".into(),
                        value: "engineering".into(),
                    },
                ]
            } else {
                Vec::new()
            },
        }
    }

    fn create_gateway(
        store: &credentials_core::EncryptedStore,
        id: &str,
        settings: &credentials_core::GatewaySettings,
        payload: &[u8],
    ) {
        let provider_id = id.split(':').nth(1).unwrap().to_string();
        store
            .gateway_create_audited(
                id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", payload.to_vec(), None),
                settings,
                &[provider_id],
                AuditCtx::admin(AuditOp::Put),
                credentials_core::admin_approval::ApprovalGuard::EXEMPT,
            )
            .unwrap();
    }

    fn category_grants(store: &credentials_core::EncryptedStore, principal: &str, category: &str) {
        for operation in [GrantOperation::Read, GrantOperation::List] {
            store
                .create_read_grant_audited(
                    "reserved",
                    principal,
                    SelectorKind::Category,
                    category,
                    operation,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
        }
    }

    #[tokio::test]
    async fn gateway_scoped_descriptors_and_lists_use_per_credential_settings() {
        let (surface, store, _db, _root) = crate::tests::tmp_surface_with_store(215);
        category_grants(&store, "gateway-reader", "llm-gateway");
        category_grants(&store, "provider-reader", "llm-provider");
        let principal = Principal::Reserved {
            module_id: "gateway-reader".into(),
        };
        let provider_principal = Principal::Reserved {
            module_id: "provider-reader".into(),
        };
        let cases = [
            (
                "apikey:anthropic-gw-company",
                "https://api.example.com:8443/prefix",
                "api.example.com",
                "anthropic",
                true,
            ),
            (
                "apikey:moonshotai-gw-x:work",
                "http://[::1]:4000/v1",
                "[::1]",
                "moonshot",
                false,
            ),
            (
                "apikey:openai-gw-local",
                "http://localhost:4000",
                "localhost",
                "openai",
                false,
            ),
        ];
        for (id, base_url, host, vendor, with_headers) in cases {
            let settings = gateway_settings(base_url, with_headers);
            create_gateway(&store, id, &settings, b"k");
            let params = GetScopedParams {
                scope: None,
                credential_id: id.into(),
                min_ttl_ms: None,
                enrollment_token: None,
            };
            let expected_headers = if with_headers {
                json!({"x-route": "company", "x-team": "engineering"})
            } else {
                json!({})
            };
            assert_eq!(
                serde_json::to_value(
                    surface
                        .get_scoped(
                            &crate::federation::ingress::ScopedCaller::hand_only(Some(
                                principal.clone()
                            )),
                            &params
                        )
                        .await
                )
                .unwrap(),
                golden_reply(
                    id,
                    1,
                    json!({
                        "auth": {"header": "x-portkey-api-key", "scheme": "raw"},
                        "hosts": [host],
                        "invalid_key": null,
                        "base_url": base_url,
                        "headers": expected_headers,
                    })
                ),
            );
            let list_params = ListScopedParams {
                enrollment_token: None,
            };
            let list = surface
                .list_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &list_params,
                )
                .unwrap();
            let row = list.credentials.iter().find(|row| row.id == id).unwrap();
            assert_eq!(row.auth_method.as_deref(), Some("gateway"));
            assert_eq!(row.provider_ids, [id.split(':').nth(1).unwrap()]);
            assert_eq!(row.serves, [vendor]);
            assert_eq!(row.hosts, Some(vec![host.into()]));
            assert_eq!(row.categories, ["llm-gateway"]);
            assert!(row.fusiform_provider_id.is_none());
            assert!(serde_json::to_value(row)
                .unwrap()
                .get("fusiform_provider_id")
                .is_none());
            assert_eq!(
                surface
                    .watch_scoped(
                        &crate::federation::ingress::ScopedCaller::hand_only(Some(
                            principal.clone()
                        )),
                        &list_params
                    )
                    .unwrap()
                    .0,
                list.view
            );
            assert!(surface
                .list_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(Some(
                        provider_principal.clone()
                    )),
                    &list_params
                )
                .unwrap()
                .credentials
                .is_empty());
            assert!(matches!(
                surface
                    .get_scoped(
                        &crate::federation::ingress::ScopedCaller::hand_only(Some(
                            provider_principal.clone()
                        )),
                        &params
                    )
                    .await,
                GetOutcome::Err {
                    error: ErrorBody {
                        code: ReadError::NotFound,
                        ..
                    }
                }
            ));
        }

        let id = "apikey:openai";
        store
            .create(
                id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None),
            )
            .unwrap();
        store
            .set_categories_audited(
                id,
                credentials_core::SetCategoryMode::Set,
                &["llm-gateway".into()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
        let list = surface
            .list_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal)).cloned()),
                &ListScopedParams {
                    enrollment_token: None,
                },
            )
            .unwrap();
        let ordinary = list.credentials.iter().find(|row| row.id == id).unwrap();
        assert_eq!(ordinary.auth_method.as_deref(), Some("apikey"));
        let reply = serde_json::to_value(
            surface
                .get_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &GetScopedParams {
                        scope: None,
                        credential_id: id.into(),
                        min_ttl_ms: None,
                        enrollment_token: None,
                    },
                )
                .await,
        )
        .unwrap();
        assert_eq!(reply, golden_reply(id, 1, openai_descriptor()));
        assert!(reply.get("base_url").is_none());
        assert!(reply.get("headers").is_none());
    }

    #[tokio::test]
    async fn gateway_scoped_read_refuses_recreation_before_settings_lookup() {
        for point in ["admitted", "gateway_settings"] {
            let (surface, store, _db, _root) = crate::tests::tmp_surface_with_store(216);
            const ID: &str = "apikey:anthropic-gw-company";
            create_gateway(
                &store,
                ID,
                &gateway_settings("http://localhost:4000", false),
                b"old-key",
            );
            category_grants(&store, "gateway-reader", "llm-gateway");
            let writer = Arc::clone(&store);
            surface.set_incarnation_hook(point, move || {
                writer
                    .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
                    .unwrap();
                create_gateway(
                    &writer,
                    ID,
                    &gateway_settings("http://[::1]:5000/v1", true),
                    b"new-key",
                );
            });
            let principal = Principal::Reserved {
                module_id: "gateway-reader".into(),
            };
            let params = GetScopedParams {
                scope: None,
                credential_id: ID.into(),
                min_ttl_ms: None,
                enrollment_token: None,
            };
            assert!(
                matches!(
                    surface
                        .get_scoped(
                            &crate::federation::ingress::ScopedCaller::hand_only(
                                (Some(&principal)).cloned()
                            ),
                            &params
                        )
                        .await,
                    GetOutcome::Err {
                        error: ErrorBody {
                            code: ReadError::NotFound,
                            ..
                        }
                    }
                ),
                "{point}"
            );
            let replacement = serde_json::to_value(
                surface
                    .get_scoped(
                        &crate::federation::ingress::ScopedCaller::hand_only(
                            (Some(&principal)).cloned(),
                        ),
                        &params,
                    )
                    .await,
            )
            .unwrap();
            assert_eq!(replacement["payload"], json!(b"new-key"));
            assert_eq!(replacement["base_url"], "http://[::1]:5000/v1");
            assert_eq!(
                replacement["headers"],
                json!({"x-route": "company", "x-team": "engineering"})
            );
        }
    }

    #[tokio::test]
    async fn gateway_scoped_read_and_list_refuse_mismatched_stored_incarnation() {
        let (surface, store, db, _root) = crate::tests::tmp_surface_with_store(217);
        const ID: &str = "apikey:anthropic-gw-company";
        create_gateway(
            &store,
            ID,
            &gateway_settings("http://localhost:4000", false),
            b"k",
        );
        category_grants(&store, "gateway-reader", "llm-gateway");
        rusqlite::Connection::open(db)
            .unwrap()
            .execute(
                "UPDATE credential_gateway_settings SET incarnation = ?1 WHERE credential_id = ?2",
                ["00000000000000000000000000000000", ID],
            )
            .unwrap();
        let principal = Principal::Reserved {
            module_id: "gateway-reader".into(),
        };
        let params = GetScopedParams {
            scope: None,
            credential_id: ID.into(),
            min_ttl_ms: None,
            enrollment_token: None,
        };
        assert!(matches!(
            surface
                .get_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned()
                    ),
                    &params
                )
                .await,
            GetOutcome::Err {
                error: ErrorBody {
                    code: ReadError::NotFound,
                    ..
                }
            }
        ));
        assert!(surface
            .list_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal)).cloned()),
                &ListScopedParams {
                    enrollment_token: None
                }
            )
            .unwrap()
            .credentials
            .is_empty());
    }

    #[tokio::test]
    async fn get_scoped_descriptor_golden_cases() {
        let (surface, store, _db, _root) = crate::tests::tmp_surface_with_store(214);
        store
            .set_registered_provider_audited(
                "customservice",
                &["llm-provider".into()],
                &[],
                AuditCtx::admin(AuditOp::ProviderSet),
            )
            .unwrap();
        store
            .set_registered_provider_settings_audited(
                "customdescriptor",
                &[],
                &[],
                Some(&credentials_core::store::RegisteredProviderSettings {
                    hosts: vec!["api.example.com".into()],
                    auth_header: Some("x-api-key".into()),
                    auth_scheme: Some("raw".into()),
                    fusiform_provider_id: None,
                }),
                AuditCtx::admin(AuditOp::ProviderSet),
            )
            .unwrap();
        let null_evidence = json!({
            "auth": {"header": "authorization", "scheme": "bearer"},
            "hosts": ["api.nano-gpt.com", "nano-gpt.com"],
            "invalid_key": null
        });
        let key_cases = [
            ("apikey:openai", openai_descriptor()),
            ("apikey:nanogpt", null_evidence),
            ("apikey:openai:work", openai_descriptor()),
            (
                "apikey:fal",
                json!({
                    "auth": {"header": "authorization", "scheme": "key"},
                    "hosts": ["api.fal.ai", "fal.run", "queue.fal.run"],
                    "invalid_key": null
                }),
            ),
            (
                "apikey:replicate",
                json!({
                    "auth": {"header": "authorization", "scheme": "bearer"},
                    "hosts": ["api.replicate.com"],
                    "invalid_key": null
                }),
            ),
            ("apikey:searxng", json!({})),
            (
                "apikey:typesafe",
                json!({
                    "auth": {"header": "authorization", "scheme": "bearer"},
                    "hosts": ["api.typesafe.ai"],
                    "invalid_key": null
                }),
            ),
            ("apikey:kagi", json!({})),
            ("apikey:customservice:work", json!({})),
            ("apikey:customdescriptor", registered_descriptor()),
            ("apikey:customdescriptor:work", registered_descriptor()),
            ("apikey:openaiish", json!({})),
            ("cookie:openai", json!({})),
            ("manual:openai", json!({})),
        ];
        let login_cases = credentials_core::catalog::LOGIN_PROVIDERS
            .iter()
            .map(|row| {
                let descriptor = if row.key == "slack" {
                    json!({"hosts": ["mcp.slack.com"]})
                } else if row.hosts.is_empty() {
                    json!({})
                } else {
                    json!({"hosts": row.hosts})
                };
                (row.default_id, Some(row.adapter_name), descriptor)
            });
        let cases = key_cases
            .into_iter()
            .map(|(id, descriptor)| (id, None, descriptor))
            .chain(login_cases);
        let principal = Principal::Reserved {
            module_id: "descriptor-reader".into(),
        };
        for (id, adapter, descriptor) in cases {
            // Google Workspace and Slack grants require the user's app client and account identity.
            let own_client = adapter.and_then(credentials_core::own_client::Provider::parse);
            let account_id = match own_client {
                Some(credentials_core::own_client::Provider::Workspace) => Some("test-subject"),
                Some(credentials_core::own_client::Provider::Slack) => Some("TTEST:UTEST"),
                None => None,
            };
            let record = if let Some(adapter) = adapter {
                let mut record = VaultRecord::new_oauth(
                    "test",
                    adapter,
                    credentials_core::oauth::OAuthCredential {
                        access_token: "test-access".to_owned().into(),
                        refresh_token: "test-refresh".to_owned().into(),
                        expires_at_ms: None,
                        token_url: String::new(),
                        client_id: own_client.map(|_| "test-client".to_owned()),
                        client_secret: own_client.map(|_| "test-client-secret".to_owned().into()),
                        mcp_token_auth: None,
                        service_resource: None,
                        scopes: own_client
                            .map(|provider| {
                                provider
                                    .identity_scopes()
                                    .iter()
                                    .map(|scope| (*scope).to_owned())
                                    .collect()
                            })
                            .unwrap_or_default(),
                    },
                    b"k".to_vec(),
                );
                record.identity.account_id = account_id.map(str::to_owned);
                record
            } else {
                let kind = if id.starts_with("cookie:") {
                    CredentialKind::Cookie
                } else {
                    CredentialKind::ApiKey
                };
                VaultRecord::new_static(kind, "test", b"k".to_vec(), None)
            };
            store.create(id, &record).unwrap();
            store
                .create_read_grant_audited(
                    "reserved",
                    "descriptor-reader",
                    SelectorKind::Exact,
                    id,
                    GrantOperation::Read,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
            let outcome = surface
                .get_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &GetScopedParams {
                        scope: None,
                        credential_id: id.into(),
                        min_ttl_ms: None,
                        enrollment_token: None,
                    },
                )
                .await;
            let mut expected = golden_reply(id, 1, descriptor);
            if let Some(account_id) = account_id {
                expected["account_id"] = json!(account_id);
            }
            assert_eq!(serde_json::to_value(outcome).unwrap(), expected, "{id}");
        }

        // Even a catalog API key has no descriptor on the handle-authorized surface.
        let handle = credentials_core::store::mint_handle().unwrap();
        store
            .put_handle_hash(
                &handle.hash,
                "apikey:openai",
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .unwrap();
        let outcome = surface
            .get(
                1,
                &GetParams {
                    handle: handle.raw,
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        assert_eq!(
            serde_json::to_value(outcome).unwrap(),
            golden_reply("apikey:openai", 1, json!({}))
        );
    }

    #[test]
    fn remote_get_scoped_descriptor_comes_from_local_catalog() {
        let address = "https://server.example.test/team/mcp";
        for (id, adapter, resource, descriptor) in [
            ("apikey:openai:remote", None, None, openai_descriptor()),
            ("apikey:anthropic-gw-acme:remote", None, None, json!({})),
            (
                "oauth:shared",
                Some("anthropic"),
                None,
                json!({"hosts": ["api.anthropic.com"]}),
            ),
            (
                "oauth:mcp:shared",
                Some("mcp"),
                Some(address),
                json!({"hosts": ["server.example.test"]}),
            ),
            // The copy's home has not sent the address, or is too old to send it.
            ("oauth:mcp:shared", Some("mcp"), None, json!({})),
            // An address stored before the login changed adapters names no host.
            (
                "oauth:shared",
                Some("anthropic"),
                Some(address),
                json!({"hosts": ["api.anthropic.com"]}),
            ),
        ] {
            let outcome = remote_get_outcome(
                id,
                resource,
                crate::federation::RemoteAnswer::Served(crate::federation::RemoteGet {
                    payload: b"k".to_vec(),
                    expires_at_ms: None,
                    record_version: 7,
                    refresh_adapter: adapter.map(str::to_owned),
                    project_id: None,
                    account_id: None,
                    email: None,
                    org_name: None,
                }),
                &[],
            );
            assert_eq!(
                serde_json::to_value(outcome).unwrap(),
                golden_reply(id, 7, descriptor)
            );
        }
    }

    #[tokio::test]
    async fn elevenlabs_existing_records_keep_assignments_and_use_catalog_descriptor() {
        use credentials_core::store::{SetCategoryMode, SetProvidersMode};

        let (surface, store, db_path, _root) = crate::tests::tmp_surface_with_store(216);
        let principal = Principal::Reserved {
            module_id: "descriptor-reader".into(),
        };
        for id in ["apikey:elevenlabs", "apikey:elevenlabs:work"] {
            store
                .create(
                    id,
                    &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None),
                )
                .unwrap();
            // Reproduce assignments saved before ElevenLabs had a catalog row.
            store
                .set_categories_audited(
                    id,
                    SetCategoryMode::Set,
                    &["web-search".into()],
                    AuditCtx::admin(AuditOp::SetCategory),
                )
                .unwrap();
            store
                .set_providers_audited(
                    id,
                    SetProvidersMode::Set,
                    &["legacy-route".into()],
                    AuditCtx::admin(AuditOp::SetProviders),
                )
                .unwrap();
            store
                .create_read_grant_audited(
                    "reserved",
                    "descriptor-reader",
                    SelectorKind::Exact,
                    id,
                    GrantOperation::Read,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
        }

        // An older binary could register ElevenLabs; current setters must refuse it.
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO registered_providers \
             (service, categories_json, provider_ids_json, created_at_ms, hosts_json, \
              auth_header, auth_scheme, fusiform_provider_id) \
             VALUES ('elevenlabs', '[\"llm-provider\"]', '[\"registered-route\"]', 123, \
                     '[\"api.openai.com\"]', 'authorization', 'bearer', 'openai')",
            [],
        )
        .unwrap();
        drop(conn);
        let registration = store.registered_providers().unwrap();

        for id in ["apikey:elevenlabs", "apikey:elevenlabs:work"] {
            let record = store.get(id).unwrap().encode().unwrap();
            let reply = surface
                .get_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &GetScopedParams {
                        scope: None,
                        credential_id: id.into(),
                        min_ttl_ms: None,
                        enrollment_token: None,
                    },
                )
                .await;
            assert_eq!(
                serde_json::to_value(reply).unwrap(),
                golden_reply(
                    id,
                    1,
                    json!({
                        "auth": {"header": "xi-api-key", "scheme": "raw"},
                        "hosts": ["api.elevenlabs.io"],
                        "invalid_key": {
                            "status": 401,
                            "error_code": "unauthorized",
                            "error_code_field": "/detail/code"
                        }
                    })
                )
            );
            assert_eq!(store.categories(id).unwrap(), ["web-search"]);
            assert_eq!(store.provider_ids(id).unwrap(), ["legacy-route"]);
            assert_eq!(store.get(id).unwrap().encode().unwrap(), record);
        }
        assert_eq!(store.registered_providers().unwrap(), registration);
    }

    #[tokio::test]
    async fn registered_provider_v2_v3_sequence_projects_current_descriptor_for_every_key() {
        use credentials_core::admin_ops::{apply, AdminOpBody};
        let (surface, store, _db, _root) = crate::tests::tmp_surface_with_store(215);
        let id = "apikey:custom:existing";
        store
            .create(
                id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None),
            )
            .unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "descriptor-reader",
                SelectorKind::Exact,
                id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let principal = Principal::Reserved {
            module_id: "descriptor-reader".into(),
        };
        let base = json!({"op":"admin.provider_set", "v":3, "service":"custom", "categories":[], "provider_ids":[]});
        let run = |body: Value| {
            apply(
                &store,
                serde_json::from_value::<AdminOpBody>(body).unwrap(),
                "operator",
                credentials_core::admin_approval::ApprovalContext::Exempt,
            )
        };
        let mut with_descriptor = base.clone();
        with_descriptor["hosts"] = json!(["api.example.com"]);
        with_descriptor["auth_header"] = json!("x-api-key");
        with_descriptor["auth_scheme"] = json!("raw");
        with_descriptor["fusiform_provider_id"] = json!("anthropic");
        run(with_descriptor.clone()).unwrap();
        let mut legacy = base.clone();
        legacy["v"] = json!(2);
        legacy["categories"] = json!(["web-search"]);
        for body in [with_descriptor.clone(), legacy.clone()] {
            run(body).unwrap();
            let reply = surface
                .get_scoped(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal)).cloned(),
                    ),
                    &GetScopedParams {
                        scope: None,
                        credential_id: id.into(),
                        min_ttl_ms: None,
                        enrollment_token: None,
                    },
                )
                .await;
            assert_eq!(
                serde_json::to_value(reply).unwrap(),
                golden_reply(id, 1, registered_descriptor())
            );
        }
        assert_eq!(
            store.registered_providers().unwrap()[0].categories,
            ["web-search"]
        );
        assert!(
            store.categories(id).unwrap().is_empty(),
            "defaults must not reclassify an existing key"
        );
        let providers = store.registered_providers().unwrap();
        assert_eq!(
            providers[0].fusiform_provider_id.as_deref(),
            Some("anthropic")
        );
        let remote = remote_get_outcome(
            id,
            None,
            crate::federation::RemoteAnswer::Served(crate::federation::RemoteGet {
                payload: b"k".to_vec(),
                expires_at_ms: None,
                record_version: 7,
                refresh_adapter: None,
                project_id: None,
                account_id: None,
                email: None,
                org_name: None,
            }),
            &providers,
        );
        assert_eq!(
            serde_json::to_value(remote).unwrap(),
            golden_reply(id, 7, registered_descriptor())
        );
        let tip = store.audit_tip().unwrap();
        // A v3 replacement with no descriptor clears the provider for existing keys too.
        run(base.clone()).unwrap();
        assert_ne!(store.audit_tip().unwrap(), tip);
        assert_eq!(
            store
                .read_audit(None)
                .unwrap()
                .last()
                .unwrap()
                .credential_id
                .as_deref(),
            Some("provider:custom||||||")
        );
        let reply = surface
            .get_scoped(
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal)).cloned()),
                &GetScopedParams {
                    scope: None,
                    credential_id: id.into(),
                    min_ttl_ms: None,
                    enrollment_token: None,
                },
            )
            .await;
        assert_eq!(
            serde_json::to_value(reply).unwrap(),
            golden_reply(id, 1, json!({}))
        );
        let before = store.registered_providers().unwrap();
        let tip = store.audit_tip().unwrap();
        for hosts in [json!(["api.example.com"]), Value::Null] {
            let mut body = legacy.clone();
            body["hosts"] = hosts;
            assert!(run(body).is_err());
            assert_eq!(store.registered_providers().unwrap(), before);
            assert_eq!(store.audit_tip().unwrap(), tip);
        }
        with_descriptor["fusiform_provider_id"] = json!("unavailable-provider");
        assert!(run(with_descriptor)
            .unwrap_err()
            .to_string()
            .contains("unavailable-provider"));
        assert_eq!(store.registered_providers().unwrap(), before);
        assert_eq!(store.audit_tip().unwrap(), tip);
        // Explicit null on every new field is a valid complete, empty registration.
        let mut cleared = base;
        for key in [
            "hosts",
            "auth_header",
            "auth_scheme",
            "fusiform_provider_id",
        ] {
            cleared[key] = Value::Null;
        }
        assert_eq!(run(cleared).unwrap(), json!({"changed":false}));
    }
}

/// A non-secret error code returned to a consumer (never leaks why beyond the
/// fail-closed category).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadError {
    NotFound,
    GrantRevocationsPending,
    AccountLoginRequired,
    NeedsReauth,
    RefreshUnsupported,
    RefreshFailed,
    /// The login is on its way to another of the person's computers. Its access token is
    /// served while it lasts; the next one comes from there, usually within a minute.
    CredentialMoving,
    StoreError,
    VaultLocked,
    Corrupt,
    /// `get_many` exceeded the cap.
    TooManyItems,
    /// `report_auth_failure` carried a `provider_status` the contract does not treat as
    /// evidence the credential is dead. Refused rather than accepted-and-discarded, so a
    /// consumer whose classification is wrong is told on its first wrong report instead
    /// of at a mark that silently does nothing. `permanent`: the same status will never
    /// become a credential death, so a retry cannot succeed. The consumer's repair is to
    /// stop reporting that status, not to send it again.
    ReportStatusNotCredentialDeath,
    ConditionNotAdmitted,
    ConditionStatusRefused,
    ConditionLinkRefused,
    /// A fresh token minted for this request still misses its supplied `min_ttl_ms`.
    /// The credential remains usable for callers that ask for less time.
    TtlUnsatisfiable,
    ScopeUnsupported,
    RateLimited,
    /// `credential.get` resolved a signing key. Use `credential.sign` for private-key
    /// operations or `credential.public_key` for its public half; no retry can make the
    /// private PKCS#8 payload safe to return through `get`.
    ///
    /// This is emitted only after a handle resolves or a scoped read grant authorizes the
    /// credential, so it cannot distinguish an unknown or unauthorized capability.
    KindNotGettable,
    /// `credential.sign` was asked to sign with a credential that is not a signing
    /// key. THE FENCE, not a diagnostic: without it a handle for any stored secret
    /// could produce signatures under it and this module would be a general signing
    /// oracle. Permanent, because no retry makes an API key into a signing key.
    KindNotSignable,
    /// `credential.sign` was asked to sign more bytes than the cap allows.
    SignPayloadTooLarge,
    /// Fleet-record signing cannot sign payloads reserved for vault hub entries.
    ReservedPayloadPrefix,
    KindNotOpenable,
    BusSealInfoDomain,
    OpenFailed,
    OpenRateLimited,
    /// A `credential.open` byte field is not strict standard base64.
    MalformedEncoding,
    /// A `credential.seal` plaintext, info or aad is over its cap (`MAX_SEAL_PLAINTEXT`,
    /// `MAX_SEAL_INFO`, `MAX_SEAL_AAD` in `credentials_core::kem`). Refused before
    /// authorization or any key use.
    SealInputTooLarge,
    /// A `credential.seal` recipient key is not 32 bytes, or is a low-order X25519 point
    /// whose shared secret would be all zeros. No retry with the same key can succeed.
    InvalidRecipientKey,
    /// This connection reached the scoped refusal threshold that `credential.open` and
    /// `credential.seal` share. Transient: the window recovers after 60 seconds.
    SealRateLimited,
    /// `credential.seal` named a phone's secret that this vault can't derive: the key has
    /// no root, or the root gives another secret. The sender seals without a secret then.
    PushSecretUnknown,
}

pub use crate::error_class::ErrorClass;

/// The pinned wire strings of the closed class set. Golden-tested below so this
/// producer cannot drift from the contract's canonical block. Referenced only by the
/// golden test (this is a bin target, so that reads as dead code to rustc).
#[allow(dead_code)]
pub const ERROR_CLASS_WIRE_SET: [&str; 4] = [
    "transient",
    "permanent",
    "auth_required",
    "context_overflow",
];

impl ReadError {
    /// The produced retry classification for each fail-closed category.
    ///
    /// The class answers whether repeating this request can succeed; the code names the
    /// request-specific remedy. A resolved signing key rejected by `credential.get` is
    /// therefore `KindNotGettable`/`permanent`: retrying cannot reveal its private material,
    /// but `credential.sign` still serves the credential.
    ///
    /// This distinction does not weaken anti-enumeration. `get` reaches the signing-key
    /// guard only after resolving the handle, and `get_scoped` checks the caller's grant
    /// before looking up the record. Unknown or revoked handles and uncovered scoped callers
    /// still receive the uniform `NotFound` refusal.
    pub fn class(self) -> ErrorClass {
        match self {
            // A missing/revoked handle, corrupt record, unsupported refresh, a signing key
            // addressed through `get`, or a non-signing record addressed through `sign`:
            // nothing a retry can change.
            ReadError::NotFound
            | ReadError::Corrupt
            | ReadError::RefreshUnsupported
            | ReadError::KindNotGettable
            | ReadError::KindNotSignable
            | ReadError::ReservedPayloadPrefix
            | ReadError::KindNotOpenable
            | ReadError::BusSealInfoDomain
            | ReadError::OpenFailed
            | ReadError::MalformedEncoding
            | ReadError::InvalidRecipientKey
            | ReadError::PushSecretUnknown
            | ReadError::ScopeUnsupported
            | ReadError::ReportStatusNotCredentialDeath
            | ReadError::ConditionNotAdmitted
            | ReadError::ConditionStatusRefused
            | ReadError::ConditionLinkRefused => ErrorClass::Permanent,
            // The refresh token is dead; a human must run a fresh login.
            ReadError::AccountLoginRequired | ReadError::NeedsReauth => ErrorClass::AuthRequired,
            // A refresh attempt failed (provider may recover) or the master key is
            // unresolvable right now (keychain/lease may recover).
            ReadError::RefreshFailed
            | ReadError::CredentialMoving
            | ReadError::GrantRevocationsPending
            | ReadError::StoreError
            | ReadError::VaultLocked
            | ReadError::OpenRateLimited
            | ReadError::RateLimited
            | ReadError::SealRateLimited => ErrorClass::Transient,
            // Over the `get_many` cap, over the signing-payload cap, or a minimum-TTL
            // demand a fresh token cannot meet: reduce the request and retry. All are
            // bounds on ONE request rather than statements about the credential, which
            // separates them from the permanent arm.
            //
            // REDUCE-AND-RETRY, NEVER WAIT-AND-RETRY, and consumers do file this in the
            // transient family by reflex. Measured 2026-08-25: a careful consumer
            // mapped `context_overflow` into a retry-with-backoff arm, describing both
            // codes below as "transient load shapes". They are not -- each is a
            // compile-time constant, so an identical request retried after any backoff
            // fails identically forever. The name invites the misreading; the contract
            // ("exceeds request bounds, requiring a reduced batch size before retrying")
            // does not.
            //
            // It stops being merely a spin the moment a code under this class costs
            // something to evaluate. `ttl_unsatisfiable` refuses only after a real token
            // exchange has PROVEN the demand unsatisfiable, so a backoff loop on it buys
            // one upstream mint per attempt -- reproducing the exact amplification the
            // refusal exists to prevent, against a vendor budget shared with every other
            // holder of that App.
            ReadError::TooManyItems
            | ReadError::SignPayloadTooLarge
            | ReadError::SealInputTooLarge
            | ReadError::TtlUnsatisfiable => ErrorClass::ContextOverflow,
        }
    }
}

/// One item's outcome in a `get`/`get_many`: the payload or a non-secret code.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum GetOutcome {
    Ok(GetResult),
    Err {
        error: ErrorBody,
    },
    /// A refusal of a read of a remote record (one whose home is another member's
    /// vault). Its codes include ones only a remote read answers (`home_unreachable`,
    /// `remote_reply_invalid`, ...) and an optional `remedy_member`, so it carries the
    /// `{code, class, remedy_member?}` body the remote read built rather than a
    /// [`ReadError`].
    RemoteErr {
        error: serde_json::Value,
    },
}

#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub code: ReadError,
    /// The produced error class (error-class contract). Always consistent with
    /// `code.class()`; it gives retry policy while `code` gives the remedy.
    pub class: ErrorClass,
}

/// Non-secret per-credential health.
#[derive(Debug, Serialize)]
pub struct StatusResult {
    pub ready: bool,
    pub last_error_code: Option<ReadError>,
    pub lease_held: bool,
    /// The credential id this status address resolved to. This field is FOR VERIFYING A
    /// BINDING the caller already holds: a consumer that stored
    /// `{label, handle, credential_id}` in its own manifest can refuse the handle when
    /// this vault-side id disagrees with that row.
    ///
    /// IT IS NOT A ROUTING KEY. Account-scoped routing pools capacity on the provider
    /// account (`account_id`, with the refresh adapter from `list_scoped`), never on
    /// `record_version`, which moves on every token refresh. A credential id is an
    /// OPERATOR-CHOSEN LABEL: it is hand-written,
    /// can differ between two records holding the same provider account, and means
    /// nothing to the provider. A consumer routing on it will drift silently.
    ///
    /// This discloses nothing new. A handle holder already receives the payload itself on
    /// `get`, plus `account_id`, `email`, and `org_name` where captured. The id is only the
    /// operator's name for material the caller is already entitled to receive.
    ///
    /// Absent for overall readiness (neither addressing form) or when the presented
    /// address did not resolve. A principal-scoped caller supplied the id, so echoing it
    /// adds no information; it is populated after the scoped lookup succeeds so both
    /// addressed status shapes agree.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// The record's current version, when a handle resolved to one.
    ///
    /// THE CHANGE CURSOR FOR A CONSUMER THAT MUST NOTICE A CREDENTIAL COMING BACK.
    /// `ready` answers "is it usable now"; this answers "has anything happened since I
    /// last looked", and together they let a poller distinguish a credential that was
    /// repaired from one that merely never broke.
    ///
    /// It matters because the vault CANNOT PUSH. subc has no module-to-client relay by
    /// deliberate design, so a consumer waiting on an unusable-to-usable transition has
    /// to ask. Before this field the only way to observe a change was `credential.get`,
    /// which MINTS on a stale record -- so polling for repair meant repeatedly buying
    /// upstream token exchanges, and a consumer holding off to avoid that cost would
    /// notice the repair late. `status` reads metadata only and never decrypts.
    ///
    /// Absent rather than zero when there is no handle (overall readiness) or the handle
    /// does not resolve: a sentinel version would compare as "older than everything" and
    /// a poller would read a revoked handle as a pending change forever.
    ///
    /// Free to serve: `meta()` already reads it on this path and it was being discarded.
    /// No new disclosure either -- `get` has always returned it.
    ///
    /// ONE DIRECTION ONLY: the version bumps on refresh and on replace. It does NOT bump
    /// when a credential is invalidated (that is a version-GATED compare-and-set, which
    /// would defeat itself by moving the version it matched on). So a stable version
    /// with `ready: false` is a normal reading, not a stuck cursor.
    ///
    /// See [`StatusResult::stale_pending`] for the mark that predicts a SLOW get on an
    /// otherwise healthy record -- the two fields answer different questions and a
    /// consumer sizing a timeout needs the other one.
    ///
    /// AND IT DOES NOT CATCH EVERY REPAIR -- read `ready`, not this, to answer "is it
    /// usable now". `reactivate` clears a wrong `needs_reauth` verdict WITHOUT touching
    /// the stored material, so a credential goes unusable-to-usable with this field
    /// unchanged. A consumer polling only the version would keep a repaired credential
    /// marked dead indefinitely.
    ///
    /// That is forced rather than an oversight: `record_version` is bound into the
    /// envelope's AAD (see `RecordBinding` in the store), so moving it means re-sealing
    /// the record. Re-sealing on the repair path would put a decrypt-and-encrypt cycle
    /// on the one route that exists to recover from a wrong verdict, and a failure
    /// halfway would leave a corrupt record where a recoverable one stood. The version
    /// tracks the MATERIAL; `ready` tracks the VERDICT; a repair can move either alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_version: Option<u64>,

    /// A consumer reported the current token refused, so the NEXT `get` must refresh
    /// before serving. Present only when a handle resolved.
    ///
    /// THIS IS A LATENCY PREDICTOR, NOT A HEALTH FIELD, and it exists because the two
    /// are not the same question. `ready` answers "would a get succeed" -- and on a
    /// stale-marked record the honest answer is YES, because the mark exists precisely
    /// so the next get refreshes rather than refusing. What `ready` cannot say is what
    /// that get will COST:
    ///
    ///   state=active, stale_pending=false  -> local read, sub-millisecond
    ///   state=active, stale_pending=TRUE   -> forces an upstream exchange, seconds
    ///   state=needs_reauth                 -> fails fast, no upstream call
    ///
    /// So a record can read healthy on every other field while the next call is three
    /// orders of magnitude slower than the one before it. Measured 2026-08-25 before
    /// this field existed: twelve status samples over five minutes, every one
    /// `ready: true, last_error_code: null`, with the mark already written to the store
    /// and its chain row committed. Nothing on the wire distinguished them.
    ///
    /// WHY IT IS PUBLISHED NOW rather than earlier: the field was withheld deliberately
    /// while no consumer polled this surface, on the grounds that a field added for a
    /// hypothetical caller is machinery nobody can test against a real requirement. That
    /// condition ended -- the first vault consumer warms a credential cache at startup
    /// and needs to SKIP the accounts that would overrun its bound, rather than
    /// discovering them by timing out. Skipping requires seeing the mark; the only other
    /// way to observe it was `credential.get`, which is the very call whose cost is in
    /// question.
    ///
    /// FREE TO SERVE, which is the whole reason this is a field and not a new verb:
    /// `stale_pending` is a PLAINTEXT column, `store::meta()` already selects it, and
    /// [`RecordMeta`] already carries it. This path was fetching the value and
    /// discarding it before serialization -- exactly the state `record_version` was in
    /// before it was published. No decrypt, no master key, no extra query.
    ///
    /// NO NEW DISCLOSURE: `ready: false` already tells a handle holder that someone
    /// observed a failure on this credential. This says only that a repair is pending on
    /// one that still works.
    ///
    /// ABSENT rather than `false` when no handle was presented or the handle did not
    /// resolve -- a defaulted `false` would read as "no repair pending" for a revoked
    /// handle, which is an assertion this path has no basis to make.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_pending: Option<bool>,
}

/// A scoped-open connection can make requests again after the refusal window expires,
/// even if it remains bound.
const OPEN_REFUSAL_WINDOW: Duration = Duration::from_secs(60);
const OPEN_REFUSAL_THRESHOLD: usize = 16;

#[cfg(test)]
type IncarnationHooks = HashMap<&'static str, Box<dyn FnOnce() + Send>>;

/// The read surface: the engine (for refresh-on-read), the per-connection limiter,
/// and the actor used in audit entries this surface writes (refresh commits and
/// report_auth_failure go in the same chain as admin writes).
pub struct ReadSurface {
    engine: Arc<RefreshEngine>,
    fleet_record_guard: Option<credentials_core::fleet_record_guard::FleetRecordGuard>,
    pub(crate) fleet_carrier: crate::callosum_fleet::Carrier,
    pub(crate) recovery_transfer_peers: Arc<crate::recovery_transfer::PeerEvidence>,
    pub(crate) approver_key: crate::approver_key::Keeper,
    /// Stands in for Agents and Projects when a question needs a Fonso's name.
    #[cfg(test)]
    pub(crate) fonsos: OnceLock<crate::callosum_fleet::Stub>,
    account_tokens: account_token::AccountTokens,
    pub(crate) relay_keys: crate::relay_own::RelayKeys,
    pub(crate) policy_tokens: Arc<crate::policy_token::PolicyTokens>,
    pub(crate) watches: crate::watch_scoped::WatchHub,
    started: Instant,
    pub(crate) usage: Arc<crate::usage_forwarder::UsageForwarder>,
    /// Serves the remote records (rotating logins whose home is another member's
    /// vault). Every op that can see a remote id asks it first.
    remote: Arc<crate::federation::RemoteReader>,
    limiter: Mutex<FetchLimiter>,
    open_refusals: std::sync::Mutex<HashMap<u64, OpenRefusalEntry>>,
    live_routes: OnceLock<Arc<crate::RouteEpochs>>,
    // A PRECOMPUTED health snapshot, refreshed off the probe path on a cadence (see
    // the daemon's health refresher). The subc health.check reply MUST be cheap and
    // in-memory (spec §2): a live store read on the probe path can queue behind a
    // busy writer under load and miss the prober's deadline, which for the vault
    // triggers a restart (lease churn + a fenced-out window). So the probe serves
    // this cached snapshot, never a fresh store scan. std::sync::Mutex (not the
    // tokio one) because every critical section here is a trivial clone/swap with
    // no await held across the lock.
    health: std::sync::Mutex<HealthSnapshot>,
    // Recovery maintenance runs before serving; its advice survives health refreshes.
    recovery_health_details: std::sync::Mutex<(Option<RecoveryHealError>, bool)>,
    recovery_data_dir: Option<PathBuf>,
    // What the person's other computers say about their recovery key. It is learned while the
    // vault runs, so the advice for a missing key is chosen at each probe.
    fleet_recovery: OnceLock<Arc<crate::federation::hub_recovery_key::FleetRecovery>>,
    // Said while an earlier recovery key counts again. It names the key's id.
    earlier_recovery_key: std::sync::Mutex<Option<String>>,
    // Monotonic instant of the last completed health refresh. Read LIVE on the probe path
    // (never frozen into the snapshot — an age baked into the cached
    // content would let a wedged refresher keep reporting a healthy-but-stale snapshot
    // and mask its own death). If the refresher task wedges (a scan that blocks) OR dies
    // (a panic), this stops advancing; the probe computes the age live and fails closed.
    // A monotonic clock keeps wall-clock corrections from changing the liveness verdict.
    last_refresh: std::sync::Mutex<Instant>,
    // The store exposes no public way to make one read query fail. This test-only
    // switch injects that Result after the real lookup so route tests can prove the
    // diagnostic keeps a lookup failure distinct without shipping a test capability.
    #[cfg(test)]
    scoped_grant_lookup_error_for_test: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(crate) scoped_snapshot_unavailable_for_test: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    deposit_cookie_diagnostic_fault: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    deposit_cookie_first_use_fault: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    sign_audit_write_fault: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    seal_audit_write_fault: std::sync::atomic::AtomicBool,
    // Runs once between the seal and its audit write, so a test can replace the key
    // record in exactly the window the audit fence exists for.
    #[cfg(test)]
    seal_before_audit_hook: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    // Fixes the ephemeral key so the pinned wire sample is reproducible byte for byte.
    #[cfg(test)]
    seal_ephemeral_ikm_for_test: std::sync::Mutex<Option<[u8; 32]>>,
    #[cfg(test)]
    incarnation_hooks: std::sync::Mutex<IncarnationHooks>,
}

/// What the background task last read for the health reply. The reply never opens the
/// store, so a change of the sync setting shows after the next refresh.
#[derive(Clone)]
pub struct HealthSnapshot {
    pub(crate) vault: VaultHealth,
    pub(crate) hub: Option<crate::hub_nats::HubHealthStatus>,
    pub(crate) sync_notice: Option<HealthNotice>,
    pub(crate) sync_setting: Option<&'static str>,
    recovery_lock: RecoveryLockHealth,
}

/// If the cached health snapshot has not been refreshed within this window, the probe
/// treats the refresher as wedged/dead and reports `Failing` (fail-closed) instead of
/// serving a stale snapshot as healthy. A small multiple of `HEALTH_REFRESH_INTERVAL`
/// (5s) so a single slow scan does not false-trigger, but a genuinely stuck refresher is
/// caught within a few probe cycles.
///
/// THE HEADROOM IS ENORMOUS AND THAT IS THE POINT, because the two quantities are not
/// the same kind of thing. Measured against the live vault (23 credentials), the scan
/// this must not false-trigger on runs in UNDER 2ms — four orders of magnitude inside
/// the limit. The window is not sized to cover a slow scan; it is sized so that a
/// refresher which has STOPPED is caught within a few probe cycles, and a scan taking
/// anywhere near 20s would mean the store is wedged, which is a genuine `Failing`
/// rather than a false trigger.
///
/// The 2ms figure is one vault's worth, which is a floor rather than a distribution.
/// The scan is a full table read, so its tail is a LARGER VAULT rather than a slower
/// machine — measured at 10,000 credentials it is 2.5ms, still ~7900x inside the
/// limit. A vault would have to hold on the order of a hundred million credentials to
/// approach it, so the bound is safe across any size this will ever see.
///
/// Note this bound's governing quantity is not stored anywhere: `last_refresh`
/// records the completion INSTANT, never the duration, so nothing in the vault can
/// answer "how long do scans take" after the fact. It has to be measured directly, as
/// above. That is fine while the work is a local table read; it would stop being fine
/// if the scan ever grew a network or keychain dependency, whose tail is unbounded in
/// a way row count is not — whoever adds one should re-measure rather than trust this
/// note.
const HEALTH_STALE_LIMIT: Duration = Duration::from_secs(20);

fn push_u32(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&(value as u32).to_be_bytes());
}

fn push_string(out: &mut Vec<u8>, value: &str) {
    push_u32(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn push_optional_string(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => {
            out.push(1);
            push_string(out, value);
        }
        None => out.push(0),
    }
}

fn encoded_grant_tuple(tuple: &GrantTuple) -> Vec<u8> {
    let mut encoded = Vec::new();
    push_string(&mut encoded, &tuple.selector_kind);
    push_string(&mut encoded, &tuple.selector);
    push_string(&mut encoded, &tuple.operation);
    encoded
}

pub(crate) fn list_scoped_view(
    credentials: &[ListScopedCredential],
    grants: &[GrantTuple],
) -> String {
    let mut digest_input = b"claustrum.list_scoped.view.v1".to_vec();
    digest_input.push(1);
    push_u32(&mut digest_input, credentials.len());
    for credential in credentials {
        push_string(&mut digest_input, &credential.id);
        push_u32(&mut digest_input, credential.categories.len());
        for category in &credential.categories {
            push_string(&mut digest_input, category);
        }
        push_string(&mut digest_input, &credential.state);
        push_u32(&mut digest_input, credential.operations.len());
        for operation in &credential.operations {
            push_string(&mut digest_input, operation);
        }
        push_optional_string(&mut digest_input, credential.account_id.as_deref());
        push_optional_string(&mut digest_input, credential.email.as_deref());
        push_optional_string(&mut digest_input, credential.org_name.as_deref());
        // Provider ids are a counted list, so a list of one id `ab` and a list of `a`, `b`
        // frame differently. They arrive in ascending byte order from the store.
        push_u32(&mut digest_input, credential.provider_ids.len());
        for provider_id in &credential.provider_ids {
            push_string(&mut digest_input, provider_id);
        }
        // An omitted `auth_method` frames as absent (0), never as a present empty string.
        push_optional_string(&mut digest_input, credential.auth_method.as_deref());
        push_optional_string(&mut digest_input, credential.plan_tier.as_deref());
        push_optional_string(&mut digest_input, credential.plan_tier_source.as_deref());
        push_optional_string(&mut digest_input, credential.provider.as_deref());
        push_string(&mut digest_input, &credential.incarnation);
        push_optional_string(
            &mut digest_input,
            credential
                .plan_tier_observed_at_ms
                .map(|time| time.to_string())
                .as_deref(),
        );
        // Absent extensions add no bytes. The following optional fusiform_provider_id
        // always starts with its presence byte, 0 or 1.
        if let Some(since_ms) = credential.plan_tier_since_ms {
            digest_input.push(3);
            push_string(&mut digest_input, &since_ms.to_string());
        }
        if let Some(condition) = &credential.condition {
            digest_input.push(4);
            push_string(&mut digest_input, &condition.reason);
            push_string(&mut digest_input, &condition.since_ms.to_string());
        }
        if let Some(app) = &credential.github_app {
            digest_input.push(5);
            push_string(&mut digest_input, &app.app_id);
            push_string(&mut digest_input, &app.slug);
            if let Some(credentials_core::store::GitHubAppAttestation::Vault {
                created_at_ms,
                agent,
            }) = &app.attestation
            {
                digest_input.push(6);
                push_string(&mut digest_input, "vault");
                push_string(&mut digest_input, &created_at_ms.to_string());
                push_string(&mut digest_input, agent);
            }
        }
        if let Some(same_key) = &credential.same_key {
            digest_input.push(17);
            push_string(&mut digest_input, same_key);
        }
        push_optional_string(
            &mut digest_input,
            credential.fusiform_provider_id.as_deref(),
        );
        match &credential.hosts {
            None => digest_input.push(0),
            Some(hosts) => {
                digest_input.push(1);
                push_u32(&mut digest_input, hosts.len());
                for host in hosts {
                    push_string(&mut digest_input, host);
                }
            }
        }
        if let Some(org_id) = &credential.org_id {
            digest_input.push(7);
            push_string(&mut digest_input, org_id);
        }
        if let Some(ends_at_ms) = credential.token_ends_at_ms {
            digest_input.push(8);
            push_string(&mut digest_input, &ends_at_ms.to_string());
        }
        if let Some(person_id) = &credential.person_id {
            digest_input.push(9);
            push_string(&mut digest_input, person_id);
        }
        if let Some(resource) = &credential.resource {
            digest_input.push(10);
            push_string(&mut digest_input, resource);
        }
        if let Some(basis) = credential.charge_basis {
            digest_input.push(11);
            push_string(&mut digest_input, basis.as_str());
        }
        if let Some(source) = credential.charge_basis_source {
            digest_input.push(12);
            push_string(&mut digest_input, source.as_str());
        }
        if let Some(scopes) = &credential.scopes {
            digest_input.push(13);
            push_u32(&mut digest_input, scopes.len());
            for scope in scopes {
                push_string(&mut digest_input, scope);
            }
        }
        if let Some(allowance) = &credential.charge_allowance {
            digest_input.push(14);
            push_string(&mut digest_input, allowance.amount());
            push_string(&mut digest_input, allowance.unit());
        }
        if let Some(signed_in_at_ms) = credential.signed_in_at_ms {
            digest_input.push(15);
            push_string(&mut digest_input, &signed_in_at_ms.to_string());
        }
        // A corrupt gateway can still advertise its method from settings alone. Only
        // include the version when the method describes a decoded local record.
        if credential.shared_copy != Some(true)
            && credential.state != credentials_core::store::RecordState::Corrupt.as_str()
            && credential.refresh_adapter.is_none()
            && matches!(
                credential.auth_method.as_deref(),
                Some("apikey" | "gateway")
            )
        {
            digest_input.push(16);
            push_string(&mut digest_input, &credential.record_version.to_string());
        }
        // `shared_copy` adds no bytes of its own. A login that becomes a copy, or stops being
        // one, is a new row with another incarnation, which is above.
    }
    digest_input.push(2);
    push_u32(&mut digest_input, grants.len());
    for grant in grants {
        digest_input.extend_from_slice(&encoded_grant_tuple(grant));
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, &digest_input);
    base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
}

#[cfg(test)]
pub(crate) fn project_list_scoped(snapshot: ScopedListSnapshot) -> ListScopedResult {
    project_list_scoped_with_providers(snapshot, &[], &HashMap::new(), HashMap::new())
}

fn project_scoped_inventory(
    snapshot: ScopedInventorySnapshot,
    now_ms: u64,
) -> (ListScopedResult, Option<u64>) {
    let conditions = snapshot
        .conditions
        .into_iter()
        .map(|(id, condition)| {
            (
                id,
                (
                    condition.incarnation,
                    ScopedCondition {
                        reason: condition.reason,
                        since_ms: condition.since_ms,
                    },
                ),
            )
        })
        .collect();
    let mut result = project_list_scoped_with_providers(
        snapshot.list,
        &snapshot.providers,
        &snapshot.gateways,
        conditions,
    );
    let mut next_expiry = None;
    let mut resolved_any = false;
    for row in &mut result.credentials {
        if !row
            .operations
            .iter()
            .any(|op| matches!(op.as_str(), "read" | "list"))
        {
            continue;
        }
        let basis = snapshot.charge_basis.resolve_row(
            &row.id,
            &row.incarnation,
            row.fusiform_provider_id.as_deref(),
            row.plan_tier.as_deref(),
            row.auth_method
                .as_deref()
                .and_then(credentials_core::charge_basis::auth_method),
            now_ms,
        );
        if let Some(basis) = basis {
            row.charge_basis = Some(basis.basis);
            row.charge_basis_source = Some(basis.source);
            row.charge_allowance = snapshot
                .charge_basis
                .allowance_for(&row.id, &row.incarnation)
                .cloned();
            next_expiry = next_expiry.into_iter().chain(basis.until_ms).min();
            resolved_any = true;
        }
    }
    if resolved_any {
        result.view = list_scoped_view(&result.credentials, &result.grant_tuples);
    }
    (result, next_expiry)
}

pub(crate) enum InventoryProviderProjection<'a> {
    Gateway(&'a StoredGatewaySettings),
    Provider {
        catalog: InventoryProvider,
        registered: Option<&'a RegisteredProvider>,
    },
}

impl<'a> InventoryProviderProjection<'a> {
    pub(crate) fn fusiform_provider_id(&self) -> Option<&'a str> {
        match self {
            Self::Gateway(_) => None,
            Self::Provider {
                catalog,
                registered,
            } => RegisteredProvider::fusiform_inventory_id(catalog, *registered),
        }
    }
}

pub(crate) fn project_inventory_provider<'a>(
    id: &str,
    incarnation: &str,
    login_adapter: Option<&str>,
    providers: &'a [RegisteredProvider],
    gateways: &'a HashMap<String, StoredGatewaySettings>,
) -> InventoryProviderProjection<'a> {
    if let Some(gateway) = gateways
        .get(id)
        .filter(|settings| settings.incarnation == incarnation)
    {
        return InventoryProviderProjection::Gateway(gateway);
    }
    let catalog = inventory_provider(id, login_adapter);
    let registered = if catalog.catalogued {
        None
    } else {
        RegisteredProvider::for_uncatalogued_id(providers, id)
    };
    InventoryProviderProjection::Provider {
        catalog,
        registered,
    }
}

fn project_list_scoped_with_providers(
    snapshot: ScopedListSnapshot,
    providers: &[RegisteredProvider],
    gateways: &HashMap<String, StoredGatewaySettings>,
    mut conditions: ScopedConditions,
) -> ListScopedResult {
    use credentials_core::ListAuthMethod;
    let mut grant_tuples: Vec<GrantTuple> = snapshot
        .grants
        .into_iter()
        .filter(|grant| grant.operation != GrantOperation::Deposit)
        .map(|grant| GrantTuple {
            selector_kind: grant.selector_kind.as_str().to_string(),
            selector: grant.selector,
            operation: grant.operation.as_str().to_string(),
        })
        .collect();
    grant_tuples.sort_by_key(encoded_grant_tuple);

    let mut credentials: Vec<ListScopedCredential> = snapshot
        .rows
        .into_iter()
        .map(|row| {
            let login_adapter = match row.auth_method {
                Some(
                    ListAuthMethod::Oauth | ListAuthMethod::Chatgpt | ListAuthMethod::Antigravity,
                ) => row.refresh_adapter.as_deref(),
                _ => None,
            };
            let provider = project_inventory_provider(
                &row.id,
                &row.incarnation,
                login_adapter,
                providers,
                gateways,
            );
            let fusiform_provider_id = provider.fusiform_provider_id().map(str::to_owned);
            let identity = row.identity.unwrap_or_default();
            let claude_identity =
                login_adapter == Some("anthropic") && identity.has_claude_org_identity();
            let (hosts, serves) = match provider {
                InventoryProviderProjection::Gateway(gateway) => (
                    Some(vec![gateway.host.clone()]),
                    vec![gateway.vendor.as_str().to_owned()],
                ),
                InventoryProviderProjection::Provider {
                    catalog,
                    registered,
                } => {
                    let hosts = catalog
                        .login_hosts
                        .or_else(|| {
                            catalog
                                .api_key
                                .filter(|key| key.auth.is_some() && !key.hosts.is_empty())
                                .map(|key| key.hosts)
                        })
                        .map(|hosts| hosts.iter().map(|host| (*host).into()).collect())
                        .or_else(|| {
                            registered
                                .filter(|key| {
                                    !key.hosts.is_empty()
                                        && key.auth_header.is_some()
                                        && key.auth_scheme.is_some()
                                })
                                .map(|key| key.hosts.clone())
                        });
                    (
                        hosts,
                        catalog
                            .serves
                            .iter()
                            .map(|vendor| vendor.as_str().to_owned())
                            .collect(),
                    )
                }
            };
            let hosts = if login_adapter
                == Some(credentials_core::refresh_adapters::mcp::GENERIC_ADAPTER_NAME)
            {
                mcp_resource_hosts(row.resource.as_deref())
            } else {
                hosts
            };
            ListScopedCredential {
                same_key: row.same_key,
                fusiform_provider_id,
                hosts,
                resource: row.resource,
                scopes: row.scopes,
                signed_in_at_ms: row.signed_in_at_ms,
                shared_copy: row.shared_copy.then_some(true),
                provider: row.provider,
                github_app: row.github_app,
                condition: conditions
                    .remove(&row.id)
                    .filter(|(incarnation, _)| incarnation == &row.incarnation)
                    .map(|(_, condition)| condition),
                incarnation: row.incarnation,
                plan_tier_observed_at_ms: row.plan_tier_observed_at_ms,
                plan_tier_since_ms: row.plan_tier_since_ms,
                credential_type: credentials_core::catalog::credential_type(&row.id).to_string(),
                serves,
                refresh_adapter: row.refresh_adapter.clone(),
                id: row.id,
                categories: row.categories,
                state: row.state.as_str().to_string(),
                record_version: row.record_version,
                operations: row
                    .operations
                    .iter()
                    .map(|operation| operation.as_str().to_string())
                    .collect(),
                account_id: identity.account_id,
                person_id: if claude_identity || login_adapter == Some("openai") {
                    credentials_core::provider_identity::wire_person_id(identity.person_id)
                } else {
                    None
                },
                email: identity.email,
                org_name: identity.org_name,
                org_id: if claude_identity {
                    identity.org_id
                } else {
                    row.org_id
                },
                provider_ids: row.provider_ids,
                plan_tier: row.plan_tier,
                plan_tier_source: row.plan_tier_source,
                charge_basis: None,
                charge_basis_source: None,
                charge_allowance: None,
                token_ends_at_ms: row.token_ends_at_ms,
                auth_method: row.auth_method.map(|method| method.as_str().to_string()),
            }
        })
        .collect();
    credentials.sort_by(|left, right| left.id.as_bytes().cmp(right.id.as_bytes()));
    let view = list_scoped_view(&credentials, &grant_tuples);
    ListScopedResult {
        credentials,
        grants: grant_tuples.len(),
        grant_tuples,
        view,
    }
}

/// The operations a successful `list_scoped` records as first use: each identity-bearing
/// authority that actually covered a returned row.
///
/// Derived from the ROWS, not from the caller's grant set. Deriving it from the grant set
/// recorded one operation per caller, `read` whenever the caller held any read grant, so a
/// principal holding `read` on one credential and `list` on others logged `read` (a row it
/// already had) when it started using `list`, and the vault's own record could not show
/// that the metadata-only grant was in use. A routing module that adopted `list` while
/// keeping one `read` grant hit exactly this, and only the consumer's own logs showed the
/// switch.
///
/// `read` and `list` are the authorities that disclose a row's identity, so those are the
/// ones recorded. A row covered by both counts as `read`, the stronger one, since `list`
/// added nothing there. A sign-only or open-only listing, or an empty one, keeps the
/// historical single `read` value so existing principals do not gain new rows. First use
/// is idempotent per (subject, principal, operation), so this writes at most two rows per
/// principal, ever.
fn list_scoped_first_use_operations(rows: &[ScopedListRow]) -> Vec<GrantOperation> {
    let mut exercised = std::collections::BTreeSet::new();
    for row in rows {
        if row.operations.contains(&GrantOperation::Read) {
            exercised.insert(GrantOperation::Read);
        } else if row.operations.contains(&GrantOperation::List) {
            exercised.insert(GrantOperation::List);
        }
    }
    if exercised.is_empty() {
        exercised.insert(GrantOperation::Read);
    }
    exercised.into_iter().collect()
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// A known expiry meets the caller's demand only when its remaining lifetime is strictly
/// greater than the threshold. An absent expiry is not proof of a short lifetime, so it
/// cannot prove the demand unsatisfiable.
fn meets_min_ttl(record: &credentials_core::record::VaultRecord, min_ttl_ms: i64) -> bool {
    record
        .expires_at_ms
        .map(|expires_at_ms| now_ms().saturating_add(min_ttl_ms) < expires_at_ms)
        .unwrap_or(true)
}

/// How a scoped call uses the credential it names, as far as the transfer-key fence
/// cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferKeyUse {
    /// Operations with no fleet-key or transfer-key exception.
    Ordinary,
    /// `credential.sign`: only Entorhinal may exercise the fleet record key.
    Sign,
    /// `credential.open`: admitted bus-seal recipients have distinct info domains.
    Open,
    /// `credential.public_key`: the read callosum makes to announce the key's public
    /// half.
    PublicKeyAnnounce,
    /// `credential.status`, and the held-key half of `auth.watch_scoped`: callosum's
    /// announce read brackets `public_key` with two status reads and returns the key only
    /// when their `record_version`s agree, and it re-reads only when its watch's held-key
    /// digest moves. Without these two, callosum can never pick up a new or rotated
    /// transfer key while it runs. Neither carries key material.
    AnnounceVersion,
}

/// How a call reached a credential id, for the transfer-key fence.
#[derive(Debug, Clone, Copy)]
enum TransferKeyAccess<'a> {
    /// Through a capability handle.
    Handle,
    /// Through a scoped op, as the resolved principal `kind:id`.
    Scoped {
        kind: &'a str,
        id: &'a str,
        usage: TransferKeyUse,
    },
}

/// THE TRANSFER-KEY FENCE: true when `credential_id` is a vault transfer key
/// (`kem:vault-transfer:*`) and this access may not reach it.
///
/// The transfer key seals and opens the sealed federation payloads (token replies and
/// transfer envelopes), so a caller that could `open` or `seal` with it under its own
/// `info` could read or forge them, and one that
/// could report it failed would latch a non-refreshable `kem:` id `needs_reauth`. The
/// store already refuses every grant on it except callosum's announce `read`, and every
/// handle; this fence is the read surface's half, for a grant or handle that exists
/// anyway (a handle minted before the fence, a category grant over a category the key
/// was later put in). Only callosum's announce passes, as `reserved:callosum`:
/// `credential.public_key`, plus the `credential.status` and watch held-key digest that
/// tell it which version to read (see [`TransferKeyUse::AnnounceVersion`]). Everything
/// else answers the uniform `not_found` or leaves the key out of a list.
fn transfer_key_fenced(credential_id: &str, access: TransferKeyAccess<'_>) -> bool {
    if credentials_core::federation::is_bus_key_id(credential_id) {
        return !matches!(
            access,
            TransferKeyAccess::Scoped {
                kind: "reserved",
                id: "ckbus",
                ..
            }
        );
    }
    // Deposit keys have no announce exception: only the secret deposit receiver uses them.
    if credentials_core::agent_secret::is_deposit_key(credential_id) {
        return true;
    }
    if fleet_key_fenced(credential_id, access) {
        return true;
    }
    if !credentials_core::federation::is_vault_transfer_id(credential_id) {
        return false;
    }
    !matches!(
        access,
        TransferKeyAccess::Scoped {
            kind: "reserved",
            id: "callosum",
            usage: TransferKeyUse::PublicKeyAnnounce | TransferKeyUse::AnnounceVersion,
        }
    )
}

/// Fleet purpose keys expose only their designated routes.
/// Existing handles and category grants must not bypass the purpose restriction.
fn fleet_key_fenced(credential_id: &str, access: TransferKeyAccess<'_>) -> bool {
    let allowed = match access {
        TransferKeyAccess::Scoped {
            kind: "reserved",
            id: "callosum",
            usage,
        } => {
            matches!(
                usage,
                TransferKeyUse::PublicKeyAnnounce | TransferKeyUse::AnnounceVersion
            )
        }
        TransferKeyAccess::Scoped {
            kind: "reserved",
            id: "entorhinal",
            usage,
        } if credential_id.starts_with("signing:fleet-record:") => {
            matches!(
                usage,
                TransferKeyUse::PublicKeyAnnounce | TransferKeyUse::Sign
            )
        }
        TransferKeyAccess::Scoped {
            kind,
            id,
            usage: TransferKeyUse::Open,
        } if credentials_core::federation::is_bus_seal_key_id(credential_id) => {
            credentials_core::federation::bus_seal_info_prefix(kind, id).is_some()
        }
        _ => false,
    };
    credentials_core::federation::is_fleet_key_id(credential_id) && !allowed
}

fn classify_scoped_coverage(coverage: ScopedCoverage) -> Option<ScopedReadRefusal> {
    match coverage {
        ScopedCoverage {
            caller_active_grants: 0,
            ..
        } => Some(ScopedReadRefusal::NoGrant),
        ScopedCoverage { covered: true, .. } => None,
        ScopedCoverage {
            id_exists: false, ..
        } => Some(ScopedReadRefusal::NotFound),
        ScopedCoverage {
            holds_category_selector: true,
            id_category_count: Some(0),
            ..
        } => Some(ScopedReadRefusal::Uncategorized),
        _ => Some(ScopedReadRefusal::NoGrant),
    }
}

/// One address for a key-exercise operation: a bearer handle, or a credential id under a
/// grant. `sign` and `public_key` each have their own params type, so each has its own
/// authorization enum; this is the shape they share, and the `From` impls keep the
/// conversion at the call site rather than widening either params type.
enum KeyAddress<'a> {
    Handle(&'a str),
    Scoped(&'a str),
}

struct ResolvedKeyAddress {
    credential_id: String,
    incarnation: String,
    principal: Option<(&'static str, String)>,
}

struct ScopedAuthorization {
    principal: (&'static str, String),
    settings_read: Option<credentials_core::store::SettingsReadPin>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopedGrantCheck {
    Use,
    UseExisting,
    Inspect,
}

impl<'a> From<SignAuthorization<'a>> for KeyAddress<'a> {
    fn from(value: SignAuthorization<'a>) -> Self {
        match value {
            SignAuthorization::Handle(handle) => KeyAddress::Handle(handle),
            SignAuthorization::Scoped(id) => KeyAddress::Scoped(id),
        }
    }
}

impl<'a> From<PublicKeyAuthorization<'a>> for KeyAddress<'a> {
    fn from(value: PublicKeyAuthorization<'a>) -> Self {
        match value {
            PublicKeyAuthorization::Handle(handle) => KeyAddress::Handle(handle),
            PublicKeyAuthorization::Scoped(id) => KeyAddress::Scoped(id),
        }
    }
}

impl ReadSurface {
    pub(crate) fn engine(&self) -> &RefreshEngine {
        &self.engine
    }

    pub(crate) fn relay_machine_path(&self) -> Option<PathBuf> {
        self.account_tokens.path()
    }

    #[cfg(test)]
    pub(crate) fn set_relay_machine_path_for_test(&mut self, path: PathBuf) {
        self.account_tokens.set_path_for_test(path);
    }

    pub(crate) fn store(&self) -> &Arc<credentials_core::store::EncryptedStore> {
        self.engine.store()
    }

    pub(crate) fn fleet_record_guard(
        &self,
    ) -> Option<&credentials_core::fleet_record_guard::FleetRecordGuard> {
        self.fleet_record_guard.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn set_incarnation_hook(
        &self,
        point: &'static str,
        hook: impl FnOnce() + Send + 'static,
    ) {
        self.incarnation_hooks
            .lock()
            .expect("incarnation hooks")
            .insert(point, Box::new(hook));
    }

    #[cfg(test)]
    fn run_incarnation_hook(&self, point: &'static str) {
        let hook = self
            .incarnation_hooks
            .lock()
            .expect("incarnation hooks")
            .remove(point);
        if let Some(hook) = hook {
            hook();
        }
    }

    pub fn new(engine: Arc<RefreshEngine>, limiter: FetchLimiter) -> Self {
        // Compute the initial snapshot once at construction (boot time, off any
        // probe path) so the very first health.check has real data, not a
        // placeholder. The background refresher keeps it fresh thereafter.
        let initial = Self::compute_health(&engine, None, None);
        let remote = Arc::new(crate::federation::RemoteReader::new(
            Arc::clone(engine.store()),
            Vec::<String>::new(),
        ));
        ReadSurface {
            engine,
            fleet_record_guard: None,
            fleet_carrier: crate::callosum_fleet::Carrier::default(),
            recovery_transfer_peers: Arc::default(),
            approver_key: crate::approver_key::Keeper::default(),
            #[cfg(test)]
            fonsos: OnceLock::new(),
            account_tokens: account_token::AccountTokens::new(),
            relay_keys: crate::relay_own::RelayKeys::default(),
            policy_tokens: Arc::default(),
            watches: crate::watch_scoped::WatchHub::default(),
            started: Instant::now(),
            usage: Arc::new(crate::usage_forwarder::UsageForwarder::default()),
            remote,
            limiter: Mutex::new(limiter),
            open_refusals: std::sync::Mutex::new(HashMap::new()),
            live_routes: OnceLock::new(),
            health: std::sync::Mutex::new(initial),
            recovery_health_details: Default::default(),
            recovery_data_dir: None,
            fleet_recovery: OnceLock::new(),
            earlier_recovery_key: Default::default(),
            last_refresh: std::sync::Mutex::new(Instant::now()),
            #[cfg(test)]
            scoped_grant_lookup_error_for_test: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            scoped_snapshot_unavailable_for_test: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            deposit_cookie_diagnostic_fault: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            deposit_cookie_first_use_fault: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            sign_audit_write_fault: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            seal_audit_write_fault: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            seal_before_audit_hook: std::sync::Mutex::new(None),
            #[cfg(test)]
            seal_ephemeral_ikm_for_test: std::sync::Mutex::new(None),
            #[cfg(test)]
            incarnation_hooks: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn with_fleet_record_machine(mut self, machine: Option<&str>) -> Self {
        self.fleet_record_guard = machine
            .and_then(|id| subc_protocol::MachineId::parse(id).ok())
            .map(|id| credentials_core::fleet_record_guard::FleetRecordGuard::new(id.into()));
        self
    }

    /// Validate remote replies against these refresh adapter names: the ones this
    /// daemon registers. A home reply naming any other adapter is refused.
    pub fn with_refresh_adapter_names(mut self, names: impl IntoIterator<Item = String>) -> Self {
        self.remote = Arc::new(crate::federation::RemoteReader::new(
            Arc::clone(self.engine.store()),
            names,
        ));
        self
    }

    pub(crate) fn with_recovery_health_details(
        mut self,
        error: Option<RecoveryHealError>,
        no_key: bool,
    ) -> Self {
        self.recovery_health_details = std::sync::Mutex::new((error, no_key));
        self
    }

    pub(crate) fn update_recovery_health_details(
        &self,
        no_key: bool,
        heal_error: Option<RecoveryHealError>,
        succeeded: bool,
    ) {
        let mut details = self
            .recovery_health_details
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if heal_error.is_some() || succeeded {
            details.0 = heal_error;
        }
        details.1 = no_key;
    }

    /// Sample after startup has settled the lock row and file, before serving a probe.
    pub(crate) fn with_recovery_lock_health(mut self, data_dir: &Path) -> Self {
        let recovery_lock = self
            .store()
            .recovery_lock_health(data_dir)
            .unwrap_or_default();
        self.health
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .recovery_lock = recovery_lock;
        self.recovery_data_dir = Some(data_dir.to_owned());
        self
    }

    /// Look again whether an earlier recovery key counts, at the start and after a change.
    pub(crate) fn note_earlier_recovery_key(&self, data_dir: &std::path::Path) {
        let detail = credentials_core::recovery::earlier_key_health_detail(data_dir);
        *self
            .earlier_recovery_key
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = detail;
    }

    pub(crate) fn set_fleet_recovery(
        &self,
        fleet: Arc<crate::federation::hub_recovery_key::FleetRecovery>,
    ) {
        let _ = self.fleet_recovery.set(fleet);
    }

    pub(crate) fn recovery_health_details(
        &self,
    ) -> impl Iterator<Item = (Cause, Cow<'static, str>)> {
        let lock = self
            .health
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .recovery_lock;
        let (heal_error, no_key) = *self
            .recovery_health_details
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let (fleet_id, conflict) = self
            .fleet_recovery
            .get()
            .map(|fleet| fleet.status())
            .unwrap_or_default();
        let different_key = !conflict && fleet_id.as_ref().is_some_and(|fleet_id| {
            matches!(self.store().confirmed_recovery_key_state(),
                Ok(credentials_core::recovery::ConfirmedRecoveryKeyState::Readable(id)) if &id != fleet_id)
        });
        let no_key = (no_key && !lock.lock_file_opens).then(|| match fleet_id {
            Some(id) => (
                code!("recovery_key_elsewhere"),
                Cow::Owned(credentials_core::recovery::use_fleet_key(&id)),
            ),
            None => (
                code!("recovery_key_absent"),
                Cow::Borrowed(crate::recovery_create_route::NO_KEY_DETAIL),
            ),
        });
        let earlier = self
            .earlier_recovery_key
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let others = [
            heal_error.map(|error| {
                let code = match error {
                    RecoveryHealError::UnopenablePending => code!("recovery_change_unfinished"),
                    RecoveryHealError::UnopenableConfirmed => code!("recovery_key_unreadable"),
                    RecoveryHealError::Io => code!("recovery_write_failed"),
                };
                (code, Cow::Borrowed(error.health_detail()))
            }),
            no_key,
            earlier.map(|text| (code!("earlier_recovery_key"), Cow::Owned(text))),
            different_key.then_some((
                code!("recovery_key_differs_from_fleet"),
                Cow::Borrowed(
                    "your other computers keep a different recovery key: see ck auth status",
                ),
            )),
        ];
        let others = others.into_iter().flatten();
        recovery_lock_finding(lock)
            .into_iter()
            .chain(others.map(|(code, text)| (fact(code), text)))
    }

    /// The remote reader, so the daemon can attach its outbound client at startup.
    pub fn remote(&self) -> &Arc<crate::federation::RemoteReader> {
        &self.remote
    }

    /// The bus principal is recorded on the event, never used to authorize: a proposal is
    /// anonymous by design, and the operator's approval is what admits it.
    pub fn enroll_propose(
        &self,
        principal: Option<&Principal>,
        params: &EnrollProposeParams,
    ) -> Result<EnrollmentProposal, EnrollmentError> {
        self.engine
            .store()
            .propose_enrollment_with_requested_grants_by(
                Self::observed_principal(principal),
                &params.proposed_name,
                &params.request_secret_hash,
                params.display_name.as_deref(),
                params.requested_grants.as_deref(),
            )
    }

    pub fn enroll_poll(
        &self,
        principal: Option<&Principal>,
        params: &EnrollPollParams,
    ) -> Result<EnrollmentPoll, EnrollmentError> {
        self.engine.store().poll_enrollment_by(
            Self::observed_principal(principal),
            &params.request_id,
            &params.request_secret,
        )
    }

    pub fn enroll_rotate(
        &self,
        params: &EnrollRotateParams,
    ) -> Result<EnrollmentRotation, EnrollmentError> {
        self.engine
            .store()
            .rotate_enrollment(&params.token, params.expected_token_generation)
    }

    /// Sign exact bytes with a signing-key credential. THE KEY NEVER LEAVES THIS
    /// PROCESS.
    ///
    /// A handle retains the operator-driven signing ceremony. A principal-scoped
    /// credential id instead requires an operation-specific sign grant; a read grant
    /// never reaches this path as signing authority.
    ///
    /// FENCED ON KIND. Only `CredentialKind::SigningKey` records are signable;
    /// everything else refuses `KindNotSignable`. Without that fence a grant or handle
    /// for any stored secret could produce signatures under it.
    ///
    /// Deliberately does NOT force-refresh: a signing key is static material with no
    /// refresh adapter, so a get here reads what is stored and nothing is minted.
    pub async fn sign(
        &self,
        connection_id: u64,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &SignParams,
    ) -> Result<SignResult, SignError> {
        let principal = caller.as_ref();
        let authorization = params.authorization().ok_or(ReadError::NotFound)?;
        let resolved = self
            .resolve_key_address(
                connection_id,
                caller,
                params.enrollment_token.as_deref(),
                authorization.into(),
                GrantOperation::Sign,
                TransferKeyUse::Sign,
            )
            .await?;

        let credential_id = resolved.credential_id;

        let snapshot = match self
            .engine
            .store()
            .get_snapshot(&credential_id, &resolved.incarnation)
        {
            Ok(r) => r,
            Err(StoreOpError::NotFound) if params.credential_id.is_some() => {
                self.record_scoped_refusal(principal, &credential_id, ScopedReadRefusal::NotFound);
                return Err(ReadError::NotFound.into());
            }
            Err(e) => return Err(map_store_error(&e).into()),
        };
        let record = snapshot.record;

        // The fence is checked before the payload is decoded, so a non-signing
        // credential refuses identically whatever bytes were presented.
        if record.kind != credentials_core::record::CredentialKind::SigningKey {
            return Err(ReadError::KindNotSignable.into());
        }

        let payload = base64::engine::general_purpose::STANDARD
            .decode(params.payload_b64.as_bytes())
            .map_err(|_| ReadError::MalformedEncoding)?;
        // Only the vault's hub publisher may sign in this domain.
        if credential_id.starts_with("signing:fleet-record:")
            && payload.starts_with(b"ck-vault-hub/")
        {
            return Err(ReadError::ReservedPayloadPrefix.into());
        }
        credentials_core::signing::validate_signing_input(&credential_id, &payload)
            .map_err(|_| SignError::InvalidParams)?;
        if credential_id.starts_with("signing:fleet-record:")
            && !ENTORHINAL_FLEET_SIGNING_PREFIXES
                .iter()
                .any(|prefix| payload.starts_with(prefix))
        {
            return Err(ReadError::ReservedPayloadPrefix.into());
        }
        let pem = std::str::from_utf8(record.payload.expose()).map_err(|_| ReadError::Corrupt)?;
        let prepared = match credentials_core::signing::prepare_ed25519(pem, &payload) {
            Ok(prepared) => prepared,
            Err(credentials_core::signing::SignError::TooLarge { .. }) => {
                return Err(ReadError::SignPayloadTooLarge.into());
            }
            // An unusable key is OUR bytes failing, not the caller's request: the
            // record holds something that is not a signing key despite being typed as
            // one, which is the same class as a record that will not decrypt.
            Err(credentials_core::signing::SignError::UnusableKey(_)) => {
                return Err(ReadError::Corrupt.into())
            }
        };
        if record.audit_each_signature {
            #[cfg(test)]
            self.run_incarnation_hook("sign_audit");
            // Keep the identity that authorized a scoped request, not its ambient
            // transport principal. Anonymous handle holders retain channel attribution.
            let actor = resolved
                .principal
                .clone()
                .or_else(|| Self::reserved_scoped_principal(principal))
                .map(|(kind, id)| format!("{kind}:{id}"))
                .unwrap_or_else(|| format!("conn-{}", connection_id as u16));
            let write_audit = || {
                #[cfg(test)]
                if self
                    .sign_audit_write_fault
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    return Err(StoreOpError::Store("test sign audit write failure".into()));
                }
                self.engine.store().append_signature_audit(
                    &credential_id,
                    (record.record_version, &snapshot.incarnation),
                    &payload,
                    &actor,
                )
            };
            // A signature without its required history defeats compromise forensics.
            // All fallible key/payload validation happened before this write. The
            // store checks its writer fence and the key version in the append transaction.
            write_audit().map_err(|e| match e {
                StoreOpError::NotFound => ReadError::NotFound,
                _ => ReadError::StoreError,
            })?;
        }
        let sig = prepared.sign();
        if let Some((kind, id)) = resolved.principal {
            let _ = self.engine.store().record_scoped_first_use(
                &credential_id,
                kind,
                Some(&id),
                GrantOperation::Sign,
            );
        }
        Ok(SignResult {
            signature_b64: sig.signature_b64,
            key_id: sig.key_id,
        })
    }

    #[cfg(test)]
    pub(crate) fn force_sign_audit_write_fault_for_test(&self) {
        self.sign_audit_write_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Open one base-mode HPKE message. Count only refused scoped resolutions, so a
    /// long-lived authorized consumer can open arbitrarily many messages.
    pub async fn open(
        &self,
        connection_id: u64,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &OpenParams,
    ) -> Result<OpenResult, ReadError> {
        // The transport frame cap is larger than this bound. Check the sum before
        // allocating decoded buffers, then check the actual decoded byte count.
        const ENC_BOUND: usize = credentials_core::signing::MAX_SIGN_PAYLOAD.div_ceil(3) * 4 + 12;
        let fields = [
            &params.enc_b64,
            &params.ciphertext_b64,
            &params.info_b64,
            &params.aad_b64,
        ];
        if fields.iter().map(|field| field.len()).sum::<usize>() > ENC_BOUND {
            return Err(ReadError::SignPayloadTooLarge);
        }
        let decoded = fields.map(|field| {
            base64::engine::general_purpose::STANDARD
                .decode(field.as_bytes())
                .map_err(|_| ReadError::MalformedEncoding)
        });
        let [enc, ciphertext, info, aad] = decoded;
        let (enc, ciphertext, info, aad) = (enc?, ciphertext?, info?, aad?);
        if [enc.len(), ciphertext.len(), info.len(), aad.len()]
            .iter()
            .sum::<usize>()
            > credentials_core::signing::MAX_SIGN_PAYLOAD
        {
            return Err(ReadError::SignPayloadTooLarge);
        }
        // Hold only this connection's lock through resolution and counting, so
        // pipelined probes cannot all pass the threshold before a refusal is recorded.
        let entry = self.open_refusal_entry(connection_id);
        let mut counter = entry.lock().await;
        if open_refusal_limited(&mut counter) {
            return Err(ReadError::OpenRateLimited);
        }
        // Let concurrent test probes reach the gap that a split check/count would expose.
        #[cfg(test)]
        tokio::task::yield_now().await;
        let resolved = match self
            .resolve_key_address(
                connection_id,
                caller,
                params.enrollment_token.as_deref(),
                KeyAddress::Scoped(&params.credential_id),
                GrantOperation::Open,
                TransferKeyUse::Open,
            )
            .await
        {
            Ok(resolved) => resolved,
            Err(ReadError::NotFound) => {
                self.count_open_refusal(&mut counter, connection_id);
                return Err(ReadError::NotFound);
            }
            Err(error) => return Err(error),
        };
        drop(counter);
        #[cfg(test)]
        self.run_incarnation_hook("admitted");
        let credential_id = resolved.credential_id;
        let record = self
            .engine
            .store()
            .get_snapshot(&credential_id, &resolved.incarnation)
            .map_err(|error| map_store_error(&error))?
            .record;
        if record.kind == credentials_core::record::CredentialKind::TokenKey {
            return Err(ReadError::KindNotSignable);
        }
        if record.kind != credentials_core::record::CredentialKind::KemKey {
            return Err(ReadError::KindNotOpenable);
        }
        if credentials_core::federation::is_bus_seal_key_id(&credential_id) {
            let Some(prefix) = resolved.principal.as_ref().and_then(|(kind, id)| {
                credentials_core::federation::bus_seal_info_prefix(kind, id)
            }) else {
                return Err(ReadError::NotFound);
            };
            if !matches!(info.strip_prefix(prefix), Some(suffix) if !suffix.is_empty()) {
                return Err(ReadError::BusSealInfoDomain);
            }
        }
        let diagnostic_id: String = credential_id.chars().take(128).collect();
        let parsed = std::str::from_utf8(record.payload.expose())
            .map_err(|_| "invalid UTF-8 container".to_string())
            .and_then(credentials_core::kem::public_half);
        let (_, key_id) = parsed.map_err(|_| {
            // Parser errors may contain stored payload text, so diagnostics use
            // only fixed text and the bounded, escaped credential id.
            eprintln!("kem credential {diagnostic_id:?} unusable: invalid key container");
            ReadError::OpenFailed
        })?;
        let pem =
            std::str::from_utf8(record.payload.expose()).map_err(|_| ReadError::OpenFailed)?;
        let plaintext = credentials_core::secret::Secret::new(
            credentials_core::kem::open_base(pem, &enc, &ciphertext, &info, &aad)
                .map_err(|_| ReadError::OpenFailed)?,
        );
        Ok(OpenResult {
            plaintext_b64: credentials_core::secret::Secret::new(
                base64::engine::general_purpose::STANDARD.encode(plaintext.expose()),
            ),
            key_id,
        })
    }

    /// Seal one message in RFC 9180 Auth mode with a vault-held KEM key as the sender's
    /// static key, for a recipient public key the caller names. THE PRIVATE KEY NEVER
    /// LEAVES THIS PROCESS, and only AEAD output comes back: no raw Diffie-Hellman value
    /// or derived secret, which for a caller-chosen public key would be a key-agreement
    /// oracle.
    ///
    /// Order, each step only after the previous passes: decode and size the request,
    /// check the recipient key length (both before anything is authorized or read, so
    /// a malformed request costs no key access); the refusal-rate gate `open` also uses;
    /// the exact `seal` grant; the record and its kind; the seal; one audit row; reply.
    ///
    /// An unknown id, no grant, a revoked grant, a grant for another operation, a
    /// record that is not a KEM key, and a store fault while reading the record all
    /// answer `not_found`. A store fault during grant lookup instead answers
    /// `store_error` regardless of the requested key or its coverage. Both refusals
    /// count toward the shared threshold.
    ///
    /// AUDITED ON EVERY CALL, before the ciphertext is returned, because whoever opens
    /// the message attributes it to this key. If the row cannot be written, or the key
    /// record changed between the read and the audit, the ciphertext is dropped and the
    /// call answers `store_error`. Removal, including recreation under the same id,
    /// instead refuses as an unknown key.
    ///
    /// With `phone`, the seal also takes in the secret that this vault shares with that
    /// phone (HPKE mode AuthPSK). What needs no key is checked before everything else, and
    /// the secret after the key and its kind. An authorized caller that names a secret the
    /// vault can't derive gets `push_secret_unknown`.
    pub async fn seal(
        &self,
        connection_id: u64,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &SealParams,
    ) -> Result<SealResult, SealRefusal> {
        let phone = params.named_phone()?;
        let principal = caller.as_ref();
        use credentials_core::kem::{
            MAX_SEAL_AAD, MAX_SEAL_INFO, MAX_SEAL_PLAINTEXT, X25519_PUBLIC_KEY_LEN,
        };
        // Bound the encoded text before decoding, so an oversized field is refused
        // without allocating its decoded copy. Strict padded base64 encodes n bytes in
        // exactly 4 * ceil(n / 3) characters, so these bounds admit every field at its
        // cap and nothing a decode could turn into an over-cap value is lost: the
        // decoded lengths are checked again below.
        let encoded = |cap: usize| cap.div_ceil(3) * 4;
        if params.plaintext_b64.len() > encoded(MAX_SEAL_PLAINTEXT)
            || params.info_b64.len() > encoded(MAX_SEAL_INFO)
            || params.aad_b64.len() > encoded(MAX_SEAL_AAD)
        {
            return Err(ReadError::SealInputTooLarge.into());
        }
        if params.recipient_public_key_b64.len() > encoded(X25519_PUBLIC_KEY_LEN) {
            return Err(ReadError::InvalidRecipientKey.into());
        }
        let decode = |field: &String| {
            base64::engine::general_purpose::STANDARD
                .decode(field.as_bytes())
                .map_err(|_| ReadError::MalformedEncoding)
        };
        let recipient = decode(&params.recipient_public_key_b64)?;
        let info = decode(&params.info_b64)?;
        let aad = decode(&params.aad_b64)?;
        let plaintext = credentials_core::secret::Secret::new(decode(&params.plaintext_b64)?);
        credentials_core::kem::check_seal_inputs(&recipient, plaintext.expose(), &info, &aad)
            .map_err(map_seal_error)?;
        if phone.is_some() {
            if plaintext.expose().len() > push_key::MAX_ALERT_TEXT {
                return Err(ReadError::SealInputTooLarge.into());
            }
            if aad.len() != 9 || aad[0] != push_key::AUTH_PSK_VERSION {
                return Err(SealRefusal::InvalidParams(ALERT_AAD_RULE));
            }
        }

        // The same per-connection counter `open` uses, held through resolution so
        // pipelined probes cannot all pass the gate before any refusal is counted.
        let entry = self.open_refusal_entry(connection_id);
        let mut counter = entry.lock().await;
        if open_refusal_limited(&mut counter) {
            return Err(ReadError::SealRateLimited.into());
        }
        let refuse = |counter: &mut Option<(Instant, usize)>| {
            self.count_open_refusal(counter, connection_id);
            ReadError::NotFound
        };
        let incarnation = self
            .engine
            .store()
            .consumer_credential_incarnation(&params.credential_id);
        let resolved_principal = match self.authorize_scoped_as(
            caller,
            params.enrollment_token.as_deref(),
            &params.credential_id,
            GrantOperation::Seal,
            ScopedGrantCheck::Use,
        ) {
            Ok(resolved) => resolved,
            Err(ReadError::GrantRevocationsPending) => {
                return Err(ReadError::GrantRevocationsPending.into())
            }
            Err(code) => {
                self.count_open_refusal(&mut counter, connection_id);
                return Err(code.into());
            }
        };
        let credential_id = params.credential_id.as_str();
        let snapshot = match incarnation.and_then(|incarnation| {
            self.engine
                .store()
                .get_snapshot(credential_id, &incarnation)
        }) {
            Ok(record) => record,
            Err(error) => {
                let refusal = match error {
                    StoreOpError::NotFound => ScopedReadRefusal::NotFound,
                    _ => ScopedReadRefusal::StoreError,
                };
                self.record_scoped_refusal(principal, credential_id, refusal);
                return Err(refuse(&mut counter).into());
            }
        };
        let record = snapshot.record;
        if record.kind == credentials_core::record::CredentialKind::TokenKey {
            return Err(ReadError::KindNotSignable.into());
        }
        // Only a vault-held KEM key can seal. A seal grant on any other kind answers
        // exactly like no grant at all.
        if record.kind != credentials_core::record::CredentialKind::KemKey {
            self.record_scoped_refusal(principal, credential_id, ScopedReadRefusal::WrongKind);
            return Err(refuse(&mut counter).into());
        }
        drop(counter);

        // A record typed as a KEM key whose bytes are not one is vault damage, reported
        // as `corrupt` exactly as `sign` reports an unusable signing key.
        let pem = std::str::from_utf8(record.payload.expose()).map_err(|_| ReadError::Corrupt)?;
        let (_, key_id) =
            credentials_core::kem::public_half(pem).map_err(|_| ReadError::Corrupt)?;
        let secret = match (&phone, &record.push_root) {
            (None, _) => None,
            (Some(phone), root) => {
                if push_key::alert_aad(&key_id)
                    .as_ref()
                    .map(|own| own.as_slice())
                    != Some(&aad)
                {
                    return Err(SealRefusal::InvalidParams(ALERT_AAD_RULE));
                }
                let secret = root
                    .as_ref()
                    .and_then(|root| push_key::derive_phone_secret(root, &phone.fingerprint))
                    .filter(|secret| secret.psk_id == phone.psk_id);
                if secret.is_none() {
                    crate::push_keys::log_unknown_secret(phone.fingerprint);
                    return Err(ReadError::PushSecretUnknown.into());
                }
                secret
            }
        };
        let sealed = match &secret {
            Some(secret) => push_key::seal_for_phone(pem, &recipient, secret, plaintext.expose()),
            None => self.seal_auth(pem, &recipient, plaintext.expose(), &info, &aad),
        };
        let (enc, ciphertext) = sealed.map_err(map_seal_error)?;

        #[cfg(test)]
        if let Some(hook) = self
            .seal_before_audit_hook
            .lock()
            .expect("seal hook lock")
            .take()
        {
            hook();
        }
        let (kind, id) = resolved_principal.principal;
        let actor = format!("{kind}:{id}");
        let write_audit = || {
            #[cfg(test)]
            if self
                .seal_audit_write_fault
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(StoreOpError::Store("test seal audit write failure".into()));
            }
            self.engine.store().append_seal_audit(
                credential_id,
                (record.record_version, &snapshot.incarnation),
                plaintext.expose(),
                &actor,
            )
        };
        // No row, no ciphertext. The append re-checks the writer fence and that the key
        // generation sealed with is still the stored one, in the same transaction.
        write_audit().map_err(|e| match e {
            StoreOpError::NotFound => ReadError::NotFound,
            _ => ReadError::StoreError,
        })?;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        Ok(SealResult {
            enc_b64: encode(&enc),
            ciphertext_b64: encode(&ciphertext),
            key_id,
        })
    }

    fn seal_auth(
        &self,
        pem: &str,
        recipient: &[u8],
        plaintext: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), credentials_core::kem::SealError> {
        #[cfg(test)]
        if let Some(ikm) = *self
            .seal_ephemeral_ikm_for_test
            .lock()
            .expect("seal ephemeral lock")
        {
            return credentials_core::kem::seal_auth_with_ephemeral_ikm(
                pem, recipient, plaintext, info, aad, ikm,
            );
        }
        credentials_core::kem::seal_auth(pem, recipient, plaintext, info, aad)
    }

    #[cfg(test)]
    pub(crate) fn force_seal_audit_write_fault_for_test(&self) {
        self.seal_audit_write_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn fix_seal_ephemeral_for_test(&self, ikm: [u8; 32]) {
        *self
            .seal_ephemeral_ikm_for_test
            .lock()
            .expect("seal ephemeral lock") = Some(ikm);
    }

    #[cfg(test)]
    pub(crate) fn run_before_next_seal_audit_for_test(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.seal_before_audit_hook.lock().expect("seal hook lock") = Some(hook);
    }

    /// Return the public half of a signing-key record without ever serving its private
    /// payload.
    ///
    /// A handle retains the existing limiter placement. A credential id instead uses a
    /// route-bound principal's read grant: publishing a verifier key must not require the
    /// authority to create signatures. Both forms retain the signing-key kind fence, and
    /// credential-id refusals leave trimmable operator diagnostics without changing their
    /// wire bodies or appending to the untrimmable audit chain.
    pub async fn public_key(
        &self,
        connection_id: u64,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &PublicKeyParams,
    ) -> Result<PublicKeyResult, ReadError> {
        let principal = caller.as_ref();
        let authorization = params.authorization().ok_or(ReadError::NotFound)?;
        let resolved = self
            .resolve_key_address(
                connection_id,
                caller,
                params.enrollment_token.as_deref(),
                authorization.into(),
                GrantOperation::Read,
                TransferKeyUse::PublicKeyAnnounce,
            )
            .await?;

        let credential_id = resolved.credential_id;

        #[cfg(test)]
        self.run_incarnation_hook("admitted");
        let record = match self
            .engine
            .store()
            .get_snapshot(&credential_id, &resolved.incarnation)
        {
            Ok(snapshot) => snapshot.record,
            Err(StoreOpError::NotFound) if params.credential_id.is_some() => {
                self.record_scoped_refusal(principal, &credential_id, ScopedReadRefusal::NotFound);
                return Err(ReadError::NotFound);
            }
            Err(e) if params.credential_id.is_some() => {
                self.record_scoped_refusal(
                    principal,
                    &credential_id,
                    ScopedReadRefusal::StoreError,
                );
                return Err(map_store_error(&e));
            }
            Err(e) => return Err(map_store_error(&e)),
        };

        // Check the kind before parsing bytes so non-signing records receive the
        // same permanent refusal regardless of the secret they carry.
        if !matches!(
            record.kind,
            credentials_core::record::CredentialKind::SigningKey
                | credentials_core::record::CredentialKind::KemKey
        ) {
            if params.credential_id.is_some() {
                self.record_scoped_refusal(principal, &credential_id, ScopedReadRefusal::WrongKind);
            }
            return Err(ReadError::KindNotSignable);
        }

        let pem = std::str::from_utf8(record.payload.expose()).map_err(|_| ReadError::Corrupt)?;
        if record.kind == credentials_core::record::CredentialKind::KemKey {
            let (public, key_id) =
                credentials_core::kem::public_half(pem).map_err(|_| ReadError::Corrupt)?;
            return Ok(PublicKeyResult {
                public_key_hex: public.iter().map(|byte| format!("{byte:02x}")).collect(),
                key_id,
                algorithm: "x25519",
            });
        }
        let public = credentials_core::signing::public_key_ed25519(pem).map_err(|_| {
            // A record typed as a signing key but holding unusable bytes is vault
            // corruption, not a caller request error, just as it is for `sign`.
            ReadError::Corrupt
        })?;
        Ok(PublicKeyResult {
            public_key_hex: public.public_key_hex,
            key_id: public.key_id,
            algorithm: "ed25519",
        })
    }

    /// Serve a single `get`. Resolves the handle, runs the limiter (raising a
    /// durable alarm on a first anomaly), then refreshes-if-stale and returns the
    /// payload. All failures are fail-closed non-secret codes.
    pub async fn get(&self, connection_id: u64, params: &GetParams) -> GetOutcome {
        // The limiter runs on EVERY probe, keyed by the handle, BEFORE resolution —
        // so an enumeration sweep of UNKNOWN handles (the probe itself is the attack
        // signal) trips the anomaly detector too, not only sweeps of resolvable
        // credentials. A resolved-only check would miss enumeration entirely.
        self.check_limiter(connection_id, &params.handle).await;

        let (credential_id, incarnation) = match self
            .engine
            .store()
            .resolve_handle_with_incarnation(&params.handle)
        {
            // Managed keys do not honor a bearer handle left by an older vault.
            Ok((id, _)) if transfer_key_fenced(&id, TransferKeyAccess::Handle)
                || credentials_core::store::is_relay_own_id(&id) => {
                return err(ReadError::NotFound)
            }
            Ok(resolved) => resolved,
            // Unknown or revoked handle → uniform not_found.
            Err(StoreOpError::NotFound) => return err(ReadError::NotFound),
            Err(e) => return err(map_store_error(&e)),
        };
        #[cfg(test)]
        self.run_incarnation_hook("admitted");

        if let Some(outcome) = self
            .read_token_key_handle(connection_id, params, &credential_id, &incarnation)
            .await
        {
            return outcome;
        }
        match self
            .engine
            .get_in_incarnation(
                &credential_id,
                &incarnation,
                params.min_ttl_ms,
                params.force_refresh,
            )
            .await
        {
            Ok(refreshed) => {
                crate::plan_warnings::report(refreshed.unmapped_plan.as_ref());
                // Only an exchange, including one shared with another reader, can
                // prove a fresh token fails this caller's demand.
                if refreshed.refreshed_for_min_ttl
                    && params
                        .min_ttl_ms
                        .is_some_and(|min_ttl_ms| !meets_min_ttl(&refreshed.record, min_ttl_ms))
                {
                    return err(ReadError::TtlUnsatisfiable);
                }
                let record = refreshed.record;
                if !record.kind.payload_gettable() {
                    // The handle resolved, but it does not authorize exposing key material
                    // that the vault exercises itself.
                    return err(ReadError::KindNotGettable);
                }
                if record.payload.expose().is_empty() {
                    #[cfg(test)]
                    self.run_incarnation_hook("quarantine");
                    // A successful zero-byte credential is a corrupt producer state, not
                    // an authentication token. Quarantine only the version we inspected:
                    // a concurrent refresh/login may already have repaired the record.
                    match self.engine.store().quarantine_in_incarnation(
                        &credential_id,
                        record.record_version,
                        &refreshed.incarnation,
                    ) {
                        Ok(true) => return err(ReadError::Corrupt),
                        // The record changed under us. Do not poison the fresh version or
                        // misclassify it as corrupt; a retry will read the replacement.
                        Ok(false) => return err(ReadError::RefreshFailed),
                        Err(e) => return err(map_store_error(&e)),
                    }
                }

                // For an antigravity credential, surface the non-secret Code-Assist
                // project id (split from the packed refresh token) so the consumer can
                // freeze it into its render config. Never exposes the refresh token.
                let is_antigravity = record.refresh_adapter.as_deref()
                    == Some(credentials_core::refresh_adapters::antigravity::ADAPTER_NAME);
                let project_id = if is_antigravity {
                    record.oauth.as_ref().and_then(|o| {
                        credentials_core::refresh_adapters::antigravity::effective_project_id(
                            o.refresh_token.expose(),
                        )
                    })
                } else {
                    None
                };
                // The non-secret provider account identity the served token executes
                // under, parsed live from the served access token via the per-provider
                // claim table (keyed by the record's stored refresh adapter). Absent for
                // a static api-key record (no adapter) or a provider with no account
                // claim. This is the binding key an account-scoped router joins on.
                // Live claim parse first (self-correcting across refreshes for JWT
                // providers), stored login-time identity as the fallback for opaque-token
                // providers (Anthropic). QTA invariant: email never ships without
                // account_id — both come from the same stored identity when the live
                // parse has nothing.
                let account_id = match (&record.refresh_adapter, &record.oauth) {
                    (Some(adapter), Some(o)) => {
                        credentials_core::oauth_login::account_id_for_adapter(
                            adapter,
                            o.access_token.expose(),
                        )
                    }
                    _ => None,
                }
                .or_else(|| record.identity.account_id.clone());
                let claude_identity =
                    record.is_claude_login() && record.identity.has_claude_org_identity();
                let person_id = credentials_core::provider_identity::wire_person_id(
                    credentials_core::provider_identity::person_id_for_record(
                        &credential_id,
                        &record,
                    ),
                );
                GetOutcome::Ok(GetResult {
                    payload: record.payload.into_inner().to_vec(),
                    expires_at_ms: record.expires_at_ms,
                    record_version: record.record_version,
                    credential_id: Some(credential_id),
                    project_id,
                    account_id,
                    person_id,
                    org_id: if claude_identity {
                        record.identity.org_id
                    } else {
                        None
                    },
                    email: record.identity.email.clone(),
                    org_name: record.identity.org_name.clone(),
                    scoped_descriptor: None,
                })
            }
            Err(e) => err(map_engine_error(&e)),
        }
    }

    #[cfg(test)]
    pub(crate) fn force_deposit_cookie_diagnostic_fault_for_test(&self) {
        self.deposit_cookie_diagnostic_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn force_deposit_cookie_first_use_fault_for_test(&self) {
        self.deposit_cookie_first_use_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn deposit_cookie_refusal(
        &self,
        principal: Option<&Principal>,
        subject: &str,
        error: DepositCookieError,
    ) -> DepositCookieError {
        let reason = match error {
            DepositCookieError::InvalidId => "deposit_cookie_invalid_id",
            DepositCookieError::InvalidPayload => "deposit_cookie_invalid_payload",
            DepositCookieError::NotPermitted => "deposit_cookie_not_permitted",
            DepositCookieError::StoreError => "deposit_cookie_store_error",
            DepositCookieError::GrantRevocationsPending => return error,
            DepositCookieError::NotFound => {
                unreachable!("authorization records its own diagnostic")
            }
        };
        let write = || {
            #[cfg(test)]
            if self
                .deposit_cookie_diagnostic_fault
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(StoreOpError::Store("test cookie diagnostic failure".into()));
            }
            self.engine.store().record_auth_event(
                subject,
                credentials_core::store::AuthObservation {
                    kind: AuthEventKind::ScopedReadRefusal.as_str(),
                    provider_status: None,
                    detail: Some(reason),
                    reporter_source: None,
                    principal: Self::observed_principal(principal)
                        .or(Some(AuthEventPrincipal::Unverified)),
                },
                None,
            )
        };
        let _ = write();
        error
    }

    pub fn deposit_cookie(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &DepositCookieParams,
    ) -> Result<DepositCookieResult, DepositCookieError> {
        let principal = caller.as_ref();
        use credentials_core::deposit_cookie::{valid_deposit_cookie_id, DepositCookieOutcome};
        if !valid_deposit_cookie_id(&params.id) {
            return Err(self.deposit_cookie_refusal(
                principal,
                "credential.deposit_cookie",
                DepositCookieError::InvalidId,
            ));
        }
        if !valid_deposit_cookie_payload(params) {
            return Err(self.deposit_cookie_refusal(
                principal,
                "credential.deposit_cookie",
                DepositCookieError::InvalidPayload,
            ));
        }
        let (kind, id) = self
            .authorize_scoped_as(
                caller,
                None,
                &params.id,
                GrantOperation::Deposit,
                ScopedGrantCheck::Use,
            )
            .map_err(|code| match code {
                ReadError::StoreError => DepositCookieError::StoreError,
                ReadError::GrantRevocationsPending => DepositCookieError::GrantRevocationsPending,
                _ => DepositCookieError::NotFound,
            })?
            .principal;
        let result = self
            .engine
            .store()
            .deposit_cookie(
                &params.id,
                &params.cookie,
                &params.consent_ref,
                params.email.as_deref(),
                &format!("{kind}:{id}"),
            )
            .map_err(|error| {
                self.deposit_cookie_refusal(
                    principal,
                    &params.id,
                    match error {
                        StoreOpError::DepositCookieNotPermitted => DepositCookieError::NotPermitted,
                        _ => DepositCookieError::StoreError,
                    },
                )
            })?;
        // First-use diagnostics cannot turn a committed write into a refusal.
        let write_first_use = || {
            #[cfg(test)]
            if self
                .deposit_cookie_first_use_fault
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(StoreOpError::Store("test cookie first-use failure".into()));
            }
            self.engine.store().record_scoped_first_use(
                &params.id,
                kind,
                Some(&id),
                GrantOperation::Deposit,
            )
        };
        let _ = write_first_use();
        let (outcome, record_version) = match result {
            DepositCookieOutcome::Created { record_version } => ("created", record_version),
            DepositCookieOutcome::Replaced { record_version } => ("replaced", record_version),
        };
        Ok(DepositCookieResult {
            id: params.id.clone(),
            outcome,
            record_version,
        })
    }

    /// Test-only: make the next scoped grant lookup take its store-error refusal arm.
    #[cfg(test)]
    pub(crate) fn force_scoped_grant_lookup_error_for_test(&self) {
        self.scoped_grant_lookup_error_for_test
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn scoped_principal_identity(principal: Option<&Principal>) -> (&str, Option<&str>) {
        match principal {
            Some(Principal::Reserved { module_id }) => ("reserved", Some(module_id.as_str())),
            Some(Principal::Direct) => ("direct", None),
            Some(Principal::Unverified) | None => ("unverified", None),
        }
    }

    fn observed_principal(principal: Option<&Principal>) -> Option<AuthEventPrincipal<'_>> {
        match principal {
            Some(Principal::Reserved { module_id }) => {
                Some(AuthEventPrincipal::Reserved(module_id.as_str()))
            }
            Some(Principal::Direct) => Some(AuthEventPrincipal::Direct),
            Some(Principal::Unverified) => Some(AuthEventPrincipal::Unverified),
            None => None,
        }
    }

    fn record_scoped_refusal(
        &self,
        principal: Option<&Principal>,
        credential_id: &str,
        refusal: ScopedReadRefusal,
    ) {
        let (principal_kind, principal_id) = Self::scoped_principal_identity(principal);
        let write = || {
            #[cfg(test)]
            if credential_id == "credential.deposit_cookie"
                && self
                    .deposit_cookie_diagnostic_fault
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(StoreOpError::Store("test cookie diagnostic failure".into()));
            }
            self.engine.store().record_scoped_read_refusal(
                credential_id,
                principal_kind,
                principal_id,
                refusal,
            )
        };
        let _ = write();
    }

    /// Resolve a handle-or-scoped address to a credential id, applying the same limiter
    /// and the same grant check both key-exercise operations need.
    ///
    /// EXTRACTED BECAUSE THE DUPLICATION BILLED. `sign` and `public_key` carried
    /// byte-identical copies of this differing only in the `GrantOperation`, and when the
    /// enrollment-token gap was fixed the SAME edit had to be made twice -- one of the
    /// three surfaces that had drifted apart was drifting because nobody notices a second
    /// copy until they have already edited the first.
    ///
    /// The limiter position is load-bearing and is why this is one function rather than
    /// two: it runs BEFORE resolution and is keyed on the presented handle, so a sweep of
    /// unknown handles trips the detector here exactly as it does on `get`. A future
    /// operation that resolves an address without this preamble gets the enumeration
    /// surface back.
    async fn resolve_key_address(
        &self,
        connection_id: u64,
        caller: &crate::federation::ingress::ScopedCaller,
        enrollment_token: Option<&str>,
        address: KeyAddress<'_>,
        operation: GrantOperation,
        usage: TransferKeyUse,
    ) -> Result<ResolvedKeyAddress, ReadError> {
        // Handles and grants must not let callers sign with the manifest root key.
        // Check the resolved id before scoped authorization can record first use;
        // public-key reads still resolve under Read and remain available to verifiers.
        let policy_sign_fenced = |id: &str| {
            operation == GrantOperation::Sign && credentials_core::store::is_policy_root_id(id)
        };
        match address {
            KeyAddress::Handle(handle) => {
                self.check_limiter(connection_id, handle).await;
                match self.engine.store().resolve_handle_with_incarnation(handle) {
                    Ok((id, _))
                        if policy_sign_fenced(&id)
                            || transfer_key_fenced(&id, TransferKeyAccess::Handle) =>
                    {
                        Err(ReadError::NotFound)
                    }
                    Ok((id, incarnation)) => Ok(ResolvedKeyAddress {
                        credential_id: id,
                        incarnation,
                        principal: None,
                    }),
                    Err(StoreOpError::NotFound) => Err(ReadError::NotFound),
                    Err(e) => Err(map_store_error(&e)),
                }
            }
            KeyAddress::Scoped(credential_id) => {
                if policy_sign_fenced(credential_id) {
                    return Err(ReadError::NotFound);
                }
                let incarnation = self
                    .engine
                    .store()
                    .consumer_credential_incarnation(credential_id);
                let resolved_principal = self.authorize_scoped_for(
                    caller,
                    enrollment_token,
                    credential_id,
                    operation,
                    usage,
                    ScopedGrantCheck::Use,
                )?;
                if resolved_principal.settings_read.is_some() {
                    // A settings-only grant covers API keys, which have no public half.
                    return Err(ReadError::NotFound);
                }
                Ok(ResolvedKeyAddress {
                    credential_id: credential_id.to_string(),
                    incarnation: incarnation.map_err(|e| map_store_error(&e))?,
                    principal: Some(resolved_principal.principal),
                })
            }
        }
    }

    fn reserved_scoped_principal(principal: Option<&Principal>) -> Option<(&'static str, String)> {
        match principal {
            Some(Principal::Reserved { module_id }) => Some(("reserved", module_id.clone())),
            Some(Principal::Direct) | Some(Principal::Unverified) | None => None,
        }
    }

    /// Evaluate the one operation-scoped coverage predicate before loading sealed data,
    /// with an optional enrollment token — the only way a host-launched consumer can be
    /// authorized at all.
    ///
    /// THERE IS DELIBERATELY NO TOKEN-LESS WRAPPER. One existed, and its only effect was
    /// to let a call site skip the caller's identity without saying so: three of six
    /// scoped surfaces used it and were unreachable by enrolled consumers, each looking
    /// correct in isolation because an unauthorized scoped call and a surface that cannot
    /// read identity return the SAME body. Passing `None` explicitly is the same code and
    /// says what it does.
    fn authorize_scoped_as(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        enrollment_token: Option<&str>,
        credential_id: &str,
        operation: GrantOperation,
        check: ScopedGrantCheck,
    ) -> Result<ScopedAuthorization, ReadError> {
        self.authorize_scoped_for(
            caller,
            enrollment_token,
            credential_id,
            operation,
            TransferKeyUse::Ordinary,
            check,
        )
    }

    /// [`Self::authorize_scoped_as`] for a caller that names how it uses the key, which
    /// only matters to the transfer-key fence: `credential.public_key` is the one op
    /// that may reach the vault transfer key, and only for callosum's announce.
    fn authorize_scoped_for(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        enrollment_token: Option<&str>,
        credential_id: &str,
        operation: GrantOperation,
        usage: TransferKeyUse,
        check: ScopedGrantCheck,
    ) -> Result<ScopedAuthorization, ReadError> {
        if credentials_core::store::is_github_app_companion_id(credential_id) {
            return Err(ReadError::NotFound);
        }
        let principal = caller.as_ref();
        let fence = |kind, id: &str| {
            transfer_key_fenced(credential_id, TransferKeyAccess::Scoped { kind, id, usage })
        };
        let store = self.engine.store();
        let coverage = if let Some(token) = enrollment_token {
            #[cfg(test)]
            self.run_incarnation_hook("before-enrollment-admission");
            store
                .evaluate_enrolled_scoped_coverage(token, credential_id, operation)
                .map(|evaluated| {
                    evaluated
                        .filter(|(id, _)| !fence("enrolled", id))
                        .map(|(id, coverage)| ("enrolled", id, coverage))
                })
        } else if let Some((kind, id)) =
            Self::reserved_scoped_principal(principal).filter(|(kind, id)| !fence(kind, id))
        {
            store
                .evaluate_scoped_coverage(kind, &id, credential_id, operation, &caller.declared)
                .map(|coverage| Some((kind, id, coverage)))
        } else {
            Ok(None)
        };
        #[cfg(test)]
        let coverage = if self
            .scoped_grant_lookup_error_for_test
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            Err(StoreOpError::Store(
                "test scoped grant lookup failure".into(),
            ))
        } else {
            coverage
        };

        let record_refusal = |refusal| {
            // Checking a record's state must not record a credential read or refusal.
            if check == ScopedGrantCheck::Inspect {
                return;
            }
            self.record_scoped_refusal(
                principal,
                if operation == GrantOperation::Deposit {
                    "credential.deposit_cookie"
                } else {
                    credential_id
                },
                refusal,
            );
        };
        let deny = |refusal| {
            record_refusal(refusal);
            ReadError::NotFound
        };
        let (kind, id, mut coverage) = coverage
            .map_err(|error| {
                record_refusal(ScopedReadRefusal::StoreError);
                match error {
                    // The store also uses errors for policy fences, not only failed reads.
                    StoreOpError::NotFound | StoreOpError::BusKeyReserved => ReadError::NotFound,
                    _ => ReadError::StoreError,
                }
            })?
            .ok_or_else(|| deny(ScopedReadRefusal::NoGrant))?;
        if operation == GrantOperation::AccountToken
            && !credentials_core::store::account_token_audience_admits(credential_id, kind, &id)
        {
            return Err(deny(ScopedReadRefusal::NoGrant));
        }
        if coverage.revocations_pending {
            return Err(ReadError::GrantRevocationsPending);
        }
        if check == ScopedGrantCheck::UseExisting && coverage.covered && !coverage.id_exists {
            return Err(deny(ScopedReadRefusal::NotFound));
        }
        let settings_read = coverage.settings_read.take();
        if let Some(refusal) = classify_scoped_coverage(coverage) {
            return Err(deny(refusal));
        }
        // Record first use at shared scoped authorization, except for deposit and sign,
        // which can still reject caller input after authorization and record success
        // only once their write or signature has completed.
        //
        // Records the RESOLVED principal (`kind`, `id`) rather than the bus principal the
        // refusal path logs. For an enrollment token those differ -- the bus says
        // `direct` and the grant was matched against `enrolled:<name>` -- and the useful
        // answer is which principal's grant was exercised, not which socket it arrived on.
        //
        // Best-effort, deliberately: a diagnostic that could fail an authorized read
        // would be worse than the blindness it cures. The store call is idempotent, so
        // this is one INSERT ever and a cheap NOT EXISTS thereafter.
        // Deposit can still refuse ownership or roll back its audit, and signing can
        // still reject purpose-bound input. Their routes record first use on success.
        // A shared account mint may finish after an account switch. Once the
        // barrier is armed, account tokens record first use at authorized handoff.
        let defer_account_token = operation == GrantOperation::AccountToken
            && self.store().grant_revoke_barrier().is_armed();
        if check != ScopedGrantCheck::Inspect
            && !defer_account_token
            && !matches!(operation, GrantOperation::Deposit | GrantOperation::Sign)
        {
            let _ = self.engine.store().record_scoped_first_use(
                credential_id,
                kind,
                Some(&id),
                operation,
            );
        }
        Ok(ScopedAuthorization {
            principal: (kind, id),
            settings_read,
        })
    }

    /// Enumerate every row covered by the caller's own grants from one store snapshot.
    ///
    /// *** NO OPERATOR TOOL CAN CALL THIS, SO ITS LIVE EXERCISE IS NOT OURS. ***
    /// The match below accepts `Principal::Reserved` only, and that principal requires a
    /// supervisor-issued launch nonce. `ck-auth` and `vault_read_probe` both bind as
    /// `Direct`, so neither the CLI nor the acceptance ladder in `scripts/accept-deploy.sh`
    /// can reach this op at all — the ladder is not missing a leg someone forgot to write,
    /// it is structurally incapable of proving this one. A reader who assumes otherwise
    /// will write an acceptance step that cannot exist; that mistake has already been made
    /// here once.
    ///
    /// WHAT THAT LEAVES. This op shipped in v0.1.3 and, as of 2026-09-19, has never served
    /// a live request on any vault: the only consumer that wants it is BROCA's credential
    /// audit, and it needs category grants that are not migrated in yet. Its correctness
    /// is therefore warranted by a SUPERVISED CONSUMER IN ANOTHER REPOSITORY, running on a
    /// schedule this repository does not control. That is invisible from inside this tree
    /// no matter how carefully it is read — the tests below look like the evidence and are
    /// not, because they were written against the behaviour their author imagined.
    ///
    /// So: if BROCA's audit stops running, this op silently returns to never-called, and
    /// nothing here will say so. Their detector failing is the signal for both seats, which
    /// is why it must not be disabled at either end as a local cleanup.
    pub fn list_scoped(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &ListScopedParams,
    ) -> Result<ListScopedResult, ReadError> {
        let (principal_kind, mut snapshot) = match self.scoped_inventory(caller, params, false) {
            Ok(admitted) => admitted,
            Err(ReadError::NotFound) => {
                self.record_scoped_refusal(
                    caller.as_ref(),
                    "credential.list_scoped",
                    ScopedReadRefusal::NoGrant,
                );
                return Err(ReadError::NotFound);
            }
            Err(error) => return Err(error),
        };
        let principal_id = snapshot.principal_id.clone();
        snapshot.list.rows.retain(|row| {
            !transfer_key_fenced(
                &row.id,
                TransferKeyAccess::Scoped {
                    kind: principal_kind,
                    id: &principal_id,
                    usage: TransferKeyUse::Ordinary,
                },
            )
        });
        let first_use_operations = list_scoped_first_use_operations(&snapshot.list.rows);
        let (result, _) = project_scoped_inventory(snapshot, self.watches.charge_basis_now());
        // RECORD THE SUCCESS, because this op's SILENCE WAS INDISTINGUISHABLE FROM ITS
        // ABSENCE, and that cost a consumer a debugging session on 2026-09-20.
        //
        // Every other scoped op records first use through `authorize_scoped`. This one
        // does not go through it, so a successful enumeration wrote NOTHING while a
        // refusal wrote a row. An operator reading `auth_events` therefore got the same
        // empty result for "the consumer is working" and "the consumer never called" --
        // and I offered exactly that reading to the insula seat as evidence, which is
        // how a null instrument nearly sent them hunting an ordering bug that did not
        // exist.
        //
        // It is the worst op to leave silent: it is the one a consumer calls FIRST, so
        // its first success is the moment a cutover is proven.
        //
        // Subject is the OP rather than a credential id, matching the refusal rows and
        // for the same reason -- the answer is "this principal enumerated", not "this
        // principal touched row X". Best-effort and idempotent like the other site: a
        // diagnostic that could fail an authorized read would be worse than blindness.
        for operation in first_use_operations {
            let _ = self.engine.store().record_scoped_first_use(
                "credential.list_scoped",
                principal_kind,
                Some(&principal_id),
                operation,
            );
        }
        Ok(result)
    }

    #[cfg(test)]
    pub(crate) fn watch_scoped(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &ListScopedParams,
    ) -> Result<(String, String), ReadError> {
        self.watch_scoped_with_expiry(caller, params)
            .map(|(view, keys, _)| (view, keys))
    }

    pub(crate) fn watch_scoped_with_expiry(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &ListScopedParams,
    ) -> Result<(String, String, Option<u64>), ReadError> {
        let (kind, mut snapshot) = self.scoped_inventory(caller, params, true)?;
        let rows_access = TransferKeyAccess::Scoped {
            kind,
            id: &snapshot.principal_id,
            usage: TransferKeyUse::Ordinary,
        };
        let keys_access = TransferKeyAccess::Scoped {
            kind,
            id: &snapshot.principal_id,
            usage: TransferKeyUse::AnnounceVersion,
        };
        // The transfer key stays out of the view, but callosum watches its version
        // so it can publish the replacement public key.
        snapshot
            .list
            .rows
            .retain(|row| !transfer_key_fenced(&row.id, rows_access));
        let mut keys = std::mem::take(&mut snapshot.key_versions);
        keys.retain(|(id, _)| !transfer_key_fenced(id, keys_access));
        let (result, next_expiry) =
            project_scoped_inventory(snapshot, self.watches.charge_basis_now());
        keys.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut input = b"claustrum.watch_scoped.keys.v1".to_vec();
        input.push(1);
        push_u32(&mut input, keys.len());
        for (id, version) in keys {
            push_string(&mut input, &id);
            input.extend_from_slice(&version.to_be_bytes());
        }
        let digest = ring::digest::digest(&ring::digest::SHA256, &input);
        Ok((
            result.view,
            base64::engine::general_purpose::STANDARD.encode(digest.as_ref()),
            next_expiry,
        ))
    }

    pub(crate) fn subscribe_writes(&self) -> tokio::sync::watch::Receiver<()> {
        self.engine.store().subscribe_writes()
    }

    fn scoped_inventory(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &ListScopedParams,
        include_keys: bool,
    ) -> Result<(&'static str, ScopedInventorySnapshot), ReadError> {
        #[cfg(test)]
        if self
            .scoped_snapshot_unavailable_for_test
            .load(std::sync::atomic::Ordering::SeqCst)
            || self
                .scoped_grant_lookup_error_for_test
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(ReadError::StoreError);
        }
        let (kind, subject) = if let Some(token) = params.enrollment_token.as_deref() {
            #[cfg(test)]
            self.run_incarnation_hook("before-enrollment-admission");
            ("enrolled", ScopedInventoryCaller::EnrollmentToken(token))
        } else if let Some(Principal::Reserved { module_id }) = caller.as_ref() {
            (
                "reserved",
                ScopedInventoryCaller::Principal {
                    kind: "reserved",
                    id: module_id,
                },
            )
        } else {
            return Err(ReadError::NotFound);
        };
        let mut snapshot = self
            .engine
            .store()
            .scoped_inventory_snapshot(subject, &caller.declared, include_keys)
            .map_err(|_| ReadError::StoreError)?
            .ok_or(ReadError::NotFound)?;
        // A list doesn't say that something is missing from it, and a consumer would take
        // the missing sign-ins for removed ones.
        if snapshot.revocations_pending {
            return Err(ReadError::GrantRevocationsPending);
        }
        crate::relay_own::filter_inventory(self, self.account_tokens.path().as_deref(), &mut snapshot)?;
        #[cfg(test)]
        self.run_incarnation_hook("inventory-projection");
        Ok((kind, snapshot))
    }

    /// The remote record a principal-scoped `credential_id` address names, if it is one.
    /// A store failure reads as "not remote": the local path then fails the same way.
    fn remote_address(
        &self,
        handle: Option<&String>,
        credential_id: Option<&String>,
    ) -> Option<credentials_core::federation::RemoteRecord> {
        match (handle, credential_id) {
            (None, Some(credential_id)) => self.remote.remote_record(credential_id).ok().flatten(),
            _ => None,
        }
    }

    /// The `credential.status` reply body. A remote record answers from this vault's
    /// storage (the local fields plus `remote_home` and `last_fetch_outcome`) after the
    /// same grant check as a local id. A grant lookup fault returns a classified error
    /// instead of a status body, whether the id is local, remote or unresolved.
    pub async fn status_reply(
        &self,
        connection_id: u64,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &StatusParams,
    ) -> serde_json::Value {
        let status = if let Some(record) =
            self.remote_address(params.handle.as_ref(), params.credential_id.as_ref())
        {
            let fenced_out = self.engine.store().is_fenced_out();
            let code = match self.authorize_scoped_as(
                caller,
                params.enrollment_token.as_deref(),
                &record.credential_id,
                GrantOperation::Read,
                ScopedGrantCheck::Use,
            ) {
                Ok(authorization) if authorization.settings_read.is_none() => {
                    return crate::federation::remote_read::status_body(&record, fenced_out);
                }
                Ok(_) => ReadError::NotFound,
                Err(code) => code,
            };
            StatusResult {
                ready: false,
                last_error_code: Some(code),
                lease_held: !fenced_out,
                credential_id: None,
                record_version: None,
                stale_pending: None,
            }
        } else {
            self.status(connection_id, caller, params).await
        };
        // Only scoped grant lookup produces this code in a local status result.
        if params.credential_id.is_some() {
            if let Some(code @ (ReadError::StoreError | ReadError::GrantRevocationsPending)) =
                status.last_error_code
            {
                return serde_json::json!({ "error": ErrorBody { code, class: code.class() } });
            }
        }
        serde_json::to_value(status).unwrap_or_default()
    }

    /// The `credential.report_auth_failure` reply body. A report on a remote record is
    /// authorized by the same grant check, then forwarded to its home; the answer's
    /// codes include ones only a forward produces, so it is built here as a body.
    /// Everything else is [`Self::report_auth_failure`].
    pub async fn report_auth_failure_reply(
        &self,
        connection_id: u64,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &ReportAuthFailureParams,
    ) -> serde_json::Value {
        let principal = caller.as_ref();
        let local = |result: Result<(), ReadError>| match result {
            Ok(()) => serde_json::json!({ "accepted": true }),
            Err(code @ ReadError::GrantRevocationsPending) => serde_json::json!({
                "error": ErrorBody { code, class: code.class() },
            }),
            // The produced error class rides alongside the code, in the same
            // { code, class } shape get/get_many use: class gives retry policy and code
            // names the request-specific remedy.
            Err(code) => serde_json::json!({
                "accepted": false,
                "error": ErrorBody { code, class: code.class() },
            }),
        };
        let Some(record) =
            self.remote_address(params.handle.as_ref(), params.credential_id.as_ref())
        else {
            return local(
                self.report_auth_failure(connection_id, caller, params)
                    .await,
            );
        };
        let resolved = match self.authorize_scoped_as(
            caller,
            params.enrollment_token.as_deref(),
            &record.credential_id,
            GrantOperation::Read,
            ScopedGrantCheck::Use,
        ) {
            Ok(authorization) if authorization.settings_read.is_none() => authorization.principal,
            Ok(_) => return local(Err(ReadError::NotFound)),
            Err(code) => return local(Err(code)),
        };
        let reporter = match &resolved {
            ("enrolled", name) => Some(AuthEventPrincipal::Enrolled(name)),
            _ => Self::observed_principal(principal),
        };
        match self
            .remote
            .report(
                &record,
                params.record_version,
                params.provider_status,
                params.reporter_source.as_deref(),
                reporter,
            )
            .await
        {
            Ok(()) => serde_json::json!({ "accepted": true }),
            Err(refusal) => serde_json::json!({ "accepted": false, "error": refusal.body() }),
        }
    }

    pub fn report_usage_scoped(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &UsageReportScopedParams,
    ) -> Result<(), ReadError> {
        let authorization = self.authorize_scoped_for(
            caller,
            params.enrollment_token.as_deref(),
            &params.credential_id,
            GrantOperation::Read,
            TransferKeyUse::Ordinary,
            ScopedGrantCheck::UseExisting,
        )?;
        if let Some(pin) = &authorization.settings_read {
            self.require_settings_record(&params.credential_id, pin)?;
        }
        let (kind, id) = authorization.principal;
        // The dispatcher validates before authorization, so neither caller-supplied
        // attribution nor an oversized reading can reach the queue.
        self.usage.enqueue(crate::usage_forwarder::vouched_row(
            params
                .reading
                .as_object()
                .expect("validated reading")
                .clone(),
            &params.credential_id,
            kind,
            &id,
        ));
        Ok(())
    }

    fn require_settings_record(
        &self,
        credential_id: &str,
        pin: &credentials_core::store::SettingsReadPin,
    ) -> Result<(), ReadError> {
        if self.engine.store().meta(credential_id).is_ok_and(|meta| {
            meta.incarnation
                .as_deref()
                .is_some_and(|incarnation| pin.matches(incarnation, meta.record_version))
        }) {
            Ok(())
        } else {
            Err(ReadError::NotFound)
        }
    }

    /// Serve a credential-id read after the route layer captures the bind's principal.
    /// Credential identity is sampled before authorization. No lookup result is
    /// disclosed to an uncovered principal.
    pub async fn get_scoped(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &GetScopedParams,
    ) -> GetOutcome {
        let deadline = crate::grant_revoke_wait::Deadline::current();
        let principal = caller.as_ref();
        let auth = || async {
            self.authorize_scoped_as(
                caller,
                params.enrollment_token.as_deref(),
                &params.credential_id,
                GrantOperation::Read,
                ScopedGrantCheck::Use,
            )
        };
        let incarnation = self
            .engine
            .store()
            .consumer_credential_incarnation(&params.credential_id);
        let remote_record = self.remote.remote_record(&params.credential_id);
        let authorization = match deadline
            .recheck(self.store().grant_revoke_barrier(), auth, |result| {
                matches!(result, Err(ReadError::GrantRevocationsPending))
            })
            .await
        {
            Ok(authorization) => authorization,
            Err(code) => return err(code),
        };
        if let Err(code) = crate::relay_own::require_visible(
            self, self.account_tokens.path().as_deref(), &params.credential_id, None,
        ) {
            return err(code);
        }
        let providers = match self.engine.store().registered_providers() {
            Ok(providers) => providers,
            Err(error) => return err(map_store_error(&error)),
        };
        // A remote id is served by its home vault, never from the local store. The
        // grant check above already covered it, through this vault's own categories.
        if let Err(code) = token_key_read::check_remote_scope(
            params,
            remote_record.as_ref().is_ok_and(Option::is_some),
        ) {
            return err(code);
        }
        match remote_record {
            Ok(Some(record)) => {
                if authorization.settings_read.is_some() {
                    return err(ReadError::NotFound);
                }
                let answer = self.remote.get(&record, params.min_ttl_ms).await;
                if self.store().grant_revoke_barrier().is_armed() {
                    match deadline
                        .recheck(self.store().grant_revoke_barrier(), auth, |result| {
                            matches!(result, Err(ReadError::GrantRevocationsPending))
                        })
                        .await
                    {
                        Ok(current)
                            if current.principal == authorization.principal
                                && current.settings_read.is_none() => {}
                        Ok(_) => return err(ReadError::NotFound),
                        Err(error) => return err(error),
                    }
                }
                return remote_get_outcome(
                    &params.credential_id,
                    record.resource.as_deref(),
                    answer,
                    &providers,
                );
            }
            Ok(None) => {}
            Err(error) => return err(map_store_error(&error)),
        }

        let incarnation = match incarnation {
            Ok(incarnation) => incarnation,
            Err(e) => return err(map_store_error(&e)),
        };
        #[cfg(test)]
        self.run_incarnation_hook("admitted");

        if let Some(outcome) = self
            .read_token_key_scoped(caller, params, &authorization, &incarnation)
            .await
        {
            return outcome;
        }
        // Scoped callers cannot force a refresh, which would ask the provider for a
        // new token on every call.
        let result = if let Some(pin) = authorization.settings_read.as_ref() {
            if pin.incarnation != incarnation {
                return err(ReadError::NotFound);
            }
            self.engine
                .get_in_settings_record(&params.credential_id, pin, params.min_ttl_ms)
                .await
        } else {
            self.engine
                .get_in_incarnation(
                    &params.credential_id,
                    &incarnation,
                    params.min_ttl_ms,
                    false,
                )
                .await
        };
        match result {
            Ok(refreshed) => {
                if self.store().grant_revoke_barrier().is_armed() {
                    match deadline
                        .recheck(self.store().grant_revoke_barrier(), auth, |result| {
                            matches!(result, Err(ReadError::GrantRevocationsPending))
                        })
                        .await
                    {
                        Ok(current)
                            if current.principal == authorization.principal
                                && current.settings_read == authorization.settings_read => {}
                        Ok(_) => return err(ReadError::NotFound),
                        Err(error) => return err(error),
                    }
                }
                crate::plan_warnings::report(refreshed.unmapped_plan.as_ref());
                // Identical to the handle path: a refusal is sound only after THIS
                // request minted once for its stated demand. Static reads and
                // single-flight followers are excluded, because neither proves a fresh
                // token fails this caller.
                if refreshed.refreshed_for_min_ttl
                    && params
                        .min_ttl_ms
                        .is_some_and(|min_ttl_ms| !meets_min_ttl(&refreshed.record, min_ttl_ms))
                {
                    return err(ReadError::TtlUnsatisfiable);
                }
                let record = refreshed.record;
                if let Err(code) = crate::relay_own::require_visible(
                    self, self.account_tokens.path().as_deref(), &params.credential_id,
                    Some((record.record_version, &refreshed.incarnation)),
                ) {
                    return err(code);
                }
                if !record.kind.payload_gettable() {
                    // A read grant does not authorize exposing key material that the
                    // vault exercises itself.
                    return err(ReadError::KindNotGettable);
                }
                if record.payload.expose().is_empty() {
                    #[cfg(test)]
                    self.run_incarnation_hook("quarantine");
                    match self.engine.store().quarantine_in_incarnation(
                        &params.credential_id,
                        record.record_version,
                        &refreshed.incarnation,
                    ) {
                        Ok(true) => return err(ReadError::Corrupt),
                        Ok(false) => return err(ReadError::RefreshFailed),
                        Err(e) => return err(map_store_error(&e)),
                    }
                }

                let is_antigravity = record.refresh_adapter.as_deref()
                    == Some(credentials_core::refresh_adapters::antigravity::ADAPTER_NAME);
                let project_id = if is_antigravity {
                    record.oauth.as_ref().and_then(|o| {
                        credentials_core::refresh_adapters::antigravity::effective_project_id(
                            o.refresh_token.expose(),
                        )
                    })
                } else {
                    None
                };
                let account_id = match (&record.refresh_adapter, &record.oauth) {
                    (Some(adapter), Some(o)) => {
                        credentials_core::oauth_login::account_id_for_adapter(
                            adapter,
                            o.access_token.expose(),
                        )
                    }
                    _ => None,
                }
                .or_else(|| record.identity.account_id.clone());
                let claude_identity =
                    record.is_claude_login() && record.identity.has_claude_org_identity();
                let person_id = credentials_core::provider_identity::wire_person_id(
                    credentials_core::provider_identity::person_id_for_record(
                        &params.credential_id,
                        &record,
                    ),
                );
                #[cfg(test)]
                self.run_incarnation_hook("gateway_settings");
                let gateway = match self.engine.store().gateway_settings(&params.credential_id) {
                    Ok(gateway) => gateway,
                    Err(error) => return err(map_store_error(&error)),
                };
                if gateway
                    .as_ref()
                    .is_some_and(|gateway| gateway.incarnation != refreshed.incarnation)
                {
                    self.record_scoped_refusal(
                        principal,
                        &params.credential_id,
                        ScopedReadRefusal::NotFound,
                    );
                    return err(ReadError::NotFound);
                }
                let login_adapter =
                    if record.kind == credentials_core::record::CredentialKind::Oauth {
                        record.refresh_adapter.as_deref()
                    } else {
                        None
                    };
                let descriptor = ScopedDescriptor::for_scoped_read(
                    &params.credential_id,
                    login_adapter,
                    record.resource.as_deref(),
                    gateway.as_ref(),
                    &providers,
                );
                GetOutcome::Ok(GetResult {
                    payload: record.payload.into_inner().to_vec(),
                    expires_at_ms: record.expires_at_ms,
                    record_version: record.record_version,
                    // The principal supplied this id; echo it after the successful read so
                    // scoped and handle-authorized success bodies keep one shape.
                    credential_id: Some(params.credential_id.clone()),
                    project_id,
                    account_id,
                    person_id,
                    org_id: if claude_identity {
                        record.identity.org_id
                    } else {
                        None
                    },
                    email: record.identity.email.clone(),
                    org_name: record.identity.org_name.clone(),
                    scoped_descriptor: descriptor.map(Box::new),
                })
            }
            // The login went to another computer after this read had found it here.
            Err(EngineError::Store(StoreOpError::NotFound))
                if self
                    .store()
                    .login_moved_away(&params.credential_id)
                    .unwrap_or(false) =>
            {
                err(ReadError::CredentialMoving)
            }
            Err(EngineError::Store(StoreOpError::NotFound)) => {
                self.record_scoped_refusal(
                    principal,
                    &params.credential_id,
                    ScopedReadRefusal::NotFound,
                );
                err(ReadError::NotFound)
            }
            Err(e) => err(map_engine_error(&e)),
        }
    }

    /// Serve a `get_many`: reject over-cap, else serve each item (independent
    /// outcomes — one failing credential does not fail the batch).
    pub async fn get_many(&self, connection_id: u64, params: &GetManyParams) -> Vec<GetOutcome> {
        if params.items.len() > GET_MANY_MAX {
            return vec![err(ReadError::TooManyItems)];
        }
        let mut out = Vec::with_capacity(params.items.len());
        for item in &params.items {
            out.push(self.get(connection_id, item).await);
        }
        out
    }

    /// Report a consumer-observed auth failure. Refreshable credentials are marked
    /// stale so their next get attempts recovery; static credentials still latch
    /// needs_reauth. Rate-limited via the same
    /// limiter (a flood of reports is itself an anomaly). A 401/403 is the
    /// meaningful signal; other statuses are accepted but only a clear auth failure
    /// invalidates.
    pub async fn report_auth_failure(
        &self,
        connection_id: u64,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &ReportAuthFailureParams,
    ) -> Result<(), ReadError> {
        let principal = caller.as_ref();
        // TWO ADDRESSES, EXACTLY ONE OF THEM, mirroring `status` above rather than
        // inventing a second dispatch shape. The resolved principal is carried forward because it
        // decides the audit actor: a handle holder is anonymous and the channel number is
        // all there is, while a scoped caller has a principal that is KNOWN HERE and must
        // not be discarded.
        let (credential_id, incarnation, resolved_principal, settings_read) =
            match (&params.handle, &params.credential_id) {
                (Some(handle), None) => {
                    // Rate-limit on the presented handle (before resolution), like get — a
                    // flood of report_auth_failure (malicious invalidation DoS) is itself an
                    // anomaly.
                    self.check_limiter(connection_id, handle).await;
                    match self.engine.store().resolve_handle_with_incarnation(handle) {
                        Ok((id, _)) if transfer_key_fenced(&id, TransferKeyAccess::Handle) => {
                            return Err(ReadError::NotFound)
                        }
                        Ok((id, incarnation)) => (id, incarnation, None, None),
                        Err(StoreOpError::NotFound) => return Err(ReadError::NotFound),
                        Err(e) => return Err(map_store_error(&e)),
                    }
                }
                (None, Some(credential_id)) => {
                    let incarnation = self
                        .engine
                        .store()
                        .consumer_credential_incarnation(credential_id);
                    // An unknown id and an ungranted id must be INDISTINGUISHABLE here, for
                    // the same reason they are on `get_scoped` and `status`: telling them
                    // apart turns this into an inventory oracle. `authorize_scoped` records
                    // the discriminated reason in `auth_events` locally and returns one code.
                    let authorization = self.authorize_scoped_as(
                        caller,
                        params.enrollment_token.as_deref(),
                        credential_id,
                        GrantOperation::Read,
                        ScopedGrantCheck::Use,
                    )?;
                    (
                        credential_id.clone(),
                        incarnation.map_err(|e| map_store_error(&e))?,
                        Some(authorization.principal),
                        authorization.settings_read,
                    )
                }
                // Both or neither is a malformed request, not an addressing question. It
                // answers as `NotFound` rather than a distinct code so that a caller cannot
                // use the difference to probe which of two ids exists by pairing them.
                (Some(_), Some(_)) | (None, None) => return Err(ReadError::NotFound),
            };
        #[cfg(test)]
        self.run_incarnation_hook("admitted");

        if let Some(pin) = &settings_read {
            if pin.incarnation != incarnation {
                return Err(ReadError::NotFound);
            }
            self.require_settings_record(&credential_id, pin)?;
        }

        // Only an authentication failure (401/403) invalidates; a 5xx/429 is a
        // provider hiccup, not a dead credential.
        //
        // THE STATUS IS THE TRIGGER AND THAT IS A DESIGN DEFECT, recorded here because
        // it cost a real incident on 2026-08-17. A consumer took GitHub's 403 on a
        // reactions call -- "this token is valid and lacks one permission" -- and
        // reported it, which marked a seconds-old, perfectly good App credential
        // needs-reauth. Every later call then refused at RESOLUTION, before dispatch, so
        // the response-body logging built to diagnose the 403 could never fire: the
        // consequence of the failure disabled the path to its own explanation.
        //
        // The vault CANNOT interpret a status code. Whether 403 means "credential dead"
        // or "credential fine, endpoint forbidden" is provider-specific knowledge only
        // the consumer holds -- GitHub uses it for permissions and rate limits, xAI for
        // an entitlement lapse. Same number, opposite meanings, and this surface sees
        // only the number.
        //
        // So the honest input would be the consumer's JUDGEMENT ("I believe this
        // credential is invalid") with the status carried as diagnostic detail. The
        // field being NAMED `provider_status` actively invites the wrong behaviour: a
        // parameter named after a wire value asks to be filled with the wire value, and
        // a competent implementation read it exactly that way.
        //
        // Not changed unilaterally -- other consumers report against this shape today,
        // and BROCA's providers may well use 403 as a genuine credential signal. The
        // CONTRACT rule is the fix available without breaking them: REPORT ONLY WHEN YOU
        // BELIEVE THE CREDENTIAL IS INVALID, NEVER MERELY BECAUSE A CALL WAS REFUSED. The invalidate is VERSION-GATED: it
        // fires only if the credential is still at the record_version the consumer was
        // served, so a stale report for a since-refreshed credential is a silent no-op
        // (and a consumer can only ever kill the exact version it saw, not whatever is
        // current). The invalidate audits the revocation feedback in the chain atomically
        // (actor = the route channel; see below for why that is not a caller identity).
        // A STATUS THE CONTRACT SAYS IS NOT A CREDENTIAL DEATH IS REFUSED, NOT IGNORED.
        //
        // This handler has only ever acted on 401 and 403, so a consumer reporting a 429
        // quota refusal or a 5xx provider hiccup was already having its report discarded
        // -- correctly, and INVISIBLY. A consumer whose classification is wrong got back
        // success and a mark that silently did nothing, so the defect survived in the
        // only place it could not be seen.
        //
        // Refusing costs the consumer nothing it can observe: it already holds the
        // credential, and the report is advisory. That asymmetry is why this is not the
        // same decision as the limiter's alarm-and-serve on the fetch path -- refusing a
        // FETCH is an outage, refusing a redundant REPORT denies nothing. I had both
        // under one rule because they share a limiter call, not because the argument
        // carried across.
        //
        // 403 STAYS HONOURED, and this is the part measured rather than reasoned. Across
        // every report this vault has taken (72 on 2026-09-19), exactly one real
        // consumer 403 exists: `oauth:xai` at 2026-08-21 08:05, v156, applied. It was a
        // GENUINE DEATH -- an operator re-logged in at 14:54 and it has refreshed cleanly
        // every six hours since, and nothing repairs a misclassification. So xAI does use
        // 403 as a credential signal while GitHub uses it for permission refusals, and
        // this surface sees only the number. Refusing 403 would fail toward a dead
        // credential that looks healthy, which is the worse direction.
        //
        // The resolution when a SECOND provider turns up using 403: a per-adapter
        // declared policy rather than one global list, with a PERMISSIVE default so an
        // adapter that has not spoken behaves exactly as today. One 403 in seventy-two
        // does not justify that table yet.
        if !matches!(params.provider_status, 401 | 403) {
            return Err(ReadError::ReportStatusNotCredentialDeath);
        }
        if let Some(source) = credentials_core::store::RelaySource::from_entry_id(&credential_id)
            .filter(|source| source.own_id() == credential_id)
        {
            if self.store().relay_report_own(source, params.record_version, &incarnation)
                .map_err(|error| map_store_error(&error))?
            {
                self.relay_keys.wake.notify_one();
            }
            return Ok(());
        }
        {
            // The actor names the ROUTE CHANNEL, not the consumer. The number is
            // assigned to a route binding and reused as bindings come and go, so two
            // entries sharing `conn-1` are not evidence of the same reporter, and one
            // reporter across reconnects may appear under several numbers.
            //
            // Recorded because the chain reads like an identity and is not one: an
            // incident review asking WHO invalidated a credential gets a plausible
            // answer from this field and no warning that it cannot support the
            // question. A capability handle authorizes a read without identifying who
            // presented it, so for a caller that opens a bare connection there is
            // genuinely nothing better to write.
            //
            // NOT a claim that the identity is unavailable in general, which would be
            // too strong: `Principal::Reserved` carries a `module_id`, the daemon
            // stamps it at route-bind time, and this module already keeps it per
            // channel for the admin gate. This is reachable in production rather than
            // hypothetical -- the main consumer confirmed its client attaches
            // consumer_identity on every route.open, so the vault sees a named module
            // for real reports today and this code simply does not look.
            //
            // Whether it SHOULD look is a live question: recording a consumer's
            // identity against a credential failure is a different decision from
            // recording the failure. Until it is settled, establishing the reporter
            // needs a source outside this record.
            //
            // If it is ever wired: the launch nonce is NOT the value to store. It is
            // the secret a module echoes to prove it is the process entitled to claim
            // its id, and this store's plaintext columns are non-secret by
            // construction. A per-bind incarnation tag (derived, non-secret)
            // distinguishes a restarted process from a long-lived one without putting
            // an authentication token in a readable column.
            //
            // AND FOR THE SCOPED ARM THAT QUESTION IS NOW SETTLED. A scoped report
            // is authorized BY the principal: the
            // grant lookup that admitted this call already read the name, so recording it
            // discloses nothing the write did not already depend on, and it is not the
            // "should we identify anonymous reporters" question above. Writing `conn-N`
            // for a caller whose identity authorized the write would discard a value held
            // one line up -- this repo has three separate instances of that defect on
            // record (`mint_handle` naming a credential but not which handle, a peer's
            // limiter holding a principal and writing `conn-N`, a slot pin recording the
            // slot rather than its occupant) and is not adding a fourth.
            let actor = match &resolved_principal {
                Some(("enrolled", name)) => format!("enrolled:{name}"),
                Some((_, name)) => name.clone(),
                None => format!("conn-{}", connection_id as u16),
            };
            let parsed = parse_credential_id(&credential_id);
            let refreshable = default_refresh_adapter(parsed.method, &parsed.provider).is_some();
            let audit = AuditCtx {
                op: AuditOp::ReportAuthFailure,
                actor: &actor,
                alarm: None,
            };
            // `kind` names the chosen state-machine arm because `applied` alone
            // cannot distinguish a stale marker from a terminal latch. The status
            // remains diagnostic detail: 401 and 403 carry different provider facts.
            // Resolved with the SAME helper the authorization used, so the audit line
            // cannot disagree with the decision that let the report through.
            let enrolled_reporter =
                resolved_principal.and_then(|(kind, id)| (kind == "enrolled").then_some(id));
            let observation = credentials_core::store::AuthObservation {
                kind: if refreshable {
                    AuthEventKind::ConsumerReportStale.as_str()
                } else {
                    AuthEventKind::ConsumerReportLatch.as_str()
                },
                provider_status: Some(params.provider_status),
                detail: None,
                reporter_source: params
                    .reporter_source
                    .as_deref()
                    .map(ReporterSource::from_wire),
                // NAME THE REPORTER, NOT THE TRANSPORT. An enrolled consumer binds as
                // Direct and proves who it is with its token, so reading the bus
                // principal here logged `direct` with no id for a report that was
                // authorized as `enrolled:<name>` -- the operator saw the socket instead
                // of the caller. Resolved the same way the authorization was.
                principal: match enrolled_reporter.as_deref() {
                    Some(name) => Some(AuthEventPrincipal::Enrolled(name)),
                    None => Self::observed_principal(principal),
                },
            };
            if self.report_token_key(
                &credential_id,
                &incarnation,
                params,
                settings_read.is_some(),
                observation,
            )? {
                return Ok(());
            }
            if settings_read
                .as_ref()
                .is_some_and(|pin| pin.record_version != params.record_version)
            {
                return Ok(());
            }
            let changed = if refreshable {
                self.engine
                    .store()
                    .mark_stale_in_incarnation(
                        &credential_id,
                        params.record_version,
                        &incarnation,
                        audit,
                        observation,
                    )
                    .map_err(|e| map_store_error(&e))?
            } else {
                self.engine
                    .store()
                    .invalidate_in_incarnation(
                        &credential_id,
                        params.record_version,
                        &incarnation,
                        audit,
                        Some(observation),
                    )
                    .map_err(|e| map_store_error(&e))?
            };
            if let Some(pin) = settings_read.filter(|_| !changed) {
                self.require_settings_record(&credential_id, &pin)?;
            }
        }
        Ok(())
    }

    /// Non-secret status: per-credential health, or overall readiness when unaddressed.
    ///
    /// `lease_held`/`ready` reflect the fenced-out latch: a daemon that has lost the
    /// single-writer lease to a newer instance (`is_fenced_out`) reports `lease_held =
    /// false` and is never `ready`, so this status agrees with the health probe instead
    /// of always claiming a healthy lease. A handle probe runs the per-connection limiter
    /// FIRST (keyed by the presented handle, like `get`), so a status-based enumeration
    /// sweep of unknown handles trips the same anomaly alarm rather than slipping past it.
    /// A credential-id probe instead requires a route-bound principal's read grant.
    /// KNOWN DIVERGENCE FROM THE VERB IT DESCRIBES, measured 2026-08-27 and not yet
    /// fixed. On a `SigningKey` record this reports `ready: true` while `credential.get`
    /// on the SAME HANDLE at the same instant refuses:
    ///
    ///   status -> {"ready":true,"last_error_code":null,"record_version":1}
    ///   get    -> {"class":"permanent","code":"kind_not_gettable"}
    ///
    /// `ready` is computed from `meta.state` alone. The kind fence that makes `get`
    /// refuse a signing key lives on the DECRYPTED record, and `kind` is not a plaintext
    /// column — it is inside the sealed envelope. So this no-decrypt path cannot see it,
    /// and a status surface that decrypted would stop being the cheap read it exists to
    /// be.
    ///
    /// THE CLASS, named by the supervisor seat the same day after their own status
    /// surface reported a manifest valid seconds before the governed verb refused its
    /// key: A STATUS FIELD MUST DERIVE FROM THE ENFORCEMENT PATH, NOT A PARALLEL ARM.
    /// Two readers of one field is better than two validators and still not the same
    /// predicate — `get` gates on state AND kind, this gates on state.
    ///
    /// NOT FIXED YET, and the reason is scope rather than judgement: the honest fix is a
    /// plaintext `kind` column (migration + a backfill that must decrypt every existing
    /// envelope with the master key, so an offline pass). Deriving kind from the
    /// credential-id prefix is NOT acceptable — the same reasoning that made the
    /// refresh-adapter prefix non-authoritative applies, a record's stored kind is the
    /// only truth.
    ///
    /// Blast radius was measured as zero on 2026-08-25, because no consumer read
    /// `credential.status` then (all three answered at source). That premise has since
    /// expired: the published TypeScript client exposes `statusCredential`, and its decoder
    /// is pinned against this surface's replies. So re-measure who polls status for a
    /// vault-held key record before treating the divergence as harmless.
    pub async fn status(
        &self,
        connection_id: u64,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &StatusParams,
    ) -> StatusResult {
        let principal = caller.as_ref();
        let fenced_out = self.engine.store().is_fenced_out();
        let lease_held = !fenced_out;
        let unavailable = |credential_id| StatusResult {
            ready: false,
            last_error_code: Some(ReadError::NotFound),
            lease_held,
            credential_id,
            record_version: None,
            stale_pending: None,
        };

        let (credential_id, incarnation, scoped, settings_read) =
            match (&params.handle, &params.credential_id) {
                // Overall readiness: ready iff we still hold write authority. No address to
                // authorize or rate-limit, and nothing to enumerate, so no lookup runs here.
                (None, None) => {
                    return StatusResult {
                        ready: !fenced_out,
                        last_error_code: None,
                        lease_held,
                        credential_id: None,
                        record_version: None,
                        // No address means no record, so there is no mark to report. Absent
                        // rather than false: this is overall daemon readiness, not a claim
                        // about any credential.
                        stale_pending: None,
                    };
                }
                (Some(handle), None) => {
                    // Rate-limit the handle probe before resolution (enumeration-sweep guard).
                    self.check_limiter(connection_id, handle).await;
                    let resolved = self
                        .engine
                        .store()
                        .resolve_handle_with_incarnation(handle)
                        .and_then(|(id, incarnation)| {
                            if transfer_key_fenced(&id, TransferKeyAccess::Handle) {
                                Err(StoreOpError::NotFound)
                            } else {
                                Ok((id, incarnation))
                            }
                        });
                    let (credential_id, incarnation) = match resolved {
                        Ok(resolved) => resolved,
                        Err(error) => {
                            return StatusResult {
                                last_error_code: Some(map_store_error(&error)),
                                ..unavailable(None)
                            }
                        }
                    };
                    (credential_id, incarnation, false, None)
                }
                (None, Some(credential_id)) => {
                    let incarnation = self
                        .engine
                        .store()
                        .consumer_credential_incarnation(credential_id);
                    // `_as` rather than the token-less helper: an enrolled consumer presents a
                    // bearer token and no principal the bus can vouch for, so without this it
                    // resolves to `Direct`, fails coverage, and gets the same `unavailable`
                    // body as a credential that does not exist -- indistinguishable from the
                    // enumeration guard doing its job.
                    let authorization = match self.authorize_scoped_for(
                        caller,
                        params.enrollment_token.as_deref(),
                        credential_id,
                        GrantOperation::Read,
                        TransferKeyUse::AnnounceVersion,
                        ScopedGrantCheck::Use,
                    ) {
                        Ok(authorization) => authorization,
                        Err(code) => {
                            return StatusResult {
                                last_error_code: Some(code),
                                ..unavailable(None)
                            };
                        }
                    };
                    let Ok(incarnation) = incarnation else {
                        return unavailable(None);
                    };
                    (
                        credential_id.clone(),
                        incarnation,
                        true,
                        authorization.settings_read,
                    )
                }
                // The route rejects a request with both addressing forms as `invalid_params`.
                // Preserve the non-enumerating status shape for direct callers of this surface.
                (Some(_), Some(_)) => return unavailable(None),
            };

        #[cfg(test)]
        self.run_incarnation_hook("status-admitted");
        match self.engine.store().meta(&credential_id).and_then(|meta| {
            if !meta.waiting_for_install && meta.incarnation.as_deref() == Some(&incarnation) {
                // A read refuses a credential whose renewal lost its new token, although
                // the record still says `active` until the next start.
                let lost = meta.state == credentials_core::store::RecordState::Active
                    && self.engine.renewal_lost(&credential_id)?;
                // Nor does a read serve a login that is over at its end by this clock.
                let mut meta = meta;
                meta.state = meta.state_at(self.engine.expiry_clock_ms());
                Ok((meta, lost))
            } else {
                Err(StoreOpError::NotFound)
            }
        }) {
            Ok((meta, renewal_lost)) => {
                if settings_read.is_some_and(|pin| {
                    !pin.matches(&incarnation, meta.record_version)
                        || self.token_key_denies_settings(&credential_id, &incarnation)
                }) {
                    return unavailable(None);
                }
                // The field is a LATENCY PREDICTOR for the next get, and the prediction
                // only has meaning when the next get will actually run. None of the seven
                // `UPDATE credentials SET state = ...` paths in the store clear
                // `stale_pending`, so a record that was marked stale by a consumer 401 and
                // then latched to `needs_reauth` (or quarantined) by a failed refresh still
                // carries `stale_pending = 1` on the column. Publishing that as the
                // prediction would say "next get pays seconds" for a call that fails fast
                // without an upstream exchange -- measured live on 2026-08-27, every four
                // hours for ~five minutes, until the re-seal writes state = 'active' and
                // stale_pending = 0 together.
                //
                // Non-Active => the next get performs no upstream exchange => FALSE.
                // Absent stays reserved for "this path could not see the record" and is
                // unchanged on the resolve and meta-fail arms below.
                let is_active = matches!(meta.state, credentials_core::store::RecordState::Active)
                    && !renewal_lost;
                StatusResult {
                    // A fenced-out daemon is not ready even for an Active credential.
                    ready: !fenced_out && is_active,
                    // Deliberately NOT folded into `ready`: a stale-marked record is still
                    // usable, it is merely expensive on the next read. Published only when
                    // Active; see the comment above for the bug this gates.
                    stale_pending: Some(if is_active { meta.stale_pending } else { false }),
                    last_error_code: match meta.state {
                        credentials_core::store::RecordState::NeedsReauth
                        | credentials_core::store::RecordState::Retired => {
                            Some(ReadError::NeedsReauth)
                        }
                        credentials_core::store::RecordState::Corrupt => Some(ReadError::Corrupt),
                        credentials_core::store::RecordState::Active => {
                            renewal_lost.then_some(ReadError::NeedsReauth)
                        }
                    },
                    lease_held,
                    credential_id: Some(credential_id.clone()),
                    record_version: Some(meta.record_version),
                }
            }
            // A credential-id request records the local reason while keeping its reply
            // indistinguishable from an uncovered principal's request.
            Err(error) => {
                if scoped {
                    self.record_scoped_refusal(
                        principal,
                        &credential_id,
                        match error {
                            StoreOpError::NotFound => ScopedReadRefusal::NotFound,
                            _ => ScopedReadRefusal::StoreError,
                        },
                    );
                }
                // A handle lookup already resolved the credential, so a later metadata
                // failure may safely include its id. For scoped lookups, omit the id on
                // failure so callers cannot distinguish a nonexistent credential from one
                // that exists but is outside their authorization scope.
                let mut status = unavailable(
                    (!scoped && !matches!(error, StoreOpError::NotFound)).then_some(credential_id),
                );
                if !scoped {
                    status.last_error_code = Some(map_store_error(&error));
                }
                status
            }
        }
    }

    /// The subc L3 health reply: return the PRECOMPUTED snapshot. This is the
    /// probe path, so it must be cheap and in-memory — it does NOT touch
    /// the store, keychain, or lease. The snapshot is kept current by
    /// [`Self::refresh_health_with_hub`] on a background cadence off this path.
    pub fn health_snapshot_for_probe(&self) -> HealthSnapshot {
        // Liveness is measured on the monotonic clock, LIVE on every probe (never
        // stored in the snapshot), so a wall-clock jump cannot fake a fresh refresher.
        let age = self
            .last_refresh
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .elapsed();
        self.health_snapshot_with_refresh_age(age)
    }

    /// How long this vault runs already.
    pub(crate) fn uptime(&self) -> Duration {
        self.started.elapsed()
    }

    #[cfg(test)]
    pub fn health_snapshot(&self) -> VaultHealth {
        self.health_snapshot_for_probe().vault
    }

    /// [`Self::health_snapshot_for_probe`] judged for a given time since the last completed
    /// refresh. Production passes the live monotonic age; tests pass ages exactly at
    /// and just past the stale limit, which a real clock cannot hit precisely.
    fn health_snapshot_with_refresh_age(&self, age: Duration) -> HealthSnapshot {
        // The lock guards a trivial clone with no await held; poisoning can only
        // happen if a refresher panicked mid-write, in which case the last-good
        // snapshot under the guard is still a valid read.
        let mut snapshot = self
            .health
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        // Liveness gate: if the refresher has not completed a scan within the stale
        // limit, it has wedged or died, and the cached snapshot is no longer
        // trustworthy — fail closed to `Failing` rather than keep reporting a
        // possibly-healthy frozen snapshot. This is what turns a silent refresher
        // death into an alert instead of a mask.
        if age > HEALTH_STALE_LIMIT {
            snapshot.vault.mark_refresher_stalled();
        }
        snapshot
    }

    /// Test seam: backdate the last-refresh clock so the probe's liveness gate treats
    /// the refresher as stalled, without a real 20s wait. Mirrors the `with_raw_conn`
    /// test-only discipline — not part of the production surface.
    #[cfg(test)]
    pub(crate) fn force_stale_refresher_for_test(&self) {
        *self.last_refresh.lock().unwrap_or_else(|p| p.into_inner()) =
            Instant::now() - HEALTH_STALE_LIMIT * 2;
    }

    /// Test seam: stamp the last refresh in the future so the probe reads it as just
    /// completed however long the test's own setup took. `Instant::elapsed` saturates
    /// at zero, so the liveness gate cannot trip. Without this, a test asserting a
    /// non-`Failing` status is a race against the stale limit on a loaded CI runner.
    #[cfg(test)]
    pub(crate) fn pin_fresh_refresher_for_test(&self) {
        *self.last_refresh.lock().unwrap_or_else(|p| p.into_inner()) =
            Instant::now() + Duration::from_secs(24 * 60 * 60);
    }

    /// Recompute the domain health from the store and store it as the new cached
    /// snapshot. Called OFF the probe path — at boot and on the background cadence —
    /// so the live store reads here never block a health.check reply. Stamps the
    /// last-refresh clock on success so the probe can detect a wedged/dead refresher.
    pub(crate) fn refresh_health_with_hub(&self, hub: Option<crate::hub_nats::HubHealthStatus>) {
        let fresh = Self::compute_health(&self.engine, hub, self.recovery_data_dir.as_deref());
        let over_at_end = fresh.vault.over_at_end;
        let before = std::mem::replace(
            &mut *self.health.lock().unwrap_or_else(|p| p.into_inner()),
            fresh,
        );
        // Nothing is written when a login reaches its end, or when a wrong clock is set right.
        // Those who show the state of a login or send it to other computers wait for writes,
        // so tell them. A write changes the number too, and then this is one wake more.
        if before.vault.over_at_end != over_at_end {
            self.engine.store().signal_clock_change();
        }
        *self.last_refresh.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
    }

    #[cfg(test)]
    pub fn refresh_health(&self) {
        self.refresh_health_with_hub(None);
    }

    /// Read everything that the health reply needs from the store, off the probe path.
    fn compute_health(
        engine: &RefreshEngine,
        hub: Option<crate::hub_nats::HubHealthStatus>,
        recovery_data_dir: Option<&Path>,
    ) -> HealthSnapshot {
        let store = engine.store();
        HealthSnapshot {
            vault: store.health_snapshot(),
            hub,
            sync_notice: sync_status::health_notice(store),
            sync_setting: sync_status::setting_detail(store),
            recovery_lock: recovery_data_dir
                .and_then(|dir| store.recovery_lock_health(dir).ok())
                .unwrap_or_default(),
        }
    }

    /// Run the per-connection limiter for one probe, keyed by `probe_key` (the
    /// presented handle — so the distinct-spread counts distinct handles probed,
    /// resolvable or not). On the FIRST anomaly crossing for a connection, raise a
    /// durable rate-anomaly audit alarm. The alarm is connection-scoped
    /// (`credential_id: None`): an enumeration sweep is about the CONNECTION's
    /// behavior, and the probed handles may not map to any real credential.
    async fn check_limiter(&self, connection_id: u64, probe_key: &str) {
        let admission = {
            let mut limiter = self.limiter.lock().await;
            if !self.route_counters_live(connection_id) {
                return;
            }
            limiter.admit(connection_id, probe_key, Instant::now())
        };
        // This writes an EVENT to the audit chain, not a state transition, and it is
        // correct that it does -- which is worth stating, because the sibling rule on
        // the invalidate path is the opposite and someone applying it here would break
        // this.
        //
        // There, a consumer repeating a report about an unchanged credential was
        // restating one fact, and each restatement appended to a log that can never be
        // trimmed; the fix was to require an actual state change. Here `first` is
        // per-connection and resets when the connection drops, so a reconnecting
        // sweeper does append a fresh entry per session -- deliberately. Two anomalous
        // sessions are two events, not one fact stated twice, and collapsing them
        // would hide exactly the pattern this detects: someone reconnecting to evade a
        // per-connection ceiling.
        //
        // The bound is that reaching it costs a real sweep (the ceilings are distinct
        // handles and fetch rate within a window), so entries track attacker effort
        // rather than being free to emit.
        // IT ALARMS AND DOES NOT REFUSE, and that is a decision rather than an omission.
        //
        // A flagged connection keeps being served. Refusing would make this surface a
        // denial-of-service lever pointed at a live consumer: the ceilings are heuristic,
        // a legitimate burst during an incident looks exactly like a sweep, and the
        // moment a consumer most needs credentials is the moment it fetches unusually.
        // An alarm a human can read is recoverable; a refusal is an outage.
        //
        // WHAT THAT LEAVES UNBOUNDED, so nobody meets it as a surprise: a GRANTED
        // consumer can drive `force_refresh` -- OR an oversized `min_ttl_ms`, which
        // reaches the same exchange through `is_stale` and is documented at
        // [`GetParams`] -- without limit, and each one is a real
        // upstream token exchange. For a `github_app` record that is a mint against a
        // vendor with its own rate limits, so one looping consumer can exhaust a budget
        // shared by every other holder of that App. The only bound today is an audit
        // entry nobody reads in real time.
        //
        // NOT the same hazard as an UNGRANTED caller reaching a mint, which cannot
        // happen here: a capability handle IS the grant, and resolution precedes every
        // fetch. This is a granted party misbehaving -- a different threat with a
        // different answer (revoke the handle), which is why the trade above still holds.
        if let Admission::Anomaly { first: true } = admission {
            let _ = self.engine.store().append_audit(&AuditRecord {
                op: AuditOp::FetchAnomaly,
                credential_id: None,
                payload_hash: None,
                actor: format!("conn-{}", connection_id as u16),
                alarm: Some(AlarmReason::FetchRateAnomaly),
            });
        }
    }

    pub(crate) fn set_live_routes(&self, routes: Arc<crate::RouteEpochs>) {
        assert!(self.live_routes.set(routes).is_ok());
    }

    /// Check while holding the counter lock. Teardown removes the epoch before it
    /// takes that lock to erase counters, so late work cannot bring them back.
    fn route_counters_live(&self, connection_id: u64) -> bool {
        self.live_routes
            .get()
            .is_none_or(|routes| routes.matches(connection_id as u16, (connection_id >> 16) as u32))
    }

    fn open_refusal_entry(&self, connection_id: u64) -> OpenRefusalEntry {
        let mut entries = self.open_refusals.lock().unwrap_or_else(|p| p.into_inner());
        // A late task can still resolve under its captured caller, but must not
        // recreate a map entry once teardown has retired its route epoch.
        if self.route_counters_live(connection_id) {
            Arc::clone(entries.entry(connection_id).or_default())
        } else {
            OpenRefusalEntry::default()
        }
    }

    fn count_open_refusal(&self, counter: &mut Option<(Instant, usize)>, connection_id: u64) {
        if self.route_counters_live(connection_id) {
            let entry = counter.get_or_insert_with(|| (Instant::now(), 0));
            if entry.0.elapsed() >= OPEN_REFUSAL_WINDOW {
                *entry = (Instant::now(), 0);
            }
            entry.1 += 1;
        }
    }

    #[cfg(test)]
    pub(crate) async fn route_counter_presence(&self, connection_id: u64) -> (bool, bool) {
        let has_open = match self.find_open_refusal_entry(connection_id) {
            Some(entry) => entry.lock().await.is_some(),
            None => false,
        };
        let has_fetch = self.limiter.lock().await.has_connection(connection_id);
        (has_fetch, has_open)
    }

    #[cfg(test)]
    pub async fn expire_open_window_for_test(&self, connection_id: u64) {
        if let Some(entry) = self.find_open_refusal_entry(connection_id) {
            if let Some((start, _)) = &mut *entry.lock().await {
                *start = Instant::now() - OPEN_REFUSAL_WINDOW;
            }
        }
    }

    #[cfg(test)]
    fn find_open_refusal_entry(&self, connection_id: u64) -> Option<OpenRefusalEntry> {
        self.open_refusals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&connection_id)
            .cloned()
    }

    /// Clear all old epoch keys before acknowledging a reused route channel.
    pub async fn drop_channel(&self, channel: u16) {
        self.open_refusals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|id, _| *id as u16 != channel);
        self.limiter.lock().await.drop_channel(channel);
    }

    /// Forget a closed connection's limiter state.
    pub async fn drop_connection(&self, connection_id: u64) {
        self.open_refusals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&connection_id);
        self.limiter.lock().await.drop_connection(connection_id);
    }
}

type OpenRefusalEntry = Arc<Mutex<Option<(Instant, usize)>>>;

fn open_refusal_limited(counter: &mut Option<(Instant, usize)>) -> bool {
    match *counter {
        Some((start, _)) if start.elapsed() >= OPEN_REFUSAL_WINDOW => {
            *counter = None;
            false
        }
        Some((_, count)) => count >= OPEN_REFUSAL_THRESHOLD,
        None => false,
    }
}

fn err(code: ReadError) -> GetOutcome {
    GetOutcome::Err {
        error: ErrorBody {
            code,
            class: code.class(),
        },
    }
}

/// A remote read's answer in the local `get_scoped` shape: a served token is the same
/// `GetResult` a local read returns, with the caller's id echoed. The token reply names
/// no server address, so a generic MCP copy's host comes from the address stored with
/// the copy.
fn remote_get_outcome(
    credential_id: &str,
    mcp_resource: Option<&str>,
    answer: crate::federation::RemoteAnswer,
    providers: &[credentials_core::store::RegisteredProvider],
) -> GetOutcome {
    match answer {
        crate::federation::RemoteAnswer::Served(get) => GetOutcome::Ok(GetResult {
            payload: get.payload,
            expires_at_ms: get.expires_at_ms,
            record_version: get.record_version,
            credential_id: Some(credential_id.to_string()),
            project_id: get.project_id,
            account_id: get.account_id,
            person_id: None,
            org_id: None,
            email: get.email,
            org_name: get.org_name,
            scoped_descriptor: ScopedDescriptor::for_scoped_read(
                credential_id,
                get.refresh_adapter.as_deref(),
                mcp_resource,
                None,
                providers,
            )
            .map(Box::new),
        }),
        crate::federation::RemoteAnswer::Refused(refusal) => GetOutcome::RemoteErr {
            error: refusal.body(),
        },
    }
}

/// Map a refused seal to its wire code. An unusable key or encryption failure is a
/// vault-side fault: `corrupt`, the same code `sign` uses for an unusable signing key.
fn map_seal_error(error: credentials_core::kem::SealError) -> ReadError {
    use credentials_core::kem::SealError;
    match error {
        SealError::TooLarge => ReadError::SealInputTooLarge,
        SealError::InvalidRecipient => ReadError::InvalidRecipientKey,
        SealError::UnusableKey | SealError::Failed => ReadError::Corrupt,
    }
}

/// Map a store error to a non-secret read code (fail-closed; never leaks detail).
///
/// WIDENING WHAT MAPS TO `NotFound` DELETES LIVE CONSUMER CONFIGURATION. A
/// consumer told `permanent` + `not_found` is entitled to conclude the credential
/// is gone and act on it: ck-quota reaps a dangling handle out of its own config
/// file on exactly that answer, on the strength of a guarantee this vault gave
/// them — that a vault OUTAGE can never produce it, because `resolve_handle`
/// returns `NotFound` only on a clean zero-row read.
///
/// So the catch-all's direction is load-bearing, and the edit that breaks it is a
/// tidy-up rather than a blunder: rewriting this match toward "an unknown id means
/// not found" is a reasonable simplification that silently inverts a cross-repo
/// promise. It is pinned by `an_unmapped_store_error_is_never_permanent`, which
/// exists because that mutation once left the entire workspace green.
pub(crate) fn map_store_error(e: &StoreOpError) -> ReadError {
    use credentials_core::envelope::EnvelopeError;
    match e {
        StoreOpError::NotFound => ReadError::NotFound,
        StoreOpError::NeedsReauth => ReadError::NeedsReauth,
        StoreOpError::CredentialMoving => ReadError::CredentialMoving,
        // A key-mismatch decrypt failure means the daemon's loaded master key no
        // longer matches this record — a master-key rotation landed (via the offline
        // CLI) while the daemon was running, so the daemon's key is stale. That is a
        // vault-locked condition from the consumer's view (back off; the daemon must
        // restart to pick up the new key), distinct from genuine record corruption.
        StoreOpError::Decrypt(EnvelopeError::KeyMismatch { .. }) => ReadError::VaultLocked,
        StoreOpError::Quarantined | StoreOpError::Corrupt(_) | StoreOpError::Decrypt(_) => {
            ReadError::Corrupt
        }
        _ => ReadError::RefreshFailed,
    }
}

/// Map an engine error to a non-secret read code.
fn map_engine_error(e: &EngineError) -> ReadError {
    match e {
        EngineError::Store(se) => map_store_error(se),
        EngineError::UnknownAdapter(_) => ReadError::RefreshUnsupported,
        // A definitively dead refresh token: the adapter already marked the record
        // needs_reauth (no rotation can recover it), so this is the AUTHORITATIVE
        // needs-reauth signal — surface it on THIS call, not the next. Returning a
        // transient RefreshFailed here would cost the consumer a wasted retry and
        // mislabel the signal; needs_reauth lets it pause for re-auth immediately.
        EngineError::RefreshFailed(
            RefreshError::InvalidGrant(_) | RefreshError::SubscriptionRequired,
        ) => ReadError::NeedsReauth,
        // Every other refresh failure (transport, decode, unexpected status,
        // entitlement) is transient/ambiguous and the record is left active ⇒ retry.
        EngineError::RefreshFailed(_) => ReadError::RefreshFailed,
    }
}

#[cfg(test)]
mod error_class_tests {
    use super::*;

    #[test]
    fn report_auth_failure_params_default_missing_reporter_source() {
        let params: ReportAuthFailureParams = serde_json::from_value(serde_json::json!({
            "handle": "ckh_example",
            "provider_status": 401,
            "record_version": 1
        }))
        .expect("legacy report payload remains valid");
        assert_eq!(params.reporter_source, None);
    }

    /// THE DOC'S CLASS-LESS REFUSAL SHAPE IS A STRUCTURAL FACT, SO PIN IT STRUCTURALLY.
    ///
    /// Section 1a tells consumers that a transport refusal carries no `class` and must be
    /// distinguished by frame type. That claim is only true while `subc_protocol::ErrorBody`
    /// has no class field — if a future protocol version adds one, the doc silently starts
    /// telling consumers to handle an absence that no longer occurs, and a consumer that
    /// built a frame-type branch on it carries dead code with no way to learn.
    ///
    /// The instrument is serialisation rather than reflection: serialise the real type and
    /// look at the emitted keys. That answers what goes ON THE WIRE, which is the subject,
    /// where a field list would answer what is in the struct.
    ///
    /// Written after a consumer spent an evening on a decode failure and I explained it
    /// with the wrong mechanism — the doc had never named this shape at all, so nothing
    /// was wrong in it and nothing pointed at it either.
    #[test]
    fn the_transport_refusal_shape_the_doc_describes_is_the_one_emitted() {
        let body = subc_protocol::ErrorBody::new("invalid_params", "params not decodable");
        let json = serde_json::to_value(&body).expect("serialisable");
        let object = json.as_object().expect("an object");

        assert!(
            !object.contains_key("class"),
            "section 1a of the wire contract tells consumers a transport refusal carries NO \
             class and must be distinguished by frame type. This body emitted one: {json}. \
             Either the protocol gained the field and the doc is now misleading, or this \
             producer is emitting something the doc does not describe."
        );
        assert!(
            object.contains_key("code"),
            "the doc's table says a transport refusal carries `code`, which is the only \
             thing a consumer has to act on there: {json}"
        );

        let doc = include_str!("../../../docs/wire-contract-v1.md");
        assert!(
            doc.contains("1a. Two refusal shapes"),
            "the section this test defends is gone from the doc, so the assertions above \
             now pin a shape nothing describes to consumers"
        );
    }

    /// The consumer-facing wire contract names EVERY error class, and no others.
    ///
    /// A document describing a wire surface is a claim that drifts silently: the class
    /// set is pinned in source by the test below, but a doc naming three of four
    /// classes reads as complete to the consumer who vendors it, and nothing fails.
    /// This joins the two — the doc's table cannot fall behind the enum, and a class
    /// deleted from the enum cannot linger in the doc.
    ///
    /// It does NOT check the prose, the remedies, or the code table; those are
    /// documentation and are checked by reading. It checks the one thing a consumer
    /// branches on.
    #[test]
    fn the_wire_contract_doc_names_every_error_class() {
        let doc = include_str!("../../../docs/wire-contract-v1.md");
        for class in ERROR_CLASS_WIRE_SET {
            assert!(
                doc.contains(class),
                "the wire contract doc does not name the `{class}` class, so a consumer \
                 vendoring it would branch on an incomplete set"
            );
        }
        // The byte-decoder refusal is an in-result verdict, distinct from the
        // transport invalid_params code; pin its literal code and class in both
        // the producer and the consumer-facing table.
        let encoding_body = ErrorBody {
            code: ReadError::MalformedEncoding,
            class: ReadError::MalformedEncoding.class(),
        };
        let emitted = serde_json::to_value(encoding_body).expect("encode error body");
        assert_eq!(
            emitted,
            serde_json::json!({
                "code": "malformed_encoding", "class": "permanent"
            })
        );
        let row = "| `malformed_encoding` | permanent | a `credential.sign` payload or a `credential.open` or `credential.seal` byte field failed strict standard base64 decoding |";
        assert_eq!(
            doc.matches(row).count(),
            1,
            "the table must pin exactly one malformed-encoding verdict"
        );
        // A code table may list invalid_params (the agent-secrets table does, to show
        // its full refusal set), but only as a transport Error. A row presenting it as
        // an in-result code with a class would tell consumers to branch on it there.
        // The listed sections are the exceptions: those operations really do answer
        // invalid_params in the result, and their tables are pinned against the live
        // code by their own sample tests.
        let section = |start: &str| {
            doc.split(start)
                .nth(1)
                .and_then(|rest| rest.split("\n## ").next())
                .unwrap_or_else(|| panic!("the contract has the section {start}"))
        };
        let in_result_tables = [
            section("### Module-secret refusals"),
            section("## 19a. Engram's recovery-copy key"),
            section("## 19b. Passkey recovery files"),
            section("## 19c. Desktop recovery-key creation"),
            section("## 19e. Desktop recovery-key import"),
            section("## 19f. Desktop password recovery files"),
            section("## 19i. Local recovery transfers (`recovery-key-transfer/v1`)"),
            section("## 20. `operator.op`"),
            section("## 21. `login.start`"),
            section("## 22. Desktop key creation"),
            section("### Phone changes: `manage.*`"),
        ];
        for row in doc
            .lines()
            .filter(|line| line.starts_with("| `invalid_params` |"))
            .filter(|line| !in_result_tables.iter().any(|table| table.contains(line)))
        {
            assert!(
                row.contains("transport Error"),
                "invalid_params is a transport Error, not an in-result code: {row}"
            );
        }
        // And the reverse: a class the doc names that the enum no longer emits would be
        // a consumer branching on something that can never arrive.
        for candidate in [
            "transient",
            "permanent",
            "auth_required",
            "context_overflow",
        ] {
            if doc.contains(&format!("| `{candidate}` |")) {
                assert!(
                    ERROR_CLASS_WIRE_SET.contains(&candidate),
                    "the doc's table names `{candidate}`, which this producer no longer \
                     emits — a consumer would carry a dead branch"
                );
            }
        }
    }

    /// Golden conformance: this producer's serde wire strings for `ErrorClass` match
    /// the pinned contract set exactly (order-independent, no extras, no misses). If a
    /// contract change ever alters the set, this fails loudly instead of drifting.
    #[test]
    fn error_class_wire_strings_match_pinned_set() {
        let all = [
            ErrorClass::Transient,
            ErrorClass::Permanent,
            ErrorClass::AuthRequired,
            ErrorClass::ContextOverflow,
        ];
        let mut emitted: Vec<String> = all
            .iter()
            .map(|c| {
                let s = serde_json::to_string(c).expect("serialize class");
                s.trim_matches('"').to_string()
            })
            .collect();
        emitted.sort_unstable();
        let mut pinned: Vec<String> = ERROR_CLASS_WIRE_SET.iter().map(|s| s.to_string()).collect();
        pinned.sort_unstable();
        assert_eq!(
            emitted, pinned,
            "ErrorClass wire strings drifted from the pinned contract set.\n\
             THIS CHANGE OBLIGES A CONSUMER-IMPACT ANNOUNCEMENT BEFORE IT SHIPS, for the \
             same reason the wire-key pins do, and the reason is sharper here: consumers \
             branch on CLASS and not on code, so the class set IS their control flow. A \
             conforming client handles an unknown class conservatively -- pausing rather \
             than rejecting -- which is the right failure but the WRONG BEHAVIOUR for any \
             new class whose remedy is reject-fast. They stay wrong until told. Announce \
             the class, its remedy, and whether it is retryable, THEN update this set."
        );
    }

    /// Golden conformance for the FRAME SHAPE, which the class-string test above does
    /// not cover and cannot: it pins the four `class` values while saying nothing about
    /// the envelope they arrive in. Rename `class` to `error_class`, move the error a
    /// level, drop `class` from the body, rename the outer `result` key, or wrap the
    /// body in a second envelope, and the class-string test stays green while every
    /// consumer breaks.
    ///
    /// WHY THIS EXISTS AT ALL: a consumer typed a decoder from the published contract,
    /// parsed a real error frame SUCCESSFULLY, and silently discarded `class` — serde
    /// drops unknown fields without complaint, so a decoder that ignores the field it
    /// was told to branch on looks identical to one that honours it. They then branched
    /// on `code` through a closed enum, which turns the first added code into a parse
    /// failure rather than an unknown-code branch. The outer `result` wrapper is the
    /// field they actually depend on for routing their decoder to the body, and neither
    /// their fixture nor this test pinned it before — it had two owners and no
    /// assertion. Neither is reachable from this side; what IS reachable is guaranteeing
    /// the bytes never move under them.
    ///
    /// Serialized through the REAL producer type rather than a hand-built `json!`, then
    /// wrapped through the same route-serialization helper used by `handle_read_request`
    /// for `credential.get` replies — so this pins the full on-wire frame
    /// `{"result":{"error":{...}}}`, not just the inner body.
    ///
    /// The literal below is the on-wire frame captured from a live daemon and handed to
    /// that consumer, who pinned it in their tree. Both directions now go red on drift.
    /// Written as a single JSON literal so the byte sequence can be quoted verbatim into
    /// the consumer's fixture rather than re-derived from a producer.
    #[test]
    fn error_frame_shape_is_pinned() {
        let inner = GetOutcome::Err {
            error: ErrorBody {
                code: ReadError::NotFound,
                class: ErrorClass::Permanent,
            },
        };
        let inner_value = serde_json::to_value(&inner).expect("serialize the error outcome");
        let got = crate::wrap_result(inner_value);

        // ORDER IS LOAD-BEARING, and this is the second version. Written with the
        // equality first, the specific checks below never ran: `assert_eq!` panics on any
        // difference, so dropping `class` reported "the frame shape drifted" and left the
        // reader to diff two blobs. The diagnostics existed only for the cases they could
        // not reach. Cheap, specific assertions must precede a broad one that subsumes
        // them, or they are decoration.
        assert!(
            got.get("result").is_some(),
            "the outer `result` wrapper vanished — every route reply in `handle_read_request` \
             is wrapped in `{{\"result\": ...}}`, so a consumer that decodes straight into \
             the inner shape would start receiving a different envelope than the one their \
             fixture pinned"
        );
        assert!(
            got["result"].get("error").is_some(),
            "the `error` body vanished from inside the wrapper — consumers route on this key"
        );
        assert!(
            got["result"]["error"].get("class").is_some(),
            "`class` vanished from the error body — the contract's branch-on-class rule \
             becomes unfollowable and consumers silently fall back to branching on `code`"
        );

        // The full on-wire frame, written as a single JSON literal so it is quotable
        // verbatim into a consumer's fixture. Keys and order are part of the contract —
        // serde serializes structs in field-declaration order, so `error`/`code`/`class`
        // appear in the order written here, and the route builder adds `result` last.
        // Renaming any of these keys, reordering them, or nesting deeper than this is a
        // contract change, not a refactor.
        let want = serde_json::json!({
            "result": {
                "error": {
                    "class": "permanent",
                    "code": "not_found"
                }
            }
        });

        assert_eq!(
            got, want,
            "the error frame shape drifted — consumers route on the outer `result` key, \
             branch on the inner `class`, and pin both. The whole frame is the contract."
        );

        // THE BYTES, pinned separately, because the assertion above cannot see them.
        //
        // `Value` equality is order-independent, which is correct for a SHAPE pin — a key
        // moving should not turn this red. But it means the test above is green for either
        // field order, and a consumer holding a byte-string fixture is not covered by it.
        //
        // The wire order is NOT this struct's declaration order. `ErrorBody` declares
        // `code` then `class`; the wire emits `class` then `code`, because the reply is
        // built through a `serde_json::Value` and `serde_json::Map` is a `BTreeMap` unless
        // the `preserve_order` feature is on — so keys ship alphabetically. Verified
        // against the running daemon from both sides of the wire, and reproduced in
        // isolation: the same struct serialized directly yields `code` first.
        //
        // That makes the current byte order ACCIDENTAL — it holds only while the reply
        // goes through a `Value`. Serializing the struct straight to bytes would flip it
        // with nothing to notice, so this assertion is what converts the accident into a
        // decision someone has to make deliberately.
        //
        // WHY IT IS WORTH A TEST AT ALL: the first consumer of this surface was handed a
        // literal transcribed from the struct declaration and told to quote it verbatim.
        // It did not match production. Deserialization did not care; a byte-comparing
        // fixture or a frame digest would have. The canonical bytes now live where someone
        // reading this test will copy the right ones.
        assert_eq!(
            serde_json::to_string(&got).expect("serialize the pinned frame"),
            r#"{"result":{"error":{"class":"permanent","code":"not_found"}}}"#,
            "the on-wire BYTES changed. Deserializing consumers are unaffected; any \
             consumer holding a byte-string fixture or hashing a frame is not. If this is \
             intentional, the canonical literal published to consumers has to move with it."
        );
    }

    /// An UNMAPPED store error degrades to a TRANSIENT code, never a permanent one.
    ///
    /// This is the property a cross-repo consumer's destructive behaviour rests on,
    /// which is why it is pinned separately from the classification table. A vault
    /// outage must not be able to surface as `not_found`: `resolve_handle` returns
    /// `NotFound` only on a clean zero-row read, and every other store failure has to
    /// land somewhere retryable. A consumer told `permanent` + `not_found` is entitled
    /// to conclude the credential is GONE and act on it -- ck-quota reaps a dangling
    /// handle from its config on exactly that answer.
    ///
    /// So the catch-all arm's DIRECTION is load-bearing. Measured: changing
    /// `_ => RefreshFailed` to `_ => NotFound` left the entire workspace green, and
    /// would have turned every unmapped store error into a permanent verdict that
    /// deletes live consumer configuration.
    ///
    /// The test asserts the direction rather than the specific code, because the
    /// contract that matters is "unknown failures are retryable", not which retryable
    /// arm they pick.
    #[test]
    fn an_unmapped_store_error_is_never_permanent() {
        // A store error with no explicit arm in `map_store_error`. Chosen because it is
        // an infrastructure failure -- exactly the outage shape a consumer must not read
        // as an absent credential.
        // `Store` is the underlying storage/backend error -- the actual outage shape,
        // and it has no explicit arm in `map_store_error`.
        let unmapped = StoreOpError::Store("disk went away".into());
        let code = map_store_error(&unmapped);
        assert_eq!(
            code.class(),
            ErrorClass::Transient,
            "an unmapped store error surfaced as {code:?} ({:?}). A consumer treats \
             permanent as 'this credential is gone' and acts destructively on it, so \
             the catch-all must degrade toward RETRY, never toward a verdict.",
            code.class()
        );

        // The positive control: a genuine zero-row read IS permanent, so the assertion
        // above is about the catch-all rather than about classification refusing
        // everything.
        assert_eq!(
            map_store_error(&StoreOpError::NotFound).class(),
            ErrorClass::Permanent,
            "a real not-found must stay permanent, or the guard above proves nothing"
        );
    }

    /// A member reading through the federation home must see the same code and class a
    /// local consumer sees for the same store or engine failure. The home keeps its own
    /// copy of the mapping (it is compiled where this module is not), so this pins the
    /// two together across every arm, the catch-all included.
    #[test]
    fn the_federation_home_maps_errors_exactly_as_the_local_read_surface() {
        use credentials_core::envelope::EnvelopeError;
        let wire = |code: ReadError| {
            (
                serde_json::to_value(code)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string(),
                serde_json::to_value(code.class())
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string(),
            )
        };
        let store_errors = || {
            vec![
                StoreOpError::NotFound,
                StoreOpError::NeedsReauth,
                StoreOpError::Quarantined,
                StoreOpError::Corrupt("bad".into()),
                StoreOpError::Decrypt(EnvelopeError::KeyMismatch {
                    envelope: credentials_core::key::KeyId::from_bytes(
                        [1; credentials_core::key::KEY_ID_LEN],
                    ),
                    key: credentials_core::key::KeyId::from_bytes(
                        [2; credentials_core::key::KEY_ID_LEN],
                    ),
                }),
                StoreOpError::Decrypt(EnvelopeError::Decrypt),
                StoreOpError::Store("disk went away".into()),
                StoreOpError::CasMismatch,
                StoreOpError::CredentialMoving,
            ]
        };
        for error in store_errors() {
            assert_eq!(
                crate::federation::ingress::store_error_wire(&error),
                wire(map_store_error(&error)),
                "{error:?}"
            );
        }
        let mut engine_errors: Vec<EngineError> =
            store_errors().into_iter().map(EngineError::Store).collect();
        engine_errors.extend([
            EngineError::UnknownAdapter("gone".into()),
            EngineError::RefreshFailed(RefreshError::InvalidGrant("dead".into())),
            EngineError::RefreshFailed(RefreshError::SubscriptionRequired),
            EngineError::RefreshFailed(RefreshError::Transport("down".into())),
        ]);
        for error in engine_errors {
            assert_eq!(
                crate::federation::ingress::engine_error_wire(&error),
                wire(map_engine_error(&error)),
                "{error:?}"
            );
        }
    }

    /// The wire body carries BOTH the producer detail (`code`) and the produced class.
    /// The class gives retry policy; the code remains available for the request-specific remedy.
    #[test]
    fn error_body_carries_consistent_class() {
        let out = err(ReadError::TtlUnsatisfiable);
        let json = serde_json::to_string(&out).expect("serialize outcome");
        assert!(
            json.contains("\"code\":\"ttl_unsatisfiable\""),
            "detail code missing: {json}"
        );
        assert!(
            json.contains("\"class\":\"context_overflow\""),
            "class tag missing: {json}"
        );
    }

    /// One row per `ReadError` variant: the exact wire code and class it serializes to.
    ///
    /// The list is written ONCE and expands into both the table and an exhaustive
    /// `match`, so a new variant does not compile until it has a row here.
    macro_rules! read_error_golden {
        ($($variant:ident => $code:literal, $class:literal;)*) => {
            const READ_ERROR_GOLDEN: &[(ReadError, &str, &str)] =
                &[$((ReadError::$variant, $code, $class)),*];
            #[allow(dead_code)]
            fn every_read_error_has_a_golden_row(error: ReadError) {
                match error {
                    $(ReadError::$variant => {})*
                }
            }
        };
    }

    read_error_golden! {
        NotFound => "not_found", "permanent";
        GrantRevocationsPending => "grant_revocations_pending", "transient";
        AccountLoginRequired => "account_login_required", "auth_required";
        NeedsReauth => "needs_reauth", "auth_required";
        RefreshUnsupported => "refresh_unsupported", "permanent";
        RefreshFailed => "refresh_failed", "transient";
        CredentialMoving => "credential_moving", "transient";
        StoreError => "store_error", "transient";
        VaultLocked => "vault_locked", "transient";
        Corrupt => "corrupt", "permanent";
        TooManyItems => "too_many_items", "context_overflow";
        ReportStatusNotCredentialDeath => "report_status_not_credential_death", "permanent";
        ConditionNotAdmitted => "condition_not_admitted", "permanent";
        ConditionStatusRefused => "condition_status_refused", "permanent";
        ConditionLinkRefused => "condition_link_refused", "permanent";
        TtlUnsatisfiable => "ttl_unsatisfiable", "context_overflow";
        ScopeUnsupported => "scope_unsupported", "permanent";
        RateLimited => "rate_limited", "transient";
        KindNotGettable => "kind_not_gettable", "permanent";
        KindNotSignable => "kind_not_signable", "permanent";
        SignPayloadTooLarge => "sign_payload_too_large", "context_overflow";
        ReservedPayloadPrefix => "reserved_payload_prefix", "permanent";
        KindNotOpenable => "kind_not_openable", "permanent";
        BusSealInfoDomain => "bus_seal_info_domain", "permanent";
        OpenFailed => "open_failed", "permanent";
        OpenRateLimited => "open_rate_limited", "transient";
        MalformedEncoding => "malformed_encoding", "permanent";
        SealInputTooLarge => "seal_input_too_large", "context_overflow";
        InvalidRecipientKey => "invalid_recipient_key", "permanent";
        SealRateLimited => "seal_rate_limited", "transient";
        PushSecretUnknown => "push_secret_unknown", "permanent";
    }

    /// `(code, class)` for every row of the "Codes you will see" table in the wire
    /// contract. Panics if the section or table cannot be found, so a reorganised doc
    /// fails loudly instead of yielding an empty table that checks nothing.
    fn doc_error_code_table(doc: &str) -> Vec<(String, String)> {
        let section = doc
            .split("### Codes you will see")
            .nth(1)
            .expect("wire contract lost its 'Codes you will see' section");
        let rows: Vec<(String, String)> = section
            .lines()
            .skip_while(|line| !line.starts_with('|'))
            .take_while(|line| line.starts_with('|'))
            .filter_map(|line| {
                let cells: Vec<&str> = line.split('|').map(str::trim).collect();
                let code = cells.get(1)?.strip_prefix('`')?.strip_suffix('`')?;
                Some((code.to_string(), cells.get(2)?.to_string()))
            })
            .collect();
        assert!(
            rows.len() >= 10,
            "the error-code table parsed to {} rows; the parser no longer matches the doc",
            rows.len()
        );
        rows
    }

    /// Every `ReadError` serializes to its pinned wire code and class, and the wire
    /// contract's code table agrees in both directions.
    ///
    /// The codes come from `serde(rename_all)`, so renaming a variant silently renames
    /// the wire string that consumers branch on. A previous rename of
    /// `RefreshUnsupported` and `VaultLocked` left the whole suite green. The literals
    /// below pin those strings, and the doc table is what consumers read.
    #[test]
    fn read_error_wire_codes_are_golden_and_match_the_doc_table() {
        for &(error, code, class) in READ_ERROR_GOLDEN {
            assert_eq!(
                serde_json::to_value(error).expect("serialize code"),
                serde_json::json!(code),
                "{error:?} changed its wire code"
            );
            let body = ErrorBody {
                code: error,
                class: error.class(),
            };
            assert_eq!(
                serde_json::to_value(body).expect("serialize body"),
                serde_json::json!({ "code": code, "class": class }),
                "{error:?} changed its wire body"
            );
        }

        let doc = include_str!("../../../docs/wire-contract-v1.md");
        let table = doc_error_code_table(doc);
        for &(error, code, class) in READ_ERROR_GOLDEN {
            let rows: Vec<&(String, String)> = table.iter().filter(|(c, _)| c == code).collect();
            assert_eq!(
                rows.len(),
                1,
                "docs/wire-contract-v1.md must list `{code}` ({error:?}) exactly once"
            );
            assert_eq!(
                rows[0].1, class,
                "the doc gives `{code}` a different class than the vault produces"
            );
        }

        // Codes in the wire contract's table that no ReadError produces must be
        // store-taxonomy refusals, and docs/wire-contract-v1.md must name each of them
        // in its "Codes from the admin write path" note under the table.
        let rule = credentials_core::provider_ids::ProviderIdRule::Charset;
        let store_errors = [
            StoreOpError::ApprovalStale,
            StoreOpError::InvalidCredentialId,
            StoreOpError::ConditionHomeOwned,
            StoreOpError::KindMismatch {
                credential_id: String::new(),
                stored_kind: credentials_core::record::CredentialKind::ApiKey,
            },
            StoreOpError::InvalidCategoryName,
            StoreOpError::InvalidServiceName {
                service: String::new(),
            },
            StoreOpError::ServiceInProviderCatalog {
                service: String::new(),
            },
            StoreOpError::InvalidPlanTier,
            StoreOpError::ChargeBasisOverrideNotAllowed,
            StoreOpError::InvalidProviderId {
                rule,
                value: String::new(),
            },
            StoreOpError::InvalidPrincipal,
            StoreOpError::HubAudienceReserved,
            StoreOpError::BackupAudienceReserved,
            StoreOpError::ComputerLinkAudienceReserved,
            StoreOpError::EnrollmentNameHasGrants {
                name: String::new(),
            },
        ];
        let store_codes: Vec<&str> = store_errors
            .iter()
            .filter_map(StoreOpError::wire_code)
            .collect();
        let elsewhere_note = doc
            .split("**Codes from the admin write path, not the read surface:**")
            .nth(1)
            .and_then(|rest| rest.split("\n\n").next())
            .expect("the doc must say which table codes come from the admin write path");
        // And the reverse: every store-taxonomy code reaches consumers through the admin
        // error envelope, so each needs a row in the table too.
        for error in &store_errors {
            let code = error.wire_code().expect("store-taxonomy code");
            let rows: Vec<_> = table.iter().filter(|(c, _)| c == code).collect();
            assert_eq!(
                rows.len(),
                1,
                "docs/wire-contract-v1.md must list `{code}` exactly once"
            );
            assert_eq!(
                Some(rows[0].1.as_str()),
                error.wire_class(),
                "the doc gives `{code}` a different class than the admin write path"
            );
        }
        for (code, _) in &table {
            if READ_ERROR_GOLDEN.iter().any(|&(_, c, _)| c == code) {
                continue;
            }
            assert!(
                store_codes.contains(&code.as_str()),
                "the doc lists `{code}`, which neither a ReadError nor a store-taxonomy \
                 refusal produces; a consumer would carry a dead branch"
            );
            assert!(
                elsewhere_note.contains(&format!("`{code}`")),
                "`{code}` is not a ReadError; the doc must name it as an admin-write code"
            );
        }
    }
}

#[cfg(test)]
mod list_scoped_tests {
    use super::*;
    use credentials_core::record::{RecordIdentity, RecordState};
    use credentials_core::store::{ReadGrant, ScopedListRow, SelectorKind};

    fn row(
        id: &str,
        categories: &[&str],
        state: RecordState,
        operations: &[GrantOperation],
        identity: Option<RecordIdentity>,
    ) -> ScopedListRow {
        ScopedListRow {
            same_key: None,
            scopes: None,
            signed_in_at_ms: None,
            shared_copy: false,
            resource: None,
            github_app: None,
            org_id: None,
            token_ends_at_ms: None,
            provider: credentials_core::catalog::provider(id).map(str::to_owned),
            incarnation: "0123456789abcdef0123456789abcdef".into(),
            plan_tier_observed_at_ms: None,
            plan_tier_since_ms: None,
            id: id.into(),
            categories: categories
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
            state,
            record_version: 7,
            operations: operations.to_vec(),
            identity,
            // The fixture mirrors a native Claude OAuth record, which is the case the
            // adapter field exists to separate from the three rows that merely SERVE
            // Anthropic models through their own protocols.
            refresh_adapter: Some("anthropic".to_owned()),
            provider_ids: Vec::new(),
            plan_tier: None,
            plan_tier_source: None,
            auth_method: None,
        }
    }

    fn grant(kind: SelectorKind, selector: &str, operation: GrantOperation) -> ReadGrant {
        ReadGrant {
            principal_kind: "reserved".into(),
            principal_id: "consumer".into(),
            selector_kind: kind,
            selector: selector.into(),
            operation,
            created_at_ms: 1,
        }
    }

    #[test]
    fn five_clause_scoped_coverage_table_is_total_and_ordered() {
        let row = |caller_active_grants,
                   covered,
                   id_exists,
                   holds_category_selector,
                   id_category_count| ScopedCoverage {
            caller_active_grants,
            covered,
            revocations_pending: false,
            settings_read: None,
            id_exists,
            holds_category_selector,
            id_category_count,
        };
        assert_eq!(
            classify_scoped_coverage(row(0, false, false, false, None)),
            Some(ScopedReadRefusal::NoGrant),
            "clause 1"
        );
        assert_eq!(
            classify_scoped_coverage(row(1, true, true, true, Some(1))),
            None,
            "clause 2"
        );
        assert_eq!(
            classify_scoped_coverage(row(1, false, false, true, Some(0))),
            Some(ScopedReadRefusal::NotFound),
            "clause 3 precedes uncategorized"
        );
        assert_eq!(
            classify_scoped_coverage(row(1, false, true, true, Some(0))),
            Some(ScopedReadRefusal::Uncategorized),
            "clause 4"
        );
        assert_eq!(
            classify_scoped_coverage(row(1, false, true, false, None)),
            Some(ScopedReadRefusal::NoGrant),
            "clause 5"
        );
    }

    fn scoped_row_with_adapter(id: &str, adapter: Option<&str>) -> ScopedListRow {
        ScopedListRow {
            same_key: None,
            scopes: None,
            signed_in_at_ms: None,
            shared_copy: false,
            resource: None,
            github_app: None,
            org_id: None,
            token_ends_at_ms: None,
            provider: credentials_core::catalog::provider(id).map(str::to_owned),
            incarnation: "0123456789abcdef0123456789abcdef".into(),
            plan_tier_observed_at_ms: None,
            plan_tier_since_ms: None,
            id: id.to_owned(),
            categories: vec!["llm-provider".to_owned()],
            state: RecordState::Active,
            record_version: 1,
            operations: vec![GrantOperation::Read],
            identity: None,
            refresh_adapter: adapter.map(str::to_owned),
            provider_ids: Vec::new(),
            plan_tier: None,
            plan_tier_source: None,
            auth_method: None,
        }
    }

    #[test]
    fn gateway_settings_override_catalog_and_registry_without_changing_ordinary_views() {
        let providers = vec![credentials_core::store::RegisteredProvider {
            service: "custom".into(),
            categories: vec![],
            provider_ids: vec![],
            created_at_ms: 1,
            hosts: vec!["api.example.com".into()],
            auth_header: Some("authorization".into()),
            auth_scheme: Some("bearer".into()),
            fusiform_provider_id: Some("openai".into()),
        }];
        let mut gateways = HashMap::new();
        // Real gateway ids cannot collide with catalog or registry services. These
        // projection-only rows force both collisions to pin descriptor precedence.
        for id in ["apikey:openai", "apikey:custom"] {
            let mut source = scoped_row_with_adapter(id, None);
            source.auth_method = Some(credentials_core::ListAuthMethod::Gateway);
            source.provider_ids = vec!["moonshotai-gw-x".into()];
            let gateway = credentials_core::StoredGatewaySettings {
                incarnation: source.incarnation.clone(),
                settings: credentials_core::GatewaySettings {
                    base_url: "http://[::1]:4000/v1".into(),
                    auth: credentials_core::GatewayAuth {
                        header: "x-portkey-api-key".into(),
                        scheme: "raw".into(),
                    },
                    headers: vec![],
                },
                host: "[::1]".into(),
                vendor: credentials_core::catalog::ModelVendor::Moonshot,
            };
            let snapshot = ScopedListSnapshot {
                rows: vec![source],
                grants: vec![],
            };
            let before = project_list_scoped_with_providers(
                snapshot.clone(),
                &providers,
                &HashMap::new(),
                HashMap::new(),
            );
            gateways.insert(id.into(), gateway);
            let after =
                project_list_scoped_with_providers(snapshot, &providers, &gateways, HashMap::new());
            assert_eq!(after.credentials[0].hosts, Some(vec!["[::1]".into()]));
            assert_eq!(after.credentials[0].serves, ["moonshot"]);
            assert_eq!(after.credentials[0].fusiform_provider_id, None);
            assert_ne!(after.view, before.view);
        }
        let ordinary = ScopedListSnapshot {
            rows: vec![scoped_row_with_adapter("apikey:brave", None)],
            grants: vec![],
        };
        assert_eq!(
            project_list_scoped_with_providers(
                ordinary.clone(),
                &providers,
                &gateways,
                HashMap::new()
            ),
            project_list_scoped_with_providers(
                ordinary,
                &providers,
                &HashMap::new(),
                HashMap::new()
            ),
        );
    }

    /// SERVES AND THE ADAPTER ANSWER DIFFERENT QUESTIONS, AND A CONSUMER NEEDS BOTH.
    ///
    /// Measured on the live vault: filtering `serves` for "anthropic" returns EIGHT rows,
    /// of which only five are Claude OAuth. `apikey:openrouter`, `antigravity:google` and
    /// `oauth:cursor` reach Anthropic models through their own APIs, so a consumer that
    /// sends one of those tokens to Anthropic's native endpoints sends a credential the
    /// endpoint cannot accept.
    ///
    /// The id spelling cannot substitute either, in BOTH directions: two of those three
    /// contain no "anthropic" anywhere, and `type == "oauth"` does not separate them
    /// because Antigravity and Cursor are OAuth too.
    ///
    /// Reported by the anthropic-auth seat after reading leg 5 of the live acceptance,
    /// where my own probe printed all eight under an "anthropic" filter.
    #[test]
    fn the_adapter_separates_native_anthropic_from_rows_that_merely_serve_anthropic() {
        let rows = project_list_scoped(ScopedListSnapshot {
            rows: vec![
                scoped_row_with_adapter("oauth:anthropic", Some("anthropic")),
                scoped_row_with_adapter("oauth:cursor", Some("cursor")),
                scoped_row_with_adapter("antigravity:google", Some("antigravity")),
                scoped_row_with_adapter("apikey:openrouter", None),
            ],
            grants: Vec::new(),
        });

        let adapter = |id: &str| -> Option<String> {
            rows.credentials
                .iter()
                .find(|row| row.id == id)
                .unwrap_or_else(|| panic!("no row for {id}"))
                .refresh_adapter
                .clone()
        };

        assert_eq!(adapter("oauth:anthropic").as_deref(), Some("anthropic"));
        // The three that serve Anthropic models and are NOT Claude OAuth.
        assert_eq!(adapter("oauth:cursor").as_deref(), Some("cursor"));
        assert_eq!(
            adapter("antigravity:google").as_deref(),
            Some("antigravity")
        );
        assert_eq!(
            adapter("apikey:openrouter"),
            None,
            "a static key speaks no refresh protocol, and absent is the honest answer"
        );

        let native: Vec<&str> = rows
            .credentials
            .iter()
            .filter(|row| row.refresh_adapter.as_deref() == Some("anthropic"))
            .map(|row| row.id.as_str())
            .collect();
        assert_eq!(
            native,
            vec!["oauth:anthropic"],
            "selecting on the adapter must yield ONLY native Claude OAuth"
        );
    }

    #[test]
    fn list_scoped_view_golden_vector_pins_every_framing_rule() {
        use credentials_core::list_auth_method::ListAuthMethod;
        let with_providers =
            |mut row: ScopedListRow, ids: &[&str], method: Option<ListAuthMethod>| {
                row.provider_ids = ids.iter().map(|id| (*id).to_string()).collect();
                row.auth_method = method;
                // Pin the list-view framing when no login host fact is present.
                row.refresh_adapter = None;
                row
            };
        let snapshot = ScopedListSnapshot {
            rows: vec![
                row(
                    "d-retired",
                    &[],
                    RecordState::Retired,
                    &[GrantOperation::Read],
                    None,
                ),
                with_providers(
                    row(
                        "apikey:openai",
                        &["llm-provider", "monitoring"],
                        RecordState::Active,
                        &[GrantOperation::Read, GrantOperation::Sign],
                        Some(RecordIdentity {
                            account_id: Some("acct".into()),
                            email: Some("a@example.test".into()),
                            org_name: Some("Example".into()),
                            ..Default::default()
                        }),
                    ),
                    &["aa", "bb"],
                    Some(ListAuthMethod::Oauth),
                ),
                row(
                    "e-non-opening-active",
                    &["llm-provider"],
                    RecordState::Active,
                    &[GrantOperation::Read],
                    None,
                ),
                // A sign-only row: provider ids but no auth method.
                with_providers(
                    row(
                        "b-needs-reauth",
                        &["llm-provider"],
                        RecordState::NeedsReauth,
                        &[GrantOperation::Sign],
                        None,
                    ),
                    &["cc"],
                    None,
                ),
                row(
                    "c-corrupt",
                    &["llm-provider"],
                    RecordState::Corrupt,
                    &[GrantOperation::Read],
                    None,
                ),
            ],
            grants: vec![
                grant(SelectorKind::Category, "llm-provider", GrantOperation::Sign),
                grant(SelectorKind::Exact, "", GrantOperation::Read),
            ],
        };
        let result = project_list_scoped(snapshot);
        assert_eq!(result.grants, result.grant_tuples.len());
        assert_eq!(
            result.view,
            "D2CalG28QGfnfZL4p9Sb/24UA7d+uWruQKqPROpdTCE=",
            "state/operation/selector enums are length-prefixed strings; lists carry counts; optionals carry presence bytes"
        );
        assert_eq!(result.credentials[0].id, "apikey:openai");
        assert!(result
            .credentials
            .iter()
            .all(|row| !row.operations.is_empty()));
    }

    #[test]
    fn list_scoped_view_is_injective_for_strings_and_optional_presence() {
        let base_grants = vec![grant(SelectorKind::Exact, "", GrantOperation::Read)];
        let left = project_list_scoped(ScopedListSnapshot {
            rows: vec![row(
                "a",
                &["bc"],
                RecordState::Active,
                &[GrantOperation::Read],
                None,
            )],
            grants: base_grants.clone(),
        });
        let right = project_list_scoped(ScopedListSnapshot {
            rows: vec![row(
                "ab",
                &["c"],
                RecordState::Active,
                &[GrantOperation::Read],
                None,
            )],
            grants: base_grants.clone(),
        });
        assert_ne!(left.view, right.view);

        let absent_then_empty = project_list_scoped(ScopedListSnapshot {
            rows: vec![row(
                "same",
                &[],
                RecordState::Active,
                &[GrantOperation::Read],
                Some(RecordIdentity {
                    account_id: None,
                    email: Some(String::new()),
                    org_name: None,
                    ..Default::default()
                }),
            )],
            grants: base_grants.clone(),
        });
        let empty_then_absent = project_list_scoped(ScopedListSnapshot {
            rows: vec![row(
                "same",
                &[],
                RecordState::Active,
                &[GrantOperation::Read],
                Some(RecordIdentity {
                    account_id: Some(String::new()),
                    email: None,
                    org_name: None,
                    ..Default::default()
                }),
            )],
            grants: base_grants,
        });
        assert_ne!(absent_then_empty.view, empty_then_absent.view);
    }

    #[test]
    fn grantless_view_is_the_constant_digest_of_two_empty_blocks() {
        let result = project_list_scoped(ScopedListSnapshot {
            rows: Vec::new(),
            grants: Vec::new(),
        });
        assert_eq!(result.credentials, []);
        assert_eq!(result.grants, 0);
        assert_eq!(result.grant_tuples, []);
        assert_eq!(result.view, "vGTW0lomfgTvnoZoEYxkS/nUmfm76KhATUyAQCXGpPY=");
    }

    /// The clients test themselves against this list, so that a member which wakes a watch is
    /// never dropped by accident. A new field does not compile here until it has a value,
    /// then fails this test until the list has it, and each client's test until the list
    /// says what that client does with it.
    #[test]
    fn list_scoped_members_are_all_in_the_list_the_clients_check() {
        use credentials_core::charge_basis::{ChargeAllowance, ChargeBasis, ChargeBasisSource};
        use credentials_core::store::{GitHubAppAttestation, ListedGitHubApp};
        let result = ListScopedResult {
            credentials: vec![ListScopedCredential {
                id: "oauth:example:work".into(),
                same_key: Some("89abcdef0123456789abcdef01234567".into()),
                provider: Some("example".into()),
                incarnation: "0123456789abcdef0123456789abcdef".into(),
                plan_tier_observed_at_ms: Some(1755000000001),
                plan_tier_since_ms: Some(1755000000002),
                condition: Some(ScopedCondition {
                    reason: "reauth_required".into(),
                    since_ms: 1755000000003,
                }),
                github_app: Some(ListedGitHubApp {
                    app_id: "321".into(),
                    slug: "example-app".into(),
                    attestation: Some(GitHubAppAttestation::Vault {
                        created_at_ms: 1755000000004,
                        agent: "agent_0000000000000001".into(),
                    }),
                }),
                categories: vec!["llm-provider".into()],
                credential_type: "oauth".into(),
                serves: vec!["anthropic".into()],
                refresh_adapter: Some("anthropic".into()),
                state: "active".into(),
                record_version: 7,
                operations: vec!["list".into(), "read".into()],
                account_id: Some("example-account".into()),
                person_id: Some("example-person".into()),
                email: Some("consumer@example.invalid".into()),
                org_name: Some("Example Org".into()),
                org_id: Some("example-org".into()),
                provider_ids: vec!["anthropic".into()],
                plan_tier: Some("max_5x".into()),
                plan_tier_source: Some("operator".into()),
                charge_basis: Some(ChargeBasis::MeteredApi),
                charge_basis_source: Some(ChargeBasisSource::Override),
                charge_allowance: Some(
                    ChargeAllowance::new("1000".into(), "request".into()).unwrap(),
                ),
                token_ends_at_ms: Some(1755000000005),
                auth_method: Some("oauth".into()),
                fusiform_provider_id: Some("anthropic".into()),
                hosts: Some(vec!["api.example.invalid".into()]),
                resource: Some("https://server.example.invalid/mcp".into()),
                scopes: Some(vec!["user:read".into()]),
                signed_in_at_ms: Some(1755000000006),
                shared_copy: Some(true),
            }],
            grants: 1,
            grant_tuples: vec![GrantTuple {
                selector_kind: "category".into(),
                selector: "llm-provider".into(),
                operation: "list".into(),
            }],
            view: "example-view".into(),
        };
        let members: serde_json::Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/list_scoped_members.json"
        ))
        .unwrap();
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            members["result"],
            "add the member to `result` in list_scoped_members.json, and to one list of each client"
        );
    }

    /// The view bytes for one row, assembled by hand rather than through the production
    /// helpers, so a frame that is skipped, reordered or pushed as `""` for an omitted
    /// value makes the digests differ. `provider_ids` (a u32 count, then each id
    /// string-framed) and then `auth_method` (an optional string) follow `org_name`.
    /// The static-key version extension follows all other row extensions.
    #[test]
    fn list_scoped_view_frames_provider_ids_then_auth_method_after_org_name() {
        fn u32_be(out: &mut Vec<u8>, value: u32) {
            out.extend_from_slice(&value.to_be_bytes());
        }
        fn string(out: &mut Vec<u8>, value: &str) {
            u32_be(out, value.len() as u32);
            out.extend_from_slice(value.as_bytes());
        }
        let credential = |provider_ids: &[&str], auth_method: Option<&str>| ListScopedCredential {
            same_key: None,
            scopes: None,
            signed_in_at_ms: None,
            shared_copy: None,
            resource: None,
            github_app: None,
            org_id: None,
            token_ends_at_ms: None,
            fusiform_provider_id: None,
            hosts: None,
            provider: None,
            incarnation: "0123456789abcdef0123456789abcdef".into(),
            plan_tier_observed_at_ms: None,
            plan_tier_since_ms: None,
            condition: None,
            id: "oauth:x".into(),
            categories: vec!["llm-provider".into()],
            credential_type: "oauth".into(),
            serves: Vec::new(),
            refresh_adapter: Some("anthropic".into()),
            state: "active".into(),
            record_version: 9,
            operations: vec!["read".into()],
            account_id: None,
            person_id: None,
            email: None,
            org_name: Some("Org".into()),
            provider_ids: provider_ids.iter().map(|id| (*id).to_string()).collect(),
            plan_tier: None,
            plan_tier_source: None,
            charge_basis: None,
            charge_basis_source: None,
            charge_allowance: None,
            auth_method: auth_method.map(str::to_string),
        };
        let expected =
            |provider_ids: &[&str], auth_method: Option<&str>, early: &[u8], extensions: &[u8]| {
                let mut bytes = b"claustrum.list_scoped.view.v1".to_vec();
                bytes.push(1);
                u32_be(&mut bytes, 1);
                string(&mut bytes, "oauth:x");
                u32_be(&mut bytes, 1);
                string(&mut bytes, "llm-provider");
                string(&mut bytes, "active");
                u32_be(&mut bytes, 1);
                string(&mut bytes, "read");
                bytes.push(0); // account_id absent
                bytes.push(0); // email absent
                bytes.push(1); // org_name present
                string(&mut bytes, "Org");
                u32_be(&mut bytes, provider_ids.len() as u32);
                for id in provider_ids {
                    string(&mut bytes, id);
                }
                match auth_method {
                    Some(method) => {
                        bytes.push(1);
                        string(&mut bytes, method);
                    }
                    None => bytes.push(0),
                }
                bytes.push(0); // plan_tier absent
                bytes.push(0); // plan_tier_source absent
                bytes.push(0); // provider absent
                string(&mut bytes, "0123456789abcdef0123456789abcdef");
                bytes.push(0); // tier observation time absent
                bytes.extend_from_slice(early);
                bytes.push(0); // Fusiform provider id absent
                bytes.push(0); // hosts absent
                bytes.extend_from_slice(extensions);
                bytes.push(2);
                u32_be(&mut bytes, 0);
                let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
                base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
            };

        for (provider_ids, auth_method) in [
            (&["aa", "bb"][..], Some("oauth")),
            (&[][..], None),
            (&["aa"][..], None),
            (&[][..], Some("apikey")),
        ] {
            assert_eq!(
                list_scoped_view(&[credential(provider_ids, auth_method)], &[]),
                expected(provider_ids, auth_method, &[], &[]),
                "provider_ids {provider_ids:?}, auth_method {auth_method:?}"
            );
        }
        for method in [Some("apikey"), Some("gateway")] {
            let mut key = credential(&[], method);
            key.refresh_adapter = None;
            // Exercise the order with both extensions set, even though static keys
            // normally do not carry a sign-in time.
            key.signed_in_at_ms = Some(42);
            key.record_version = 123;
            assert_eq!(
                list_scoped_view(std::slice::from_ref(&key), &[]),
                expected(
                    &[],
                    method,
                    &[],
                    b"\x0f\x00\x00\x00\x0242\x10\x00\x00\x00\x03123"
                ),
            );
        }
        let mut shared = credential(&[], Some("oauth"));
        let absent = list_scoped_view(std::slice::from_ref(&shared), &[]);
        shared.same_key = Some("89abcdef0123456789abcdef01234567".into());
        let present = list_scoped_view(std::slice::from_ref(&shared), &[]);
        assert_ne!(absent, present);
        assert_eq!(
            present,
            expected(
                &[],
                Some("oauth"),
                b"\x11\x00\x00\x00\x2089abcdef0123456789abcdef01234567",
                &[]
            )
        );
        shared.same_key = Some("fedcba9876543210fedcba9876543210".into());
        assert_ne!(present, list_scoped_view(&[shared], &[]));
        // A row with no ids, auth method or tier still carries their frames. Compare
        // against the layout before provider ids and auth methods were introduced,
        // which ended at `org_name`.
        assert_ne!(list_scoped_view(&[credential(&[], None)], &[]), {
            let mut bytes = b"claustrum.list_scoped.view.v1".to_vec();
            bytes.push(1);
            u32_be(&mut bytes, 1);
            string(&mut bytes, "oauth:x");
            u32_be(&mut bytes, 1);
            string(&mut bytes, "llm-provider");
            string(&mut bytes, "active");
            u32_be(&mut bytes, 1);
            string(&mut bytes, "read");
            bytes.extend_from_slice(&[0, 0, 1]);
            string(&mut bytes, "Org");
            bytes.push(2);
            u32_be(&mut bytes, 0);
            let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
            base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
        },);
        // The ids are a counted list: one id `ab` is not two ids `a`, `b`.
        assert_ne!(
            list_scoped_view(&[credential(&["ab"], None)], &[]),
            list_scoped_view(&[credential(&["a", "b"], None)], &[]),
        );
    }

    #[test]
    fn list_scoped_view_frames_plan_tier_presence_and_bytes_after_auth_method() {
        fn string(bytes: &mut Vec<u8>, value: &str) {
            bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
            bytes.extend_from_slice(value.as_bytes());
        }
        let mut source = row(
            "oauth:x",
            &[],
            RecordState::Active,
            &[GrantOperation::Read],
            None,
        );
        source.provider_ids = vec!["anthropic".into()];
        source.auth_method = Some(credentials_core::list_auth_method::ListAuthMethod::Oauth);
        source.refresh_adapter = Some("google".into());
        for (tier, origin) in [
            (None, None),
            (Some("max_5x"), Some("operator")),
            (Some("max_20x"), Some("detected")),
            (Some("max_20x"), Some("operator")),
            (Some("pro_200"), Some("detected")),
        ] {
            source.plan_tier = tier.map(str::to_owned);
            source.plan_tier_source = origin.map(str::to_owned);
            let result = project_list_scoped(ScopedListSnapshot {
                rows: vec![source.clone()],
                grants: Vec::new(),
            });
            let mut bytes = b"claustrum.list_scoped.view.v1".to_vec();
            bytes.push(1);
            bytes.extend_from_slice(&1u32.to_be_bytes());
            string(&mut bytes, "oauth:x");
            bytes.extend_from_slice(&0u32.to_be_bytes()); // categories
            string(&mut bytes, "active");
            bytes.extend_from_slice(&1u32.to_be_bytes());
            string(&mut bytes, "read");
            bytes.extend_from_slice(&[0, 0, 0]); // identity absent
            bytes.extend_from_slice(&1u32.to_be_bytes());
            string(&mut bytes, "anthropic");
            bytes.push(1);
            string(&mut bytes, "oauth");
            match tier {
                Some(tier) => {
                    bytes.push(1);
                    string(&mut bytes, tier);
                }
                None => bytes.push(0),
            }
            match origin {
                Some(origin) => {
                    bytes.push(1);
                    string(&mut bytes, origin);
                }
                None => bytes.push(0),
            }
            bytes.push(0); // provider absent
            string(&mut bytes, "0123456789abcdef0123456789abcdef");
            bytes.push(0); // tier observation time absent
            bytes.push(0); // Fusiform provider id absent
            bytes.push(0); // hosts absent
            bytes.push(2);
            bytes.extend_from_slice(&0u32.to_be_bytes()); // grants
            let expected = base64::engine::general_purpose::STANDARD
                .encode(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref());
            assert_eq!(result.view, expected, "plan tier {tier:?}");
            let wire = serde_json::to_value(&result.credentials[0]).unwrap();
            if let Some(tier) = tier {
                assert_eq!(wire["plan_tier"], tier);
                assert_eq!(wire["plan_tier_source"], origin.unwrap());
            } else {
                assert!(wire.get("plan_tier").is_none());
                assert!(wire.get("plan_tier_source").is_none());
            }
        }
    }

    #[test]
    fn inventory_projects_each_credential_with_one_catalog_lookup() {
        use credentials_core::catalog::take_catalog_lookups;
        let registered = credentials_core::store::RegisteredProvider {
            service: "custom".into(),
            categories: vec![],
            provider_ids: vec![],
            created_at_ms: 1,
            hosts: vec!["localhost".into()],
            auth_header: Some("authorization".into()),
            auth_scheme: Some("bearer".into()),
            fusiform_provider_id: Some("custom-card".into()),
        };
        for (id, card, hosts) in [
            (
                "apikey:openai:work",
                Some("openai"),
                Some(vec!["api.openai.com".into()]),
            ),
            (
                "apikey:custom:work",
                Some("custom-card"),
                Some(vec!["localhost".into()]),
            ),
            ("apikey:unknown", None, None),
        ] {
            let snapshot = ScopedListSnapshot {
                rows: vec![row(
                    id,
                    &[],
                    RecordState::Active,
                    &[GrantOperation::Read],
                    None,
                )],
                grants: vec![],
            };
            take_catalog_lookups();
            let result = project_list_scoped_with_providers(
                snapshot,
                std::slice::from_ref(&registered),
                &HashMap::new(),
                HashMap::new(),
            );
            let listed = &result.credentials[0];
            assert_eq!(listed.fusiform_provider_id.as_deref(), card);
            assert_eq!(listed.hosts, hosts);
            assert_eq!(take_catalog_lookups(), 1, "{id}");
        }
        let id = "apikey:openai-gw-local";
        let snapshot = ScopedListSnapshot {
            rows: vec![row(
                id,
                &[],
                RecordState::Active,
                &[GrantOperation::Read],
                None,
            )],
            grants: vec![],
        };
        let gateways = HashMap::from([(
            id.to_string(),
            credentials_core::StoredGatewaySettings {
                incarnation: snapshot.rows[0].incarnation.clone(),
                settings: credentials_core::gateway::GatewaySettings {
                    base_url: "http://localhost:4000".into(),
                    auth: credentials_core::gateway::GatewayAuth {
                        header: "authorization".into(),
                        scheme: "bearer".into(),
                    },
                    headers: vec![],
                },
                host: "localhost".into(),
                vendor: credentials_core::catalog::ModelVendor::OpenAI,
            },
        )]);
        take_catalog_lookups();
        let result = project_list_scoped_with_providers(snapshot, &[], &gateways, HashMap::new());
        let listed = &result.credentials[0];
        assert_eq!(listed.fusiform_provider_id, None);
        assert_eq!(listed.hosts, Some(vec!["localhost".into()]));
        assert_eq!(listed.serves, ["openai"]);
        assert_eq!(take_catalog_lookups(), 0);
    }

    #[test]
    fn list_scoped_fusiform_ids_project_catalog_and_registry_without_deriving_routing_ids() {
        use credentials_core::store::RegisteredProvider;
        let mut providers = vec![RegisteredProvider {
            service: "custom".into(),
            categories: vec![],
            provider_ids: vec!["unrelated-route".into()],
            created_at_ms: 1,
            hosts: vec![],
            auth_header: None,
            auth_scheme: None,
            fusiform_provider_id: Some("anthropic".into()),
        }];
        let cases = [
            ("apikey:openai:work", Some("openai")),
            ("apikey:firepass", Some("fireworks-fire-pass")),
            ("apikey:brave", Some("brave")),
            ("apikey:exa", Some("exa")),
            ("apikey:firecrawl", Some("firecrawl")),
            ("apikey:jina", Some("jina")),
            ("apikey:kagi", Some("kagi")),
            ("apikey:parallel", Some("parallel")),
            ("apikey:searxng", Some("searxng")),
            ("apikey:tavily", Some("tavily")),
            ("apikey:tinyfish", Some("tinyfish")),
            ("oauth:openai", None),
            ("manual:custom", None),
            ("apikey:custom:work", Some("anthropic")),
            ("apikey:unregistered", None),
        ];
        let snapshot = || ScopedListSnapshot {
            rows: cases
                .iter()
                .map(|(id, _)| {
                    let mut source =
                        row(id, &[], RecordState::Active, &[GrantOperation::Read], None);
                    source.provider_ids = vec!["stored-route".into()];
                    source
                })
                .collect(),
            grants: vec![],
        };
        let result = project_list_scoped_with_providers(
            snapshot(),
            &providers,
            &HashMap::new(),
            HashMap::new(),
        );
        for (id, expected) in cases {
            let credential = result.credentials.iter().find(|row| row.id == id).unwrap();
            assert_eq!(credential.fusiform_provider_id.as_deref(), expected, "{id}");
            assert_eq!(credential.provider_ids, ["stored-route"], "{id}");
        }
        let custom = result
            .credentials
            .iter()
            .find(|row| row.id == "apikey:custom:work")
            .unwrap();
        assert_eq!(custom.hosts, None, "an id does not require a descriptor");
        providers[0].fusiform_provider_id = None;
        let cleared = project_list_scoped_with_providers(
            snapshot(),
            &providers,
            &HashMap::new(),
            HashMap::new(),
        );
        assert_eq!(
            cleared
                .credentials
                .iter()
                .find(|row| row.id == "apikey:custom:work")
                .unwrap()
                .fusiform_provider_id,
            None
        );
        assert_ne!(
            cleared.view, result.view,
            "an id-only registry change changes the view"
        );
    }

    #[test]
    fn list_scoped_view_frames_fusiform_id_then_hosts_after_plan_observation() {
        fn string(bytes: &mut Vec<u8>, value: &str) {
            bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
            bytes.extend_from_slice(value.as_bytes());
        }
        let mut source = row(
            "apikey:framing",
            &[],
            RecordState::Active,
            &[GrantOperation::Read],
            None,
        );
        source.plan_tier_observed_at_ms = Some(42);
        let result = project_list_scoped(ScopedListSnapshot {
            rows: vec![source],
            grants: Vec::new(),
        });
        let mut credential = result.credentials[0].clone();
        let mut views = std::collections::BTreeSet::new();
        for fusiform_id in [None, Some("openai"), Some("anthropic")] {
            credential.fusiform_provider_id = fusiform_id.map(str::to_owned);
            for hosts in [
                None,
                Some(vec![]),
                Some(vec!["ab"]),
                Some(vec!["a", "b"]),
                Some(vec!["b", "a"]),
            ] {
                credential.hosts = hosts
                    .as_ref()
                    .map(|hosts| hosts.iter().map(|host| (*host).to_owned()).collect());
                // Assemble the entire frame independently: the two new slots follow the
                // observation time, and an absent host list is not a present empty list.
                let mut bytes = b"claustrum.list_scoped.view.v1".to_vec();
                bytes.push(1);
                bytes.extend_from_slice(&1u32.to_be_bytes());
                string(&mut bytes, "apikey:framing");
                bytes.extend_from_slice(&0u32.to_be_bytes()); // categories
                string(&mut bytes, "active");
                bytes.extend_from_slice(&1u32.to_be_bytes());
                string(&mut bytes, "read");
                bytes.extend_from_slice(&[0, 0, 0]); // identity
                bytes.extend_from_slice(&0u32.to_be_bytes()); // routing provider ids
                bytes.extend_from_slice(&[0, 0, 0, 0]); // auth method, tier, source, provider
                string(&mut bytes, "0123456789abcdef0123456789abcdef");
                bytes.push(1);
                string(&mut bytes, "42");
                let extension_at = bytes.len();
                match fusiform_id {
                    None => bytes.push(0),
                    Some(id) => {
                        bytes.push(1);
                        string(&mut bytes, id);
                    }
                }
                match &hosts {
                    None => bytes.push(0),
                    Some(hosts) => {
                        bytes.push(1);
                        bytes.extend_from_slice(&(hosts.len() as u32).to_be_bytes());
                        for host in hosts {
                            string(&mut bytes, host);
                        }
                    }
                }
                bytes.push(2);
                bytes.extend_from_slice(&0u32.to_be_bytes()); // grants
                let expected = base64::engine::general_purpose::STANDARD
                    .encode(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref());
                let view = list_scoped_view(std::slice::from_ref(&credential), &[]);
                assert_eq!(
                    view, expected,
                    "Fusiform id {fusiform_id:?}, hosts {hosts:?}"
                );
                assert!(serde_json::to_value(&credential)
                    .unwrap()
                    .get("plan_tier_since_ms")
                    .is_none());
                credential.plan_tier_since_ms = Some(12);
                let dated = list_scoped_view(std::slice::from_ref(&credential), &[]);
                assert_ne!(dated, expected, "setting an effective start moves the view");
                assert_eq!(
                    serde_json::to_value(&credential).unwrap()["plan_tier_since_ms"],
                    12
                );
                credential.plan_tier_since_ms = Some(13);
                assert_ne!(
                    list_scoped_view(std::slice::from_ref(&credential), &[]),
                    dated
                );
                credential.plan_tier_since_ms = None;
                assert_eq!(
                    list_scoped_view(std::slice::from_ref(&credential), &[]),
                    expected,
                    "clearing the date restores the independently assembled pre-date digest"
                );
                credential.condition = Some(ScopedCondition {
                    reason: "provider_ineligible".into(),
                    since_ms: 17,
                });
                for date in [None, Some(12)] {
                    credential.plan_tier_since_ms = date;
                    let mut extended = bytes[..extension_at].to_vec();
                    if date.is_some() {
                        extended.extend_from_slice(b"\x03\x00\x00\x00\x0212");
                    }
                    extended.extend_from_slice(
                        b"\x04\x00\x00\x00\x13provider_ineligible\x00\x00\x00\x0217",
                    );
                    extended.extend_from_slice(&bytes[extension_at..]);
                    let expected = base64::engine::general_purpose::STANDARD
                        .encode(ring::digest::digest(&ring::digest::SHA256, &extended).as_ref());
                    assert_eq!(
                        list_scoped_view(std::slice::from_ref(&credential), &[]),
                        expected
                    );
                }
                credential.condition = None;
                credential.plan_tier_since_ms = None;
                assert!(views.insert(view), "every id/host frame must be distinct");
                let wire = serde_json::to_value(&credential).unwrap();
                if let Some(id) = fusiform_id {
                    assert_eq!(wire["fusiform_provider_id"], id);
                } else {
                    assert!(wire.get("fusiform_provider_id").is_none());
                }
                if let Some(hosts) = hosts {
                    assert_eq!(wire["hosts"], serde_json::json!(hosts));
                } else {
                    assert!(wire.get("hosts").is_none());
                }
            }
        }
    }

    /// `project_list_scoped` carries the store's provider ids onto every row and the
    /// auth method only where the store derived one, as the wire spelling.
    #[test]
    fn projection_carries_provider_ids_on_every_row_and_auth_method_only_when_present() {
        use credentials_core::list_auth_method::ListAuthMethod;
        let mut read_row = row(
            "a-read",
            &[],
            RecordState::Active,
            &[GrantOperation::Read],
            None,
        );
        read_row.provider_ids = vec!["aa".into(), "bb".into()];
        read_row.plan_tier = Some("pro_200".into());
        read_row.auth_method = Some(ListAuthMethod::Chatgpt);
        let mut sign_row = row(
            "b-sign",
            &[],
            RecordState::Active,
            &[GrantOperation::Sign],
            None,
        );
        sign_row.provider_ids = vec!["cc".into()];
        let result = project_list_scoped(ScopedListSnapshot {
            rows: vec![sign_row, read_row],
            grants: Vec::new(),
        });
        assert_eq!(result.credentials[0].provider_ids, ["aa", "bb"]);
        assert_eq!(
            result.credentials[0].auth_method.as_deref(),
            Some("chatgpt")
        );
        assert_eq!(result.credentials[1].provider_ids, ["cc"]);
        assert_eq!(result.credentials[1].auth_method, None);

        let wire = serde_json::to_value(&result.credentials).unwrap();
        assert_eq!(wire[0]["provider_ids"], serde_json::json!(["aa", "bb"]));
        assert_eq!(wire[0]["auth_method"], "chatgpt");
        assert_eq!(wire[0]["plan_tier"], "pro_200");
        assert!(
            wire[1].get("plan_tier").is_none(),
            "sign-only tier must be omitted"
        );
        assert_eq!(wire[1]["provider_ids"], serde_json::json!(["cc"]));
        assert!(
            wire[1].as_object().unwrap().get("auth_method").is_none(),
            "an underived auth method is omitted, not null: {wire}"
        );

        let empty = project_list_scoped(ScopedListSnapshot {
            rows: vec![row(
                "c-empty",
                &[],
                RecordState::Active,
                &[GrantOperation::Read],
                None,
            )],
            grants: Vec::new(),
        });
        let wire = serde_json::to_value(&empty.credentials).unwrap();
        assert_eq!(
            wire[0]["provider_ids"],
            serde_json::json!([]),
            "an empty set is sent as [], never omitted"
        );
    }
}

#[cfg(test)]
mod health_staleness_tests {
    use super::*;
    use crate::limiter::Caps;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::key::{MasterKey, MASTER_KEY_LEN};
    use credentials_core::record::{CredentialKind, VaultRecord};
    use credentials_core::store::EncryptedStore;
    use credentials_core::test_support::open_ready_sqlite;
    use credentials_core::test_support::TestTempDir;

    /// A surface over a healthy vault holding one active credential, so the
    /// snapshot is `Ok` and only the staleness gate can turn it `Failing`.
    fn healthy_surface() -> (ReadSurface, TestTempDir) {
        let root = TestTempDir::new(format!("ck-health-stale-{}", std::process::id()));
        let descriptor = StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let store = open_ready_sqlite(&descriptor).expect("open");
        EncryptedStore::migrate(&store).expect("migrate");
        let store = EncryptedStore::open(store, MasterKey::from_bytes([3; MASTER_KEY_LEN]))
            .expect("open vault");
        store
            .create(
                "apikey:active",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None),
            )
            .expect("create");
        let http = Arc::new(crate::test_support::NoHttp);
        let engine = Arc::new(RefreshEngine::new(Arc::new(store), Vec::new(), http));
        (
            ReadSurface::new(engine, FetchLimiter::new(Caps::default())),
            root,
        )
    }

    /// A refresh exactly `HEALTH_STALE_LIMIT` old is still trusted; one a nanosecond
    /// older marks the refresher stalled and fails the snapshot closed.
    #[test]
    fn a_refresh_exactly_at_the_stale_limit_is_trusted_and_one_tick_past_is_stalled() {
        let (surface, _root) = healthy_surface();

        let at_limit = surface
            .health_snapshot_with_refresh_age(HEALTH_STALE_LIMIT)
            .vault;
        assert!(
            !at_limit.refresher_stalled,
            "a refresh exactly at the stale limit is not stalled"
        );
        assert_ne!(
            at_limit.status,
            credentials_core::health::VaultHealthStatus::Failing
        );

        let past_limit = surface
            .health_snapshot_with_refresh_age(HEALTH_STALE_LIMIT + Duration::from_nanos(1))
            .vault;
        assert!(
            past_limit.refresher_stalled,
            "a refresh one tick past the stale limit is stalled"
        );
        assert_eq!(
            past_limit.status,
            credentials_core::health::VaultHealthStatus::Failing
        );
    }
}
