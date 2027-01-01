//! Sealed static-key transfers: how a static credential (an API key, a DSN, a cookie,
//! an opaque blob) moves from one member's vault to another's.
//!
//! The sending vault encrypts the record to a key only the receiving vault holds (HPKE
//! Auth mode, sealed with its own transfer key, under [`TRANSFER_INFO`]), both sides
//! audit it, and the operator confirms on both ends. A rotating login never moves
//! this way: [`transfer_eligibility`] is the one record allowlist both ends apply.
//! The sender also refuses gateway credentials, whose settings stay in their vault.
//!
//! What is here, in the order a transfer meets it:
//!
//! - **Send** ([`Transfers::send`]): look up the receiver's announced key, build and
//!   seal the versioned body once under a fresh transfer id, then commit the outgoing
//!   row and its `transfer_out` audit row in one transaction BEFORE any delivery. A
//!   failed commit sends nothing; a crash after it leaves a row that
//!   [`Transfers::resume`] redelivers byte for byte, never re-sealed.
//! - **Deliver** ([`deliver`], reached only through the home's federation channel):
//!   pairing and grant, then dedup on (sender, SHA-256 over `enc || ciphertext`)
//!   before anything is opened or bounded, then size, then queue, then open and check
//!   the aad, then receive-side validation, then the pending row, indexed by the
//!   transfer id from the authenticated aad.
//! - **Receive, accept, reject** on the receiver: accept opens the envelope again
//!   against the stored sender's announced key and writes the record, its categories,
//!   its provider ids, the accepted marker and `transfer_in` in one transaction.
//! - **Recovery** ([`Transfers::replace_transfer_key`]): replacing a transfer key found
//!   off `Active` rejects every pending transfer and abandons every outgoing one in
//!   the same transaction, because nothing sealed under the old key can open again.
//!
//! This file is compiled into the daemon and into the test-only library, so it depends
//! on nothing in the daemon outside `federation`.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use credentials_core::audit::{AuditCtx, AuditOp, AuthEventKind};
use credentials_core::federation::{
    is_lower_hex_16_bytes, is_vault_transfer_id, valid_member_id, IncomingInsert, IncomingTransfer,
    IncomingTransferState, MemberGrantOperation, NewIncomingTransfer, NewOutgoingTransfer,
    OutgoingTransfer, OutgoingTransferState, SealedTransfer, TransferAcceptOutcome,
    TransferAcceptance, TransferKeyRecovery, REJECT_BODY_INVALID, REJECT_BY_OPERATOR,
    REJECT_REMOTE_SEAL_INVALID, VAULT_TRANSFER_ID,
};
use credentials_core::plan_detection::DetectedPlan;
use credentials_core::record::{CredentialKind, RecordIdentity, RecordState, VaultRecord};
use credentials_core::secret::Secret;
use credentials_core::store::{AuthEventPrincipal, AuthObservation, EncryptedStore, StoreOpError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::ingress::{
    callosum_lookup, lookup_paired_device, lookup_peer_transfer_key, Lookup, PeerKey,
    OP_TRANSFER_DELIVER,
};
use super::outbound::{
    is_permanent_callosum_class, management_surface, OutboundClient, OutboundError, RouteCall,
    ADMIN_OP_BUDGET,
};
use super::remote_read::fed_provider_module;

/// The HPKE `info` of a transfer envelope. A token reply uses a different literal, so
/// neither can ever be opened as the other.
pub const TRANSFER_INFO: &[u8] = b"cortexkit/claustrum/transfer/v1";

/// The transfer body's schema version. A body with any other version is refused.
pub const TRANSFER_BODY_VERSION: u32 = 1;

/// The AEAD tag ChaCha20-Poly1305 adds to every ciphertext: a ciphertext longer than
/// the plaintext cap plus this carries a body over the cap.
const AEAD_TAG_LEN: usize = 16;

/// The `auth_events` subject for a delivery refused before it names a credential.
const DELIVERY_SUBJECT: &str = "federation.transfer_deliver";

/// The longest receiver code this vault repeats in a report or stores on a row. A
/// longer or stranger code is reported as `unrecognised`, so a peer cannot write text
/// here.
const MAX_REPLY_CODE_LEN: usize = 48;

/// Prepare the key and public-key announce without changing federation identity or mapping.
pub fn ensure_transfer_key(store: &EncryptedStore, actor: &str) -> Result<bool, StoreOpError> {
    ensure_transfer_key_approved(
        store,
        actor,
        credentials_core::admin_approval::ApprovalGuard::EXEMPT,
    )
}

pub(crate) fn ensure_transfer_key_approved(
    store: &EncryptedStore,
    actor: &str,
    approval: credentials_core::admin_approval::ApprovalGuard<'_>,
) -> Result<bool, StoreOpError> {
    let created = match store.meta(VAULT_TRANSFER_ID) {
        Ok(_) => false,
        Err(StoreOpError::NotFound) => {
            let pem = credentials_core::kem::generate_key().map_err(|e| {
                StoreOpError::Encode(format!("transfer key generation failed: {e}"))
            })?;
            store.create_audited_approved(
                VAULT_TRANSFER_ID,
                &VaultRecord::new_static(
                    CredentialKind::KemKey,
                    "operator",
                    pem.into_bytes(),
                    None,
                ),
                AuditCtx::route_admin(AuditOp::Put, actor),
                approval,
            )?;
            true
        }
        Err(error) => return Err(error),
    };
    match store.create_read_grant_audited(
        "reserved",
        "callosum",
        credentials_core::store::SelectorKind::Exact,
        VAULT_TRANSFER_ID,
        credentials_core::store::GrantOperation::Read,
        AuditCtx::route_admin(AuditOp::GrantCreate, actor),
    ) {
        Ok(()) | Err(StoreOpError::AlreadyExists) => {}
        Err(error) => return Err(error),
    }
    Ok(created)
}

// ---------------------------------------------------------------------------------
// Eligibility
// ---------------------------------------------------------------------------------

/// Why a record may not be transferred. Each names its reason on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ineligible {
    /// A login (rotating or not) or any record carrying OAuth material or an adapter.
    Oauth,
    /// A signing key the vault exercises and never serves.
    SigningKey,
    /// An HPKE key the vault exercises and never serves.
    KemKey,
    /// A provider key whose fields never leave the vault.
    TokenKey,
    /// A cookie with an expiry, which the store would refuse to seal at accept.
    CookieExpiry,
    /// The vault's own transfer key.
    TransferKey,
    /// A rotating login whose home is another vault: this vault holds no material.
    RemoteRecord,
    /// A gateway key whose settings and secret must remain in its home vault.
    Gateway,
    /// A key the person keeps on this computer only. The receiving vault would share
    /// it with every other computer.
    ThisComputerOnly,
}

impl Ineligible {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Oauth => "oauth",
            Self::SigningKey => "signing_key",
            Self::KemKey => "kem_key",
            Self::TokenKey => "token_key",
            Self::CookieExpiry => "cookie_expiry",
            Self::TransferKey => "transfer_key",
            Self::RemoteRecord => "remote_record",
            Self::Gateway => "gateway",
            Self::ThisComputerOnly => "this_computer_only",
        }
    }
}

/// THE eligibility allowlist, applied by `send` and by receive-side validation at
/// delivery and at accept: kind `ApiKey`, `Dsn`, `Cookie` or `Opaque`, with no OAuth
/// struct and no refresh adapter, and a cookie only without an expiry.
///
/// The match is exhaustive on purpose: a new [`CredentialKind`] fails to compile here
/// until someone decides whether it may leave the vault.
pub fn transfer_eligibility(
    kind: CredentialKind,
    has_oauth: bool,
    has_refresh_adapter: bool,
    expires_at_ms: Option<i64>,
) -> Result<(), Ineligible> {
    match kind {
        CredentialKind::ApiKey | CredentialKind::Dsn | CredentialKind::Opaque => {}
        CredentialKind::Cookie => {
            if expires_at_ms.is_some() {
                return Err(Ineligible::CookieExpiry);
            }
        }
        CredentialKind::Oauth => return Err(Ineligible::Oauth),
        CredentialKind::SigningKey => return Err(Ineligible::SigningKey),
        CredentialKind::KemKey => return Err(Ineligible::KemKey),
        CredentialKind::TokenKey => return Err(Ineligible::TokenKey),
    }
    if has_oauth || has_refresh_adapter {
        return Err(Ineligible::Oauth);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------
// Wire bodies
// ---------------------------------------------------------------------------------

/// The transfer `aad`: `{transfer_id, credential_id, sender, receiver,
/// recipient_key_id}`, serialized once by the sender in this field order. The exact
/// bytes travel in the envelope; the receiver parses them strictly (unknown, missing
/// and duplicate fields refused) and opens over the received bytes, never a rebuilt
/// copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferAad {
    pub transfer_id: String,
    pub credential_id: String,
    pub sender: String,
    pub receiver: String,
    pub recipient_key_id: String,
}

/// A body's identity. Strict: a field this vault does not know is refused rather
/// than dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    org_name: Option<String>,
}

/// A body's detected plan. Strict, like [`WireIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePlan {
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    raw: Option<String>,
    observed_at_ms: i64,
}

/// The versioned transfer body: the sealed plaintext. Exactly these fields; anything
/// else (an `oauth` struct, a refresh adapter, a refresh token) is refused, so no
/// rotating login can be expressed here.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferBody {
    version: u32,
    credential_id: String,
    kind: CredentialKind,
    /// The record's payload, standard base64.
    payload: String,
    categories: Vec<String>,
    identity: WireIdentity,
    provider_ids: Vec<String>,
    detected_plan: Option<WirePlan>,
    expires_at_ms: Option<i64>,
}

/// `federation.transfer_deliver` params: the envelope, and nothing else. There is no
/// outer transfer id: the only transfer id is the one in the authenticated aad.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliverParams {
    /// Standard base64.
    enc: String,
    /// Standard base64.
    ciphertext: String,
    /// The aad exactly as the sender serialized it.
    aad: String,
}

fn deliver_params(sealed: &SealedTransfer) -> Option<Value> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let aad = std::str::from_utf8(&sealed.aad).ok()?;
    Some(json!({
        "enc": b64.encode(&sealed.enc),
        "ciphertext": b64.encode(&sealed.ciphertext),
        "aad": aad,
    }))
}

/// A body that passed receive-side validation, ready to become a pending row or a
/// record.
struct ValidBody {
    record: VaultRecord,
    kind: CredentialKind,
    categories: Vec<String>,
    provider_ids: Vec<String>,
}

impl std::fmt::Debug for ValidBody {
    // The record carries the credential; only its shape belongs in a log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidBody")
            .field("kind", &self.kind)
            .field("categories", &self.categories)
            .field("provider_ids", &self.provider_ids)
            .finish_non_exhaustive()
    }
}

/// Receive-side validation, run at delivery and again at accept. Every failure is
/// `transfer_body_invalid`; the argument is only for a diagnostic. Requires a body of
/// this version, the eligibility allowlist, a valid id equal to the aad's, a valid
/// identity, plan tier, categories and provider ids, and a non-empty payload.
fn validate_body(body: TransferBody, aad: &TransferAad) -> Result<ValidBody, &'static str> {
    transfer_eligibility(body.kind, false, false, body.expires_at_ms)
        .map_err(Ineligible::reason)?;
    if body.credential_id != aad.credential_id {
        return Err("credential_id");
    }
    if !valid_transfer_credential_id(&body.credential_id) {
        return Err("credential_id");
    }
    let payload = base64::engine::general_purpose::STANDARD
        .decode(body.payload.as_bytes())
        .map_err(|_| "payload")?;
    if payload.is_empty() {
        return Err("payload");
    }
    let identity = RecordIdentity {
        account_id: body.identity.account_id,
        email: body.identity.email,
        org_name: body.identity.org_name,
        ..Default::default()
    };
    identity.validate().map_err(|_| "identity")?;
    let detected_plan = body.detected_plan.map(|plan| DetectedPlan {
        tier: plan.tier,
        raw: plan.raw,
        observed_at_ms: plan.observed_at_ms,
    });
    if detected_plan
        .as_ref()
        .and_then(|plan| plan.tier.as_deref())
        .is_some_and(|tier| !credentials_core::plan_tier::valid_plan_tier(tier))
    {
        return Err("plan_tier");
    }
    if body
        .categories
        .iter()
        .any(|category| !credentials_core::catalog::valid_category_name(category))
    {
        return Err("category");
    }
    if credentials_core::provider_ids::check_provider_ids(&body.provider_ids).is_err() {
        return Err("provider_id");
    }
    let mut record = VaultRecord::new_static(body.kind, "transfer", payload, body.expires_at_ms);
    record.identity = identity;
    record.detected_plan = detected_plan;
    let mut categories = body.categories;
    categories.sort();
    categories.dedup();
    Ok(ValidBody {
        record,
        kind: body.kind,
        categories,
        provider_ids: body.provider_ids,
    })
}

/// The store's credential-id rules for a record a transfer may create (non-empty, not a
/// `category:` selector, no `|`), and never an id under the transfer-key prefix.
fn valid_transfer_credential_id(credential_id: &str) -> bool {
    !credential_id.is_empty()
        && !credential_id.starts_with("category:")
        && !credential_id.contains('|')
        && !is_vault_transfer_id(credential_id)
}

/// Parse the received aad bytes strictly, with every field well formed.
fn parse_transfer_aad(bytes: &[u8]) -> Option<TransferAad> {
    if bytes.len() > credentials_core::kem::MAX_SEAL_AAD {
        return None;
    }
    let aad: TransferAad = serde_json::from_slice(bytes).ok()?;
    let well_formed = is_lower_hex_16_bytes(&aad.transfer_id)
        && !aad.credential_id.is_empty()
        && valid_member_id(&aad.sender)
        && valid_member_id(&aad.receiver)
        && !aad.recipient_key_id.is_empty();
    well_formed.then_some(aad)
}

// ---------------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------------

/// A transfer refusal: the `{code, class}` every refusal on this wire carries, plus
/// `remedy_member` when a setup fault names the member whose operator must fix it and
/// `reason` when a record is ineligible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRefusal {
    pub code: &'static str,
    pub class: &'static str,
    pub remedy_member: Option<String>,
    pub reason: Option<&'static str>,
    pub(crate) admin_detail: Option<String>,
}

#[derive(Serialize)]
struct RefusalBody<'a> {
    code: &'a str,
    class: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    remedy_member: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
}

impl TransferRefusal {
    pub const fn new(code: &'static str, class: &'static str) -> Self {
        Self {
            code,
            class,
            remedy_member: None,
            reason: None,
            admin_detail: None,
        }
    }

    /// The uniform refusal: no grant, stale pairing, unknown id. The same bytes a local
    /// scoped read answers.
    pub const fn not_found() -> Self {
        Self::new("not_found", "permanent")
    }

    fn callosum_unavailable() -> Self {
        Self::new("callosum_unavailable", "transient")
    }

    fn store_error() -> Self {
        Self::new("store_error", "transient")
    }

    fn kind_mismatch(error: StoreOpError) -> Self {
        Self {
            admin_detail: Some(error.to_string()),
            ..Self::new("kind_mismatch", "permanent")
        }
    }

    fn too_large() -> Self {
        Self::new("transfer_too_large", "permanent")
    }

    fn queue_full() -> Self {
        Self::new("transfer_queue_full", "transient")
    }

    fn seal_invalid() -> Self {
        Self::new("remote_seal_invalid", "permanent")
    }

    fn conflict() -> Self {
        Self::new("transfer_conflict", "permanent")
    }

    fn body_invalid() -> Self {
        Self::new("transfer_body_invalid", "permanent")
    }

    fn is_body_refusal(&self) -> bool {
        matches!(self.code, "transfer_body_invalid" | "kind_mismatch")
    }

    fn expired() -> Self {
        Self::new("transfer_expired", "permanent")
    }

    fn abandoned(row: &OutgoingTransfer) -> Self {
        Self {
            admin_detail: Some(format!(
                "Nothing was sent. Since the first try, {id} was deleted or replaced on this \
                 computer, or this vault got a new transfer key. To send what is saved now, run: \
                 ck auth transfer send --id {id} --to {to}",
                id = row.credential_id,
                to = row.receiver_member,
            )),
            ..Self::new("transfer_abandoned", "permanent")
        }
    }

    fn setup_incomplete(member: Option<String>) -> Self {
        Self {
            remedy_member: member,
            ..Self::new("remote_setup_incomplete", "permanent")
        }
    }

    fn transfer_key_missing(self_id: Option<String>) -> Self {
        Self {
            remedy_member: self_id,
            ..Self::new("transfer_key_missing", "permanent")
        }
    }

    fn ineligible(why: Ineligible) -> Self {
        Self {
            reason: Some(why.reason()),
            ..Self::new("transfer_ineligible", "permanent")
        }
    }

    fn this_computer_only() -> Self {
        Self {
            admin_detail: Some(
                "this key is kept on this computer only; clear that mark before sending it \
                 to another computer"
                    .into(),
            ),
            ..Self::ineligible(Ineligible::ThisComputerOnly)
        }
    }

    fn invalid_params() -> Self {
        Self::new("invalid_params", "permanent")
    }

    /// The `error` member of a refusal reply.
    pub fn body(&self) -> Value {
        serde_json::to_value(RefusalBody {
            code: self.code,
            class: self.class,
            remedy_member: self.remedy_member.as_deref(),
            reason: self.reason,
        })
        .unwrap_or_else(|_| json!({ "code": self.code, "class": self.class }))
    }
}

/// The reply a delivery answers for a transfer already recorded in `state`.
fn state_reply(state: IncomingTransferState) -> Value {
    match state {
        IncomingTransferState::Expired => json!({ "error": TransferRefusal::expired().body() }),
        IncomingTransferState::Pending
        | IncomingTransferState::Accepted
        | IncomingTransferState::Rejected => json!({ "state": state.as_str() }),
    }
}

/// Why a delivery stopped.
enum Stop {
    Refused(TransferRefusal),
    /// A malformed request, answered as an `invalid_params` `Error` frame.
    InvalidParams(String),
}

impl From<TransferRefusal> for Stop {
    fn from(refusal: TransferRefusal) -> Self {
        Self::Refused(refusal)
    }
}

// ---------------------------------------------------------------------------------
// Shared lookups
// ---------------------------------------------------------------------------------

/// This vault's own transfer setup: its self id, its transfer key's private half (only
/// while `Active`) and that key's id.
pub(super) struct OwnKey {
    pub(super) self_id: String,
    pub(super) pem: Secret<String>,
    pub(super) key_id: String,
}

impl std::fmt::Debug for OwnKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnKey")
            .field("self_id", &self.self_id)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// Read this vault's own setup. `Ok(Err(self_id))` when the self id or a usable,
/// `Active` transfer key is missing (carrying the self id when it is set).
pub(super) fn own_key(
    store: &EncryptedStore,
) -> Result<Result<OwnKey, Option<String>>, StoreOpError> {
    let Some(self_id) = store.federation_self_member()? else {
        return Ok(Err(None));
    };
    let Some(key) = transfer_key(store)? else {
        return Ok(Err(Some(self_id)));
    };
    Ok(Ok(OwnKey {
        self_id,
        pem: key.pem,
        key_id: key.key_id,
    }))
}

/// This vault's transfer key as every federation path reads it: the private half
/// in a buffer scrubbed on drop, its key id, and the row it was read from.
pub(crate) struct TransferKey {
    pub(crate) pem: Secret<String>,
    pub(crate) key_id: String,
    pub(crate) incarnation: String,
    pub(crate) record_version: u64,
}

impl std::fmt::Debug for TransferKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferKey")
            .field("key_id", &self.key_id)
            .field("incarnation", &self.incarnation)
            .field("record_version", &self.record_version)
            .finish_non_exhaustive()
    }
}

/// The one reader of `kem:vault-transfer:1`. `Ok(None)` when the key is absent, not
/// `Active`, or not a readable KEM key; `Err` only for a store fault. The row is
/// pinned by its incarnation and read without the quarantine a consumer read applies.
pub(crate) fn transfer_key(store: &EncryptedStore) -> Result<Option<TransferKey>, StoreOpError> {
    let meta = match store.meta(VAULT_TRANSFER_ID) {
        Ok(meta) if meta.state == RecordState::Active => meta,
        Ok(_) | Err(StoreOpError::NotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    let Some(incarnation) = meta.incarnation else {
        return Ok(None);
    };
    transfer_key_at(store, incarnation)
}

fn transfer_key_at(
    store: &EncryptedStore,
    incarnation: String,
) -> Result<Option<TransferKey>, StoreOpError> {
    let record = match store.get_snapshot(VAULT_TRANSFER_ID, &incarnation) {
        Ok(read) if read.record.kind == CredentialKind::KemKey => read.record,
        Ok(_)
        | Err(
            StoreOpError::NotFound
            | StoreOpError::NeedsReauth
            | StoreOpError::Quarantined
            | StoreOpError::Corrupt(_)
            | StoreOpError::Decrypt(_),
        ) => return Ok(None),
        Err(error) => return Err(error),
    };
    let Ok(pem) = std::str::from_utf8(record.payload.expose()) else {
        return Ok(None);
    };
    let pem = Secret::new(pem.to_owned());
    let Ok((_, key_id)) = credentials_core::kem::public_half(pem.expose()) else {
        return Ok(None);
    };
    Ok(Some(TransferKey {
        pem,
        key_id,
        incarnation,
        record_version: record.record_version,
    }))
}

/// Holds the last transfer key read, so a task that rereads its inputs on every
/// store write decrypts the key only when its row's incarnation or version moves.
/// What a cached key was read from: the row's incarnation (the id that changes when
/// the key is removed and created again) and its record version.
type RowStamp = (String, u64);

#[derive(Default)]
pub(crate) struct TransferKeyCache {
    cached: Option<(RowStamp, Option<Arc<TransferKey>>)>,
    #[cfg(test)]
    pub(crate) decrypts: usize,
}

impl TransferKeyCache {
    pub(crate) fn read(
        &mut self,
        store: &EncryptedStore,
    ) -> Result<Option<Arc<TransferKey>>, StoreOpError> {
        let meta = match store.meta(VAULT_TRANSFER_ID) {
            Ok(meta) if meta.state == RecordState::Active => meta,
            Ok(_) | Err(StoreOpError::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Some(incarnation) = meta.incarnation else {
            return Ok(None);
        };
        let stamp = (incarnation, meta.record_version);
        if let Some((cached, key)) = &self.cached {
            if *cached == stamp {
                return Ok(key.clone());
            }
        }
        #[cfg(test)]
        {
            self.decrypts += 1;
        }
        let key = transfer_key_at(store, stamp.0.clone())?
            .filter(|key| key.record_version == stamp.1)
            .map(Arc::new);
        self.cached = Some((stamp, key.clone()));
        Ok(key)
    }
}

/// `member`'s announced transfer key, looked up for a member this vault fixed itself
/// (the attested harness member, the stored sender or the `--to` member), never for one
/// named in a request.
pub(super) async fn peer_key(
    client: Option<&OutboundClient>,
    member: &str,
    budget: tokio::time::Instant,
) -> Lookup<PeerKey> {
    let reply = callosum_lookup(client, "callosum.peer_keys_read", budget).await;
    lookup_peer_transfer_key(&reply, member)
}

/// One diagnostic row naming the member. Best effort: a diagnostic that could fail the
/// call would be worse than the gap it leaves.
fn note_refusal(store: &EncryptedStore, subject: &str, member: &str, reason: &str) {
    let _ = store.record_auth_event(
        subject,
        AuthObservation {
            kind: AuthEventKind::ScopedReadRefusal.as_str(),
            provider_status: None,
            detail: Some(reason),
            reporter_source: None,
            principal: Some(AuthEventPrincipal::Member(member)),
        },
        None,
    );
}

/// Open `sealed` as a transfer from `sender_public` to this vault, over the received
/// aad bytes, and check the aad: the sender, this vault as receiver, this vault's
/// current key, and (when given) the expected transfer id. Then parse and validate
/// the body; its id must be the aad's. The first failure decides the refusal.
fn open_transfer(
    own: &OwnKey,
    sender: &str,
    sender_public: &[u8],
    sealed: &SealedTransfer,
    expected_transfer_id: Option<&str>,
) -> Result<(TransferAad, ValidBody, usize), TransferRefusal> {
    let aad = parse_transfer_aad(&sealed.aad).ok_or_else(TransferRefusal::seal_invalid)?;
    let plaintext = credentials_core::kem::open_auth(
        own.pem.expose(),
        sender_public,
        &sealed.enc,
        &sealed.ciphertext,
        TRANSFER_INFO,
        &sealed.aad,
    )
    .map_err(|_| TransferRefusal::seal_invalid())?;
    let aad_matches = aad.sender == sender
        && aad.receiver == own.self_id
        && aad.recipient_key_id == own.key_id
        && expected_transfer_id.is_none_or(|expected| aad.transfer_id == expected);
    if !aad_matches {
        return Err(TransferRefusal::seal_invalid());
    }
    let body: TransferBody =
        serde_json::from_slice(&plaintext).map_err(|_| TransferRefusal::body_invalid())?;
    if body.credential_id != aad.credential_id {
        return Err(TransferRefusal::seal_invalid());
    }
    if body.version != TRANSFER_BODY_VERSION {
        return Err(TransferRefusal::body_invalid());
    }
    credentials_core::store::refuse_token_key_deposit(&body.credential_id, body.kind)
        .map_err(TransferRefusal::kind_mismatch)?;
    let size = plaintext.len();
    let valid = validate_body(body, &aad).map_err(|_| TransferRefusal::body_invalid())?;
    Ok((aad, valid, size))
}

// ---------------------------------------------------------------------------------
// Delivery (receiver)
// ---------------------------------------------------------------------------------

/// `federation.transfer_deliver`, as the home's federation channel dispatches it for
/// `member`, the attested harness member. Returns the reply body, or the detail of an
/// `invalid_params` refusal. The op allowlist (step 1) already ran.
///
/// Every refusal before the pending row writes nothing, and the dedup answer writes
/// nothing either: no row, no audit.
pub async fn deliver(
    store: &EncryptedStore,
    callosum: Option<&OutboundClient>,
    member: &str,
    params: &Value,
    now_ms: i64,
    budget: tokio::time::Instant,
) -> Result<Value, String> {
    match deliver_inner(store, callosum, member, params, now_ms, budget).await {
        Ok(state) => Ok(state_reply(state)),
        Err(Stop::Refused(refusal)) => Ok(json!({ "error": refusal.body() })),
        Err(Stop::InvalidParams(detail)) => Err(detail),
    }
}

async fn deliver_inner(
    store: &EncryptedStore,
    callosum: Option<&OutboundClient>,
    member: &str,
    params: &Value,
    now_ms: i64,
    budget: tokio::time::Instant,
) -> Result<IncomingTransferState, Stop> {
    // 2. The sender's current pairing, then a `transfer_deliver` grant made under it.
    let devices = callosum_lookup(callosum, "callosum.paired_devices_read", budget).await;
    let pairing_id = match lookup_paired_device(&devices, member) {
        Lookup::Found(pairing_id) => pairing_id,
        Lookup::Absent => {
            note_refusal(store, DELIVERY_SUBJECT, member, "member_not_paired");
            return Err(TransferRefusal::not_found().into());
        }
        Lookup::Unavailable => return Err(TransferRefusal::callosum_unavailable().into()),
    };
    let granted = store
        .list_member_grants()
        .map_err(|_| TransferRefusal::store_error())?
        .into_iter()
        .any(|grant| {
            grant.member_id == member
                && grant.operation == MemberGrantOperation::TransferDeliver
                && grant.pairing_id == pairing_id
        });
    if !granted {
        note_refusal(store, DELIVERY_SUBJECT, member, "no_grant");
        return Err(TransferRefusal::not_found().into());
    }

    let request: DeliverParams = serde_json::from_value(params.clone())
        .map_err(|error| Stop::InvalidParams(error.to_string()))?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let (Ok(enc), Ok(ciphertext)) = (
        b64.decode(request.enc.as_bytes()),
        b64.decode(request.ciphertext.as_bytes()),
    ) else {
        return Err(Stop::InvalidParams(
            "enc and ciphertext must be standard base64".into(),
        ));
    };
    if request.aad.len() > credentials_core::kem::MAX_SEAL_AAD {
        return Err(Stop::InvalidParams("aad is over its size cap".into()));
    }
    let sealed = SealedTransfer {
        enc,
        ciphertext,
        aad: request.aad.into_bytes(),
    };

    // 3. Dedup BEFORE anything is opened or bounded: the same bytes from the same
    // sender answer their stored state, whatever the queue or the keys now say.
    store
        .expire_incoming_transfers(now_ms)
        .map_err(|_| TransferRefusal::store_error())?;
    if let Some(known) = store
        .incoming_transfer_by_hash(member, &sealed.body_hash())
        .map_err(|_| TransferRefusal::store_error())?
    {
        check_incoming_reserved_id(&known.credential_id)?;
        return Ok(known.state);
    }

    // 4. Size: a body over the seal's plaintext cap.
    if sealed.ciphertext.len() > credentials_core::kem::MAX_SEAL_PLAINTEXT + AEAD_TAG_LEN {
        return Err(TransferRefusal::too_large().into());
    }

    // 5. Queue bounds.
    if store
        .pending_transfer_counts(member)
        .map_err(|_| TransferRefusal::store_error())?
        .full()
    {
        return Err(TransferRefusal::queue_full().into());
    }

    // 6. Open against the attested sender's announced key, check the aad, and refuse a
    // second envelope under a transfer id this sender already used.
    let own = match own_key(store) {
        Ok(Ok(own)) => own,
        Ok(Err(self_id)) => return Err(TransferRefusal::setup_incomplete(self_id).into()),
        Err(_) => return Err(TransferRefusal::store_error().into()),
    };
    let sender_key = match peer_key(callosum, member, budget).await {
        Lookup::Found(key) => key,
        Lookup::Absent => {
            return Err(TransferRefusal::setup_incomplete(Some(member.to_string())).into())
        }
        Lookup::Unavailable => return Err(TransferRefusal::callosum_unavailable().into()),
    };
    let opened = open_transfer(&own, member, &sender_key.public, &sealed, None);
    // A body that opened but failed validation is reported only after the conflict
    // check, which belongs to the open step; anything that did not open stops here.
    let (aad, valid) = match opened {
        Ok((aad, valid, size)) => (aad, Ok((valid, size))),
        Err(refusal) if refusal.is_body_refusal() => match parse_transfer_aad(&sealed.aad) {
            Some(aad) => (aad, Err(refusal)),
            None => return Err(refusal.into()),
        },
        Err(refusal) => return Err(refusal.into()),
    };
    if let Some(existing) = store
        .incoming_transfer(member, &aad.transfer_id)
        .map_err(|_| TransferRefusal::store_error())?
    {
        // An identical delivery may have been recorded and decided while this one
        // was looking up the sender's key. Return the state recorded for those bytes.
        if existing.body_hash == sealed.body_hash() {
            check_incoming_reserved_id(&existing.credential_id)?;
            return Ok(existing.state);
        }
        return Err(TransferRefusal::conflict().into());
    }

    // 7. Receive-side validation, then the pending row, indexed only now by the
    // authenticated transfer id.
    let (valid, size) = valid?;
    check_incoming_reserved_id(&aad.credential_id)?;
    let inserted = store
        .insert_incoming_transfer(&NewIncomingTransfer {
            sender_member: member.to_string(),
            transfer_id: aad.transfer_id.clone(),
            credential_id: aad.credential_id.clone(),
            kind: valid.kind.as_str().to_string(),
            categories: valid.categories,
            size_bytes: size as u64,
            sealed,
            received_at_ms: now_ms,
        })
        .map_err(|_| TransferRefusal::store_error())?;
    match inserted {
        IncomingInsert::Inserted => Ok(IncomingTransferState::Pending),
        IncomingInsert::Known(state) => Ok(state),
        IncomingInsert::QueueFull => Err(TransferRefusal::queue_full().into()),
        IncomingInsert::Conflict => Err(TransferRefusal::conflict().into()),
    }
}

fn check_incoming_reserved_id(id: &str) -> Result<(), TransferRefusal> {
    if credentials_core::store::is_policy_root_id(id) {
        return Err(TransferRefusal::new("policy_root_protected", "permanent"));
    }
    if credentials_core::store::is_github_app_companion_id(id) {
        return Err(TransferRefusal::new(
            "github_app_companion_protected",
            "permanent",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------
// The sender's view of a delivery reply
// ---------------------------------------------------------------------------------

/// What a delivery attempt got back, as the sender acts on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryReply {
    /// The receiver holds the transfer in this state.
    State(IncomingTransferState),
    /// The receiver (or callosum, or the transport) refused. `code` is one this vault
    /// chose or a receiver code of a safe shape.
    Refused { code: String, class: String },
}

impl DeliveryReply {
    /// The code a report prints and the outgoing row records.
    pub fn code(&self) -> &str {
        match self {
            Self::State(state) => state.as_str(),
            Self::Refused { code, .. } => code,
        }
    }

    fn refused(code: &str, class: &str) -> Self {
        Self::Refused {
            code: code.to_string(),
            class: class.to_string(),
        }
    }

    /// Whether the sender keeps its outgoing row for a later `--resume`. A reply that
    /// settles the transfer one way or the other (accepted, rejected, expired, a
    /// permanent refusal, the grant or pairing gone) deletes it; anything that may
    /// succeed on a retry keeps it, including a code this vault does not know.
    pub fn keeps_row(&self) -> bool {
        match self {
            Self::State(IncomingTransferState::Pending) => true,
            Self::State(
                IncomingTransferState::Accepted
                | IncomingTransferState::Rejected
                | IncomingTransferState::Expired,
            ) => false,
            Self::Refused { code, .. } => !matches!(
                code.as_str(),
                "transfer_expired"
                    | "remote_seal_invalid"
                    | "transfer_conflict"
                    | "transfer_too_large"
                    | "transfer_body_invalid"
                    | "kind_mismatch"
                    | "federation_setup_invalid"
                    | "not_found"
            ),
        }
    }
}

/// A receiver-chosen code, reduced to something safe to repeat and store.
pub(super) fn safe_code(code: &str) -> &str {
    let safe = !code.is_empty()
        && code.len() <= MAX_REPLY_CODE_LEN
        && code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if safe {
        code
    } else {
        "unrecognised"
    }
}

/// Classify a delivery's answer. A permanent callosum class means the route itself is
/// misconfigured; every other frame-level answer (a retry-safe callosum class, or an
/// `Error` frame such as `unknown_method` from a receiver that predates transfers) may
/// succeed later and keeps the row.
fn classify_delivery(reply: &Value) -> DeliveryReply {
    if let Some(state) = reply
        .get("state")
        .and_then(Value::as_str)
        .and_then(IncomingTransferState::from_stored)
    {
        if state != IncomingTransferState::Expired {
            return DeliveryReply::State(state);
        }
    }
    if let Some(error) = reply.get("error").filter(|error| error.is_object()) {
        let code = safe_code(error.get("code").and_then(Value::as_str).unwrap_or(""));
        let class = match error.get("class").and_then(Value::as_str) {
            Some("transient") => "transient",
            Some("permanent") => "permanent",
            _ => "unknown",
        };
        return DeliveryReply::refused(code, class);
    }
    if let Some(code) = reply.get("code").and_then(Value::as_str) {
        return classify_delivery_code(code);
    }
    DeliveryReply::refused("home_unavailable", "transient")
}

fn classify_delivery_code(code: &str) -> DeliveryReply {
    if is_permanent_callosum_class(code) {
        DeliveryReply::refused("federation_setup_invalid", "permanent")
    } else if code.starts_with("fed_") {
        DeliveryReply::refused("home_unreachable", "transient")
    } else {
        DeliveryReply::refused("home_unavailable", "transient")
    }
}

// ---------------------------------------------------------------------------------
// The admin side: send, resume, receive, accept, reject, recovery
// ---------------------------------------------------------------------------------

/// What `send` or `send --resume` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendReport {
    pub transfer_id: String,
    pub credential_id: String,
    pub receiver: String,
    /// The receiver's reply to this attempt.
    pub reply: DeliveryReply,
    /// Whether the outgoing row is still stored for a later `--resume`.
    pub row_kept: bool,
}

/// What `accept` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptReport {
    /// The record was written at this version.
    Accepted {
        credential_id: String,
        record_version: u64,
        pins: credentials_core::store::flow_entries::FlowPinReplacement,
    },
    /// The transfer was already decided; nothing was written.
    AlreadyDecided(IncomingTransferState),
}

/// What [`Transfers::send_prepare`] found: the receiver's announced key and the budget
/// the rest of the send shares. Holds no secret: the record is read again, under its
/// admin lock, by [`Transfers::send_commit`].
#[derive(Debug, Clone)]
pub struct SendPlan {
    credential_id: String,
    to: String,
    receiver_key: PeerKey,
    budget: tokio::time::Instant,
}

impl SendPlan {
    /// The credential being sent: the record whose admin lock the commit runs under.
    pub fn credential_id(&self) -> &str {
        &self.credential_id
    }

    /// When this send's one outbound budget runs out.
    pub fn budget(&self) -> tokio::time::Instant {
        self.budget
    }
}

/// What [`Transfers::accept_prepare`] found.
#[derive(Debug, Clone)]
pub enum AcceptStep {
    /// The transfer was already decided; there is nothing to commit.
    Decided(AcceptReport),
    /// The pending row and its sender's announced key, ready for
    /// [`Transfers::accept_commit`].
    Ready(Box<AcceptPlan>),
}

/// A pending transfer ready to be opened and committed.
#[derive(Debug, Clone)]
pub struct AcceptPlan {
    row: IncomingTransfer,
    sender_key: PeerKey,
    replace: bool,
}

impl AcceptPlan {
    /// The record id the transfer creates, as recorded on its pending row from the
    /// authenticated envelope: the admin lock the commit runs under.
    pub fn credential_id(&self) -> &str {
        &self.row.credential_id
    }
}

/// A wall clock in milliseconds since the epoch.
pub type TransferClock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// A test seam: when it returns true, the send's commit fails between the outgoing row
/// and its audit row. No production caller sets one.
#[cfg(any(test, feature = "test-support"))]
pub type CommitFault = Arc<dyn Fn() -> bool + Send + Sync>;

fn real_wall() -> TransferClock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis() as i64)
            .unwrap_or(0)
    })
}

/// The wall clock in milliseconds, for callers outside [`Transfers`] (the home's
/// delivery arm).
pub fn wall_now_ms() -> i64 {
    real_wall()()
}

/// 16 random bytes as 32 lowercase hex: a fresh transfer id.
pub(super) fn random_transfer_id() -> Option<String> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The outbound client's binding-cache key for one receiver's route.
fn receiver_route_key(receiver: &str) -> String {
    format!("transfer:{receiver}")
}

/// This vault's transfer admin ops. Each is one operator action; nothing here runs on
/// its own.
pub struct Transfers {
    store: Arc<EncryptedStore>,
    outbound: OnceLock<OutboundClient>,
    wall: TransferClock,
    budget: Duration,
    #[cfg(any(test, feature = "test-support"))]
    commit_fault: Option<CommitFault>,
}

impl std::fmt::Debug for Transfers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transfers")
            .field("outbound", &self.outbound.get())
            .field("budget", &self.budget)
            .finish_non_exhaustive()
    }
}

impl Transfers {
    pub fn new(store: Arc<EncryptedStore>) -> Self {
        Self {
            store,
            outbound: OnceLock::new(),
            wall: real_wall(),
            budget: ADMIN_OP_BUDGET,
            #[cfg(any(test, feature = "test-support"))]
            commit_fault: None,
        }
    }

    /// Date rows and expire them on `wall` instead of the machine's clock. Only tests
    /// change it.
    pub fn with_clock(mut self, wall: TransferClock) -> Self {
        self.wall = wall;
        self
    }

    /// Give each admin op `budget` for all its outbound calls together instead of
    /// [`ADMIN_OP_BUDGET`]. Only tests shorten it.
    pub fn with_budget(mut self, budget: Duration) -> Self {
        self.budget = budget;
        self
    }

    /// Fail `send`'s commit between the outgoing row and its audit row whenever `fault`
    /// returns true. A test seam with no production caller: it is how a test proves the
    /// two commit together or not at all, and that nothing is sent after a failed
    /// commit.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_commit_fault(mut self, fault: CommitFault) -> Self {
        self.commit_fault = Some(fault);
        self
    }

    /// Attach the outbound client key lookups and deliveries go through. Only the first
    /// call takes effect; returns whether this one did.
    pub fn attach_outbound(&self, client: OutboundClient) -> bool {
        self.outbound.set(client).is_ok()
    }

    fn now(&self) -> i64 {
        (self.wall)()
    }

    /// `ck auth transfer send --id <credential> --to <member>`.
    ///
    /// Reads the receiver's announced key first (none: `remote_setup_incomplete`,
    /// naming the receiver; a failed lookup: `callosum_unavailable`), with nothing
    /// committed either way. Then it seals the body once, commits the outgoing row and
    /// `transfer_out` together, and only then delivers. A delivery that fails or runs
    /// out of budget still reports the committed row, which `--resume` redelivers.
    pub async fn send(&self, credential_id: &str, to: &str) -> Result<SendReport, TransferRefusal> {
        let plan = self.send_prepare(credential_id, to).await?;
        let row = self.send_commit(&plan)?;
        Ok(self.send_deliver(&row, &plan).await)
    }

    /// `send`'s outbound pre-step: check the request and this vault's own setup, refuse
    /// a record that may not leave, and look up the receiver's announced key (none:
    /// `remote_setup_incomplete`, naming the receiver; a failed lookup:
    /// `callosum_unavailable`). Writes nothing. The returned plan carries the key and
    /// the one budget every later step of this send shares.
    pub async fn send_prepare(
        &self,
        credential_id: &str,
        to: &str,
    ) -> Result<SendPlan, TransferRefusal> {
        if !valid_member_id(to) || credential_id.is_empty() {
            return Err(TransferRefusal::invalid_params());
        }
        let budget = tokio::time::Instant::now() + self.budget;
        let _ = self.store.expire_outgoing_transfers(self.now());
        match own_key(&self.store) {
            Ok(Ok(_)) => {}
            Ok(Err(self_id)) => return Err(TransferRefusal::transfer_key_missing(self_id)),
            Err(_) => return Err(TransferRefusal::store_error()),
        }
        // Refused before the lookup, so an ineligible record costs no outbound call.
        // The commit step reads the record again and builds the body it seals.
        self.outgoing_body(credential_id)?;
        let receiver_key = match peer_key(self.outbound.get(), to, budget).await {
            Lookup::Found(key) => key,
            Lookup::Absent => return Err(TransferRefusal::setup_incomplete(Some(to.to_string()))),
            Lookup::Unavailable => return Err(TransferRefusal::callosum_unavailable()),
        };
        Ok(SendPlan {
            credential_id: credential_id.to_string(),
            to: to.to_string(),
            receiver_key,
            budget,
        })
    }

    /// `send`'s store commit, synchronous so a caller can run it under the record's
    /// admin lock: read the record, build and seal the body once under a fresh
    /// transfer id, and commit the outgoing row with its `transfer_out` row in one
    /// transaction. A failed commit keeps neither, and nothing may be delivered then.
    pub fn send_commit(&self, plan: &SendPlan) -> Result<OutgoingTransfer, TransferRefusal> {
        let own = match own_key(&self.store) {
            Ok(Ok(own)) => own,
            Ok(Err(self_id)) => return Err(TransferRefusal::transfer_key_missing(self_id)),
            Err(_) => return Err(TransferRefusal::store_error()),
        };
        let credential_id = plan.credential_id.as_str();
        let to = plan.to.as_str();
        let receiver_key = &plan.receiver_key;
        let now = self.now();
        let body = self.outgoing_body(credential_id)?;
        let transfer_id = random_transfer_id().ok_or_else(TransferRefusal::store_error)?;
        let aad = serde_json::to_string(&TransferAad {
            transfer_id: transfer_id.clone(),
            credential_id: credential_id.to_string(),
            sender: own.self_id.clone(),
            receiver: to.to_string(),
            recipient_key_id: receiver_key.key_id.clone(),
        })
        .map_err(|_| TransferRefusal::store_error())?;
        let plaintext = serde_json::to_vec(&body).map_err(|_| TransferRefusal::store_error())?;
        let (enc, ciphertext) = credentials_core::kem::seal_auth(
            own.pem.expose(),
            &receiver_key.public,
            &plaintext,
            TRANSFER_INFO,
            aad.as_bytes(),
        )
        .map_err(|error| match error {
            credentials_core::kem::SealError::TooLarge => TransferRefusal::too_large(),
            credentials_core::kem::SealError::InvalidRecipient => {
                TransferRefusal::setup_incomplete(Some(to.to_string()))
            }
            credentials_core::kem::SealError::UnusableKey
            | credentials_core::kem::SealError::Failed => {
                TransferRefusal::transfer_key_missing(Some(own.self_id.clone()))
            }
        })?;
        let new = NewOutgoingTransfer {
            transfer_id,
            receiver_member: to.to_string(),
            credential_id: credential_id.to_string(),
            sealed: SealedTransfer {
                enc,
                ciphertext,
                aad: aad.into_bytes(),
            },
            created_at_ms: now,
        };
        #[cfg(any(test, feature = "test-support"))]
        let result = {
            let fault = self.commit_fault.clone();
            let fault_hook = move || fault.as_ref().is_some_and(|fault| fault());
            self.store
                .commit_outgoing_transfer_with_fault(&new, Some(&fault_hook))
        };
        #[cfg(not(any(test, feature = "test-support")))]
        let result = self.store.commit_outgoing_transfer_audited(&new);
        result.map_err(|_| TransferRefusal::store_error())
    }

    /// `send`'s outbound post-step, run only after [`Self::send_commit`] returned the
    /// committed row: deliver it within what is left of the plan's budget and apply the
    /// sender's action for the reply. A delivery that fails or runs out of budget still
    /// reports the committed row, which `--resume` redelivers.
    pub async fn send_deliver(&self, row: &OutgoingTransfer, plan: &SendPlan) -> SendReport {
        self.deliver_row(row, plan.budget).await
    }

    /// `ck auth transfer send --resume <transfer-id>`: redeliver the stored envelope,
    /// byte for byte. It never re-seals and writes no second `transfer_out`. A row
    /// already deleted (a terminal reply, or seven days) answers `transfer_gone`. A row
    /// abandoned because the credential was deleted or replaced here, or this vault got
    /// another transfer key, answers `transfer_abandoned` and sends nothing.
    pub async fn resume(&self, transfer_id: &str) -> Result<SendReport, TransferRefusal> {
        if !is_lower_hex_16_bytes(transfer_id) {
            return Err(TransferRefusal::invalid_params());
        }
        let budget = tokio::time::Instant::now() + self.budget;
        let _ = self.store.expire_outgoing_transfers(self.now());
        let row = self
            .store
            .outgoing_transfer(transfer_id)
            .map_err(|_| TransferRefusal::store_error())?
            .ok_or(TransferRefusal::new("transfer_gone", "permanent"))?;
        if row.state == OutgoingTransferState::Abandoned {
            return Err(TransferRefusal::abandoned(&row));
        }
        // The key can have been marked after the first attempt to send it.
        if credentials_core::store::is_relay_own_id(&row.credential_id) {
            return Err(TransferRefusal::ineligible(Ineligible::ThisComputerOnly));
        }
        if self
            .store
            .is_this_computer_only(&row.credential_id)
            .map_err(|_| TransferRefusal::store_error())?
        {
            return Err(TransferRefusal::this_computer_only());
        }
        Ok(self.deliver_row(&row, budget).await)
    }

    /// The versioned body for `credential_id`, refused unless the record may leave.
    fn outgoing_body(&self, credential_id: &str) -> Result<TransferBody, TransferRefusal> {
        if credentials_core::store::is_relay_own_id(credential_id) {
            return Err(TransferRefusal::ineligible(Ineligible::ThisComputerOnly));
        }
        if is_vault_transfer_id(credential_id) {
            return Err(TransferRefusal::ineligible(Ineligible::TransferKey));
        }
        if self
            .store
            .remote_record(credential_id)
            .map_err(|_| TransferRefusal::store_error())?
            .is_some()
        {
            return Err(TransferRefusal::ineligible(Ineligible::RemoteRecord));
        }
        if self
            .store
            .gateway_settings(credential_id)
            .map_err(|_| TransferRefusal::store_error())?
            .is_some()
        {
            return Err(TransferRefusal::ineligible(Ineligible::Gateway));
        }
        if self
            .store
            .is_this_computer_only(credential_id)
            .map_err(|_| TransferRefusal::store_error())?
        {
            return Err(TransferRefusal::this_computer_only());
        }
        let record = match self.store.get(credential_id) {
            Ok(record) => record,
            Err(StoreOpError::NotFound) => return Err(TransferRefusal::not_found()),
            Err(StoreOpError::NeedsReauth) => {
                return Err(TransferRefusal::new("needs_reauth", "auth_required"))
            }
            Err(_) => return Err(TransferRefusal::store_error()),
        };
        transfer_eligibility(
            record.kind,
            record.oauth.is_some(),
            record.refresh_adapter.is_some(),
            record.expires_at_ms,
        )
        .map_err(TransferRefusal::ineligible)?;
        let categories = self
            .store
            .categories(credential_id)
            .map_err(|_| TransferRefusal::store_error())?;
        let provider_ids = self
            .store
            .provider_ids(credential_id)
            .map_err(|_| TransferRefusal::store_error())?;
        Ok(TransferBody {
            version: TRANSFER_BODY_VERSION,
            // This explicit field allowlist deliberately omits agent_ssh: SSH
            // enrollment belongs to the receiving vault, never to the sender.
            credential_id: credential_id.to_string(),
            kind: record.kind,
            payload: base64::engine::general_purpose::STANDARD.encode(record.payload.expose()),
            categories,
            identity: WireIdentity {
                account_id: record.identity.account_id.clone(),
                email: record.identity.email.clone(),
                org_name: record.identity.org_name.clone(),
            },
            provider_ids,
            detected_plan: record.detected_plan.as_ref().map(|plan| WirePlan {
                tier: plan.tier.clone(),
                raw: plan.raw.clone(),
                observed_at_ms: plan.observed_at_ms,
            }),
            expires_at_ms: record.expires_at_ms,
        })
    }

    /// Deliver one committed row's stored bytes and apply the sender's action for the
    /// reply: keep the row (and note the reply) or delete it.
    async fn deliver_row(
        &self,
        row: &OutgoingTransfer,
        budget: tokio::time::Instant,
    ) -> SendReport {
        let reply = self.deliver_once(row, budget).await;
        // Report only what the store establishes: a row that expired meanwhile is
        // not kept, and a row whose delete failed still is.
        let row_kept = if reply.keeps_row() {
            match self.store.note_outgoing_transfer_attempt(
                &row.transfer_id,
                safe_code(reply.code()),
                self.now(),
            ) {
                Ok(present) => present,
                Err(_) => self.row_still_stored(&row.transfer_id),
            }
        } else {
            match self.store.delete_outgoing_transfer(&row.transfer_id) {
                Ok(_) => false,
                Err(_) => {
                    tracing::warn!(target: "federation", transfer_id = %row.transfer_id, "could not delete a finished outgoing transfer; resume can still deliver it");
                    self.row_still_stored(&row.transfer_id)
                }
            }
        };
        SendReport {
            transfer_id: row.transfer_id.clone(),
            credential_id: row.credential_id.clone(),
            receiver: row.receiver_member.clone(),
            reply,
            row_kept,
        }
    }

    /// Whether the outgoing row is still stored. A failed read cannot show it gone,
    /// and the row existed before this delivery, so it counts as kept.
    fn row_still_stored(&self, transfer_id: &str) -> bool {
        !matches!(self.store.outgoing_transfer(transfer_id), Ok(None))
    }

    async fn deliver_once(
        &self,
        row: &OutgoingTransfer,
        budget: tokio::time::Instant,
    ) -> DeliveryReply {
        let unreachable = || DeliveryReply::refused("home_unreachable", "transient");
        let Some(client) = self.outbound.get() else {
            return unreachable();
        };
        let Some(params) = deliver_params(&row.sealed) else {
            return DeliveryReply::refused("store_error", "transient");
        };
        let Some(left) = budget
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|left| !left.is_zero())
        else {
            return unreachable();
        };
        match client
            .call(
                &receiver_route_key(&row.receiver_member),
                RouteCall {
                    target: management_surface(&fed_provider_module(&row.receiver_member)),
                    prelude: None,
                    request: json!({ "method": OP_TRANSFER_DELIVER, "params": params }),
                },
                left,
            )
            .await
        {
            Ok(reply) => classify_delivery(&reply),
            Err(OutboundError::ModuleRefused { code, .. }) => classify_delivery_code(&code),
            Err(OutboundError::Refused { code, .. }) if is_permanent_callosum_class(&code) => {
                DeliveryReply::refused("federation_setup_invalid", "permanent")
            }
            Err(_) => unreachable(),
        }
    }

    /// `ck auth transfer receive`: every transfer waiting for this operator, after
    /// expiring those past their retention.
    pub fn receive(&self) -> Result<Vec<IncomingTransfer>, TransferRefusal> {
        self.store
            .expire_incoming_transfers(self.now())
            .map_err(|_| TransferRefusal::store_error())?;
        Ok(self
            .store
            .list_incoming_transfers()
            .map_err(|_| TransferRefusal::store_error())?
            .into_iter()
            .filter(|row| row.state == IncomingTransferState::Pending)
            .collect())
    }

    /// Expire, at this vault's clock, pending incoming transfers and outgoing rows past
    /// their retention. Returns how many of each.
    pub fn expire(&self) -> Result<(usize, usize), TransferRefusal> {
        let now = self.now();
        let incoming = self
            .store
            .expire_incoming_transfers(now)
            .map_err(|_| TransferRefusal::store_error())?;
        let outgoing = self
            .store
            .expire_outgoing_transfers(now)
            .map_err(|_| TransferRefusal::store_error())?;
        Ok((incoming, outgoing))
    }

    /// `ck auth transfer accept <transfer-id> --from <member> [--replace]`.
    ///
    /// Reads the STORED sender's announced key (a failed lookup is
    /// `callosum_unavailable`: transient, the row stays pending, nothing is written),
    /// opens the envelope again and validates the body again. An envelope that does
    /// not open against a key actually obtained marks the row rejected
    /// (`remote_seal_invalid`, with a `transfer_reject` row), and so does a body that
    /// fails validation. Otherwise the record, its categories, its provider ids, the
    /// accepted marker and `transfer_in` commit in one transaction.
    pub async fn accept(
        &self,
        transfer_id: &str,
        from: &str,
        replace: bool,
    ) -> Result<AcceptReport, TransferRefusal> {
        match self.accept_prepare(transfer_id, from, replace).await? {
            AcceptStep::Decided(report) => Ok(report),
            AcceptStep::Ready(plan) => self.accept_commit(&plan),
        }
    }

    /// `accept`'s outbound pre-step: find the pending row and look up its STORED
    /// sender's announced key. A failed lookup is `callosum_unavailable` (transient):
    /// the row stays pending and nothing is written. A transfer already decided needs
    /// no lookup and is answered here.
    pub async fn accept_prepare(
        &self,
        transfer_id: &str,
        from: &str,
        replace: bool,
    ) -> Result<AcceptStep, TransferRefusal> {
        if !is_lower_hex_16_bytes(transfer_id) || !valid_member_id(from) {
            return Err(TransferRefusal::invalid_params());
        }
        let budget = tokio::time::Instant::now() + self.budget;
        self.store
            .expire_incoming_transfers(self.now())
            .map_err(|_| TransferRefusal::store_error())?;
        let row = self
            .store
            .incoming_transfer(from, transfer_id)
            .map_err(|_| TransferRefusal::store_error())?
            .ok_or_else(TransferRefusal::not_found)?;
        if row.state != IncomingTransferState::Pending {
            return Ok(AcceptStep::Decided(AcceptReport::AlreadyDecided(row.state)));
        }
        if row.sealed.is_none() {
            return Err(TransferRefusal::store_error());
        }
        match own_key(&self.store) {
            Ok(Ok(_)) => {}
            Ok(Err(self_id)) => return Err(TransferRefusal::transfer_key_missing(self_id)),
            Err(_) => return Err(TransferRefusal::store_error()),
        }
        let sender_key = match peer_key(self.outbound.get(), &row.sender_member, budget).await {
            Lookup::Found(key) => key,
            Lookup::Absent => {
                return Err(TransferRefusal::setup_incomplete(Some(
                    row.sender_member.clone(),
                )))
            }
            Lookup::Unavailable => return Err(TransferRefusal::callosum_unavailable()),
        };
        Ok(AcceptStep::Ready(Box::new(AcceptPlan {
            row,
            sender_key,
            replace,
        })))
    }

    /// `accept`'s store commit, synchronous so a caller can run it under the admin lock
    /// of [`AcceptPlan::credential_id`]: open the envelope again against the key the
    /// pre-step obtained and validate the body again. An envelope that does not open
    /// marks the row rejected (`remote_seal_invalid`, with a `transfer_reject` row), and
    /// so does a body that fails validation. Otherwise the record, its categories, its
    /// provider ids, the accepted marker and `transfer_in` commit in one transaction.
    pub fn accept_commit(&self, plan: &AcceptPlan) -> Result<AcceptReport, TransferRefusal> {
        self.accept_commit_approved(
            plan,
            credentials_core::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub(crate) fn accept_commit_approved(
        &self,
        plan: &AcceptPlan,
        approval: credentials_core::admin_approval::ApprovalGuard<'_>,
    ) -> Result<AcceptReport, TransferRefusal> {
        let row = &plan.row;
        let replace = plan.replace;
        let Some(sealed) = row.sealed.clone() else {
            return Err(TransferRefusal::store_error());
        };
        let own = match own_key(&self.store) {
            Ok(Ok(own)) => own,
            Ok(Err(self_id)) => return Err(TransferRefusal::transfer_key_missing(self_id)),
            Err(_) => return Err(TransferRefusal::store_error()),
        };
        let sender_key = &plan.sender_key;
        let (aad, valid) = match open_transfer(
            &own,
            &row.sender_member,
            &sender_key.public,
            &sealed,
            Some(&row.transfer_id),
        ) {
            Ok((aad, valid, _)) => (aad, valid),
            Err(refusal) => {
                let reason = if refusal.is_body_refusal() {
                    REJECT_BODY_INVALID
                } else {
                    REJECT_REMOTE_SEAL_INVALID
                };
                self.store
                    .reject_incoming_transfer_audited(&row.sender_member, &row.transfer_id, reason)
                    .map_err(|_| TransferRefusal::store_error())?;
                return Err(refusal);
            }
        };
        let outcome = self
            .store
            .accept_incoming_transfer_audited_approved(
                &TransferAcceptance {
                    sender_member: row.sender_member.clone(),
                    transfer_id: row.transfer_id.clone(),
                    body_hash: row.body_hash.clone(),
                    credential_id: aad.credential_id.clone(),
                    record: valid.record,
                    categories: valid.categories,
                    provider_ids: valid.provider_ids,
                    replace,
                },
                approval,
            )
            .map_err(|error| match error {
                StoreOpError::ApprovalStale => TransferRefusal::new("approval_stale", "transient"),
                StoreOpError::ApprovalRequiresVault => {
                    TransferRefusal::new("approval_requires_vault", "permanent")
                }
                StoreOpError::AlreadyExists => {
                    TransferRefusal::new("credential_exists", "permanent")
                }
                StoreOpError::CredentialIdIsRemote(_) => {
                    TransferRefusal::new("credential_id_is_remote", "permanent")
                }
                StoreOpError::PolicyRootProtected => {
                    TransferRefusal::new("policy_root_protected", "permanent")
                }
                StoreOpError::GitHubAppCompanionProtected => {
                    TransferRefusal::new("github_app_companion_protected", "permanent")
                }
                StoreOpError::RelayOwnKeyProtected(_) => {
                    TransferRefusal::ineligible(Ineligible::ThisComputerOnly)
                }
                error @ (StoreOpError::KindMismatch { .. }
                | StoreOpError::TokenKeyWriteReserved) => TransferRefusal::kind_mismatch(error),
                StoreOpError::Encode(message)
                    if message.starts_with("transfer_replace_refused") =>
                {
                    TransferRefusal::new("transfer_replace_refused", "permanent")
                }
                StoreOpError::SyncUpdateNeeded => {
                    TransferRefusal::new("sync_update_needed", "permanent")
                }
                StoreOpError::NotFound | StoreOpError::SyncChangeStale => {
                    TransferRefusal::not_found()
                }
                _ => TransferRefusal::store_error(),
            })?;
        Ok(match outcome {
            TransferAcceptOutcome::Accepted {
                record_version,
                pins,
            } => AcceptReport::Accepted {
                credential_id: aad.credential_id,
                record_version,
                pins,
            },
            TransferAcceptOutcome::AlreadyDecided(state) => AcceptReport::AlreadyDecided(state),
        })
    }

    /// `ck auth transfer reject <transfer-id> --from <member>`: the row's sealed bytes are
    /// dropped and its id kept as rejected, with a `transfer_reject` row.
    pub fn reject(
        &self,
        transfer_id: &str,
        from: &str,
    ) -> Result<IncomingTransferState, TransferRefusal> {
        if !is_lower_hex_16_bytes(transfer_id) || !valid_member_id(from) {
            return Err(TransferRefusal::invalid_params());
        }
        self.store
            .reject_incoming_transfer_audited(from, transfer_id, REJECT_BY_OPERATOR)
            .map_err(|error| match error {
                StoreOpError::NotFound => TransferRefusal::not_found(),
                _ => TransferRefusal::store_error(),
            })
    }

    /// `ck auth transfer init --replace`: replace a transfer key found off `Active`
    /// with a fresh one, rejecting every pending transfer and abandoning every outgoing
    /// one in the same transaction. Refused with `transfer_key_protected` while the key
    /// is `Active`. The returned ids are what the operator re-sends with a fresh `send`.
    /// `actor` is the admin actor the key replacement is audited under.
    pub fn replace_transfer_key(
        &self,
        actor: &str,
    ) -> Result<TransferKeyRecovery, TransferRefusal> {
        let pem =
            credentials_core::kem::generate_key().map_err(|_| TransferRefusal::store_error())?;
        let record =
            VaultRecord::new_static(CredentialKind::KemKey, "operator", pem.into_bytes(), None);
        self.store
            .recover_vault_transfer_key_audited(
                &record,
                AuditCtx::route_admin(AuditOp::Overwrite, actor),
            )
            .map_err(|error| match error {
                StoreOpError::TransferKeyProtected => {
                    TransferRefusal::new("transfer_key_protected", "permanent")
                }
                error @ StoreOpError::KindMismatch { .. } => TransferRefusal::kind_mismatch(error),
                StoreOpError::NotFound => TransferRefusal::transfer_key_missing(None),
                _ => TransferRefusal::store_error(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_codes_keep_48_bytes_and_replace_one_byte_over() {
        let at_cap = "a".repeat(48);
        let classify =
            |code: &str| classify_delivery(&json!({"error": {"code": code, "class": "transient"}}));
        assert_eq!(classify(&at_cap).code(), at_cap);
        assert_eq!(classify(&format!("{at_cap}a")).code(), "unrecognised");
    }

    /// The kinds a transfer may carry, each without OAuth material.
    const ALLOWED: [CredentialKind; 4] = [
        CredentialKind::ApiKey,
        CredentialKind::Dsn,
        CredentialKind::Cookie,
        CredentialKind::Opaque,
    ];

    #[test]
    fn every_allowed_kind_passes_without_oauth_material() {
        for kind in ALLOWED {
            assert_eq!(
                transfer_eligibility(kind, false, false, None),
                Ok(()),
                "{kind:?}"
            );
        }
    }

    /// The kind alone never admits a record: an allowed kind carrying an OAuth struct
    /// or a refresh adapter can mint or refresh credentials, so it must never leave.
    #[test]
    fn an_allowed_kind_with_an_oauth_struct_or_a_refresh_adapter_is_refused() {
        for kind in ALLOWED {
            assert_eq!(
                transfer_eligibility(kind, true, false, None),
                Err(Ineligible::Oauth),
                "{kind:?} with an OAuth struct"
            );
            assert_eq!(
                transfer_eligibility(kind, false, true, None),
                Err(Ineligible::Oauth),
                "{kind:?} with a refresh adapter"
            );
            assert_eq!(
                transfer_eligibility(kind, true, true, None),
                Err(Ineligible::Oauth),
                "{kind:?} with both"
            );
        }
    }

    #[test]
    fn logins_vault_held_keys_and_expiring_cookies_are_refused() {
        assert_eq!(
            transfer_eligibility(CredentialKind::Oauth, false, false, None),
            Err(Ineligible::Oauth)
        );
        assert_eq!(
            transfer_eligibility(CredentialKind::SigningKey, false, false, None),
            Err(Ineligible::SigningKey)
        );
        assert_eq!(
            transfer_eligibility(CredentialKind::KemKey, false, false, None),
            Err(Ineligible::KemKey)
        );
        assert_eq!(
            transfer_eligibility(CredentialKind::Cookie, false, false, Some(1)),
            Err(Ineligible::CookieExpiry)
        );
        // An expiry on another allowed kind is fine.
        assert_eq!(
            transfer_eligibility(CredentialKind::ApiKey, false, false, Some(1)),
            Ok(())
        );
    }

    #[test]
    fn token_key_transfer_ingestion_rejects_kind_and_reserved_ids() {
        use credentials_core::kem;

        let sender_pem = Secret::new(kem::generate_key().unwrap());
        let (sender_public, _) = kem::public_half(sender_pem.expose()).unwrap();
        let receiver_pem = Secret::new(kem::generate_key().unwrap());
        let (receiver_public, key_id) = kem::public_half(receiver_pem.expose()).unwrap();
        let receiver = OwnKey {
            self_id: format!("fed-computer:{}", "b".repeat(32)),
            pem: receiver_pem,
            key_id,
        };
        let sender = format!("fed-computer:{}", "a".repeat(32));

        for (credential_id, kind, expected) in [
            ("apikey:fixture", CredentialKind::ApiKey, None),
            (
                "apikey:fixture",
                CredentialKind::TokenKey,
                Some("kind_mismatch"),
            ),
            (
                "tokenkey:appstoreconnect",
                CredentialKind::ApiKey,
                Some("kind_mismatch"),
            ),
        ] {
            let aad = serde_json::to_vec(&TransferAad {
                transfer_id: "c".repeat(32),
                credential_id: credential_id.into(),
                sender: sender.clone(),
                receiver: receiver.self_id.clone(),
                recipient_key_id: receiver.key_id.clone(),
            })
            .unwrap();
            let plaintext = serde_json::to_vec(&TransferBody {
                version: TRANSFER_BODY_VERSION,
                credential_id: credential_id.into(),
                kind,
                payload: "aW5lcnQ=".into(),
                categories: Vec::new(),
                identity: WireIdentity::default(),
                provider_ids: Vec::new(),
                detected_plan: None,
                expires_at_ms: None,
            })
            .unwrap();
            let (enc, ciphertext) = kem::seal_auth(
                sender_pem.expose(),
                &receiver_public,
                &plaintext,
                TRANSFER_INFO,
                &aad,
            )
            .unwrap();
            let result = open_transfer(
                &receiver,
                &sender,
                &sender_public,
                &SealedTransfer {
                    enc,
                    ciphertext,
                    aad,
                },
                None,
            );
            if let Some(code) = expected {
                let refusal = result.unwrap_err();
                assert_eq!((refusal.code, refusal.class), (code, "permanent"));
                assert!(!classify_delivery(&json!({"error": refusal.body()})).keeps_row());
            } else {
                assert_eq!(result.unwrap().1.kind, CredentialKind::ApiKey);
            }
        }
        assert_eq!(
            transfer_eligibility(CredentialKind::TokenKey, false, false, None),
            Err(Ineligible::TokenKey)
        );
    }

    /// The body has no field for OAuth material or a refresh adapter: a body that
    /// carries either is refused at parse, before eligibility is even asked.
    #[test]
    fn the_body_format_cannot_carry_oauth_material_or_an_adapter() {
        let base = json!({
            "version": 1,
            "credential_id": "apikey:openai",
            "kind": "api_key",
            "payload": "c2s=",
            "categories": [],
            "identity": {},
            "provider_ids": [],
            "detected_plan": null,
            "expires_at_ms": null,
        });
        assert!(serde_json::from_value::<TransferBody>(base.clone()).is_ok());
        for (field, value) in [
            ("refresh_adapter", json!("github_app")),
            ("oauth", json!({ "refresh_token": "r" })),
        ] {
            let mut body = base.clone();
            body[field] = value;
            assert!(
                serde_json::from_value::<TransferBody>(body).is_err(),
                "{field} must be refused"
            );
        }
    }
}
