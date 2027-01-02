//! The module-driven admin surface: authenticated write ops on the RUNNING module.
//!
//! Overview: docs/architecture.md, section 3 ("Writing"). Admin ops ride the
//! same route plane as reads, dual-gated:
//!
//! - Gate 1 (provenance pre-filter): the bind's daemon-stamped principal must be
//!   `direct`. `Reserved`, `Unverified`, and ABSENT all refuse. This removes the
//!   honest/accidental consumer class; it is NOT the adversarial boundary.
//! - Gate 2 (THE authority root): a master-key challenge-response per op. The
//!   caller MACs the exact op-body bytes with a key derived from the master key
//!   (`credentials_core::admin_auth`); the module verifies with the key it already
//!   holds, then — only after verification — parses and executes.
//!
//! Guarantee: at-most-once acceptance of an individually key-authorized operation.
//! A hostile relay can drop/delay/reorder ops and fabricate responses; it cannot
//! create or alter one, and a captured (nonce, tag) cannot authorize a second
//! execution (atomic nonce claim) or a different op (op-body binding).
//!
//! Serialization: every credential-scoped admin mutation runs under the engine's
//! per-credential single-flight lock (`RefreshEngine::with_admin_lock`) — the same
//! lock a refresh holds across its provider call and commit — so an admin write
//! can never interleave with a refresh for the same credential.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use claustrum_outbound::admin_refusal::AdminRefusal;
use credentials_core::admin_approval::{ApprovalContext, ApprovalGuard};
use credentials_core::admin_auth::{AdminMacKey, TranscriptParts, ADMIN_NONCE_LEN, VAULT_ID_LEN};
#[cfg(test)]
use credentials_core::admin_ops::ADMIN_OP_SCHEMA_V1;
use credentials_core::admin_ops::{AdminOpBody, SecretHomeTarget, SecretRevokeGrantRequest};
use credentials_core::admin_widening::{WideningClass, WideningEffects, WideningPlan};
use credentials_core::agent_secret::SecretError;
use credentials_core::audit::{AuditCtx, AuditOp};
use credentials_core::engine::RefreshEngine;
use credentials_core::federation::{
    valid_member_id, MemberGrantOperation, MemberGrantSelector, RemoteRecord, RemoteRecordSource,
    VAULT_TRANSFER_ID,
};
use credentials_core::key::KeyId;
use credentials_core::secret::Secret;
use credentials_core::settings::TerminalWidening;
use credentials_core::store::secret_program_places::{
    AdminSecretProgramOp, ProgramPlaceOperationError, ProgramPlaceSelection,
    ProgramPlaceUpdatePlan, ProgramPlaceUpdateTarget, SecretProgramPlaceOwner,
};
use credentials_core::store::{
    parse_declared_grants, DeclaredGrantSet, EncryptedStore, IncarnationFence, SettingsRefSet,
    ShownRevokeRequest, StoreOpError,
};
use subc_protocol::session::OperatorConfirmRequest;
use subc_protocol::Principal;

use crate::desktop_confirm::{
    confirm_account_approval, confirm_admin, AdminConfirmRefusal, Decline,
};
use crate::federation::login_move::LoginMoveStop;
use crate::operator_admission::{refusal, OperatorBind, RouteEpochMap};
use crate::read_surface::confirmed_account_token::Pending;

#[path = "login_move_admin.rs"]
pub(crate) mod login_move;

#[path = "github_app_admin.rs"]
mod github_app_admin;
#[path = "github_app_approval.rs"]
mod github_app_approval;
#[path = "secret_edit_admin.rs"]
pub(crate) mod secret_edit_admin;
#[path = "secret_switch_admin.rs"]
pub(crate) mod secret_switch_admin;

/// Challenge TTL. Long enough for a CLI to resolve the keychain key and MAC the op;
/// short enough that a captured nonce is stale quickly (an attacker also needs the
/// master key, so this is defense-in-depth over the authority boundary).
const NONCE_TTL: Duration = Duration::from_secs(30);

/// Hard cap on outstanding challenges across all binds. Bounds the nonce table so a
/// challenge flood cannot exhaust memory. When full, a new challenge is refused
/// (never evict another bind's live nonce — that would let a flooder cancel a real
/// admin flow). Small: admin is a human-driven, low-rate operation.
const MAX_OUTSTANDING_NONCES: usize = 128;

/// Max op-body size. Bounds message-authentication work and typed decode cost per op.
pub(crate) const MAX_OP_BODY_LEN: usize = 1 << 20; // 1 MiB
pub(crate) const REQUEST_OP_LIMIT: Duration = Duration::from_millis(10_000);

/// The probe library builds the admin surface without the daemon's phone request state.
#[async_trait::async_trait]
pub trait PhoneRecoveryAdmin: Send + Sync {
    async fn request_file(
        self: Arc<Self>,
        store: &Arc<EncryptedStore>,
        outbound: Option<&crate::federation::OutboundClient>,
        deadline: tokio::time::Instant,
    ) -> AdminOutcome;

    fn request_status(&self, request_id: &str) -> AdminOutcome;

    /// Start the Approvals card pass now, so a card a commit just left pending is filed
    /// without waiting for the next request to wake the pass.
    fn wake_card_pass(&self);
}

/// The outcome the surface hands back to the wire layer. `Refused` carries a
/// non-secret reason string; the wire maps it to a route error.
pub enum AdminOutcome {
    /// A `admin.challenge` reply.
    Challenge {
        nonce_hex: String,
        vault_id_hex: String,
        key_id_hex: String,
    },
    /// A successful op with a JSON result body.
    Ok(serde_json::Value),
    /// A refused op (gate failure, bad MAC, expired/used nonce, oversize, decode).
    Refused(String),
}

pub enum AdminApplyError {
    UnsupportedSchemaVersion {
        version: u32,
        supported: &'static str,
    },
    ShownRevokeUnavailable,
    Store(StoreOpError),
}

impl std::fmt::Debug for AdminApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { version, supported } => f
                .debug_struct("UnsupportedSchemaVersion")
                .field("version", version)
                .field("supported", supported)
                .finish(),
            Self::ShownRevokeUnavailable => f.write_str("ShownRevokeUnavailable"),
            Self::Store(_) => f.write_str("Store(..)"),
        }
    }
}

pub(crate) fn validate_op(op: &AdminOpBody) -> Result<(), AdminApplyError> {
    op.validate_secret_put_form()
        .map_err(AdminApplyError::Store)?;
    if !op.has_valid_schema_version() {
        return Err(AdminApplyError::UnsupportedSchemaVersion {
            version: op.schema_version(),
            supported: match op {
                AdminOpBody::SetChargeBasis { .. } => "SetChargeBasis accepts v2 and v3",
                AdminOpBody::Store { .. } => "admin.store accepts v1 to v3; this_computer_only requires v2 or v3",
                AdminOpBody::StoreWithCategories { .. } => "credential write accepts v1 and v2; this_computer_only requires v2",
                AdminOpBody::SetThisComputerOnly { .. } => "SetThisComputerOnly accepts v1 and v2; items require v2",
                AdminOpBody::SecretPut(_) => "admin.secret_put accepts v2 to v4; this_computer_only requires v3 or v4",
                AdminOpBody::SecretEdit(_) => "admin.secret_edit accepts v1",
                AdminOpBody::SecretSetThisComputerOnly { .. } => "admin.secret_set_this_computer_only accepts v1",
                AdminOpBody::StoreWithMediaChoice { .. } | AdminOpBody::GatewayCreate { .. } => "credential write accepts v2 and v3; this_computer_only requires v3",
                _ => "module accepts v1 and v2 for their declared variants; ProviderSet accepts v2 and v3",
            },
        });
    }
    op.check_store_mode().map_err(AdminApplyError::Store)?;
    op.charge_allowance().map_err(AdminApplyError::Store)?;
    op.check_managed_credential()
        .map_err(AdminApplyError::Store)
}

/// Apply one local op. The caller must already hold the admin lock if the op has
/// a `lock_id`; this function never waits for a lock or performs outbound work.
pub fn apply_unlocked(
    store: &EncryptedStore,
    op: AdminOpBody,
    actor: &str,
    approval: ApprovalContext<'_>,
) -> Result<serde_json::Value, AdminApplyError> {
    apply_unlocked_with_deposit_identity(store, op, actor, approval).map(|(result, _)| result)
}

pub(crate) fn apply_unlocked_with_deposit_identity(
    store: &EncryptedStore,
    op: AdminOpBody,
    actor: &str,
    approval: ApprovalContext<'_>,
) -> Result<
    (
        serde_json::Value,
        Option<credentials_core::record::RecordIdentity>,
    ),
    AdminApplyError,
> {
    validate_op(&op)?;
    credentials_core::admin_ops::apply_with_deposit_identity(store, op, actor, approval)
        .map_err(AdminApplyError::Store)
}

pub(crate) enum AdminDispatch {
    Daemon(AdminOutcome),
    LoginMove(Result<serde_json::Value, LoginMoveStop>),
    Local(Result<serde_json::Value, AdminApplyError>),
    BindChanged,
}

impl AdminDispatch {
    fn into_admin_outcome(self) -> AdminOutcome {
        match self {
            Self::Daemon(outcome) => outcome,
            Self::LoginMove(Ok(report)) => AdminOutcome::Ok(report),
            Self::LoginMove(Err(refusal)) => login_move::admin_refusal(refusal),
            Self::Local(Ok(result)) => AdminOutcome::Ok(result),
            Self::Local(Err(AdminApplyError::Store(error))) => store_err(error),
            Self::Local(Err(AdminApplyError::ShownRevokeUnavailable)) => {
                refused("callosum_unavailable", "transient", None)
            }
            Self::Local(Err(AdminApplyError::UnsupportedSchemaVersion { version, supported })) => {
                AdminOutcome::Refused(format!(
                    "unsupported admin op schema version/variant pairing {version} ({supported})"
                ))
            }
            Self::BindChanged => {
                AdminOutcome::Refused("admin ops require the same direct bind".into())
            }
        }
    }
}

pub enum ConnectorAdmission {
    Allowed,
    PhoneScopeRefused,
    PhoneOff,
    PhoneRefused,
    Denied,
}

/// A single-use challenge nonce with its issue instant (for TTL).
struct Nonce {
    bytes: [u8; ADMIN_NONCE_LEN],
    issued: Instant,
}

/// Per-bind admin state, keyed by route channel. Replaced wholesale on rebind so a
/// stale epoch cannot reuse a prior bind's principal or nonce.
struct BindState {
    epoch: u32,
    principal: Principal,
    attestation: Option<subc_protocol::peer::CallerAttestation>,
    declared: Arc<DeclaredGrantSet>,
    /// The opener's `BindIdentity.harness` for this bind. Read only on callosum's routes
    /// and only by the federation ingress mapping (`federation::map_route_caller`).
    /// Lives in the same record as the principal, so a rebind or route Goodbye replaces
    /// or drops both together.
    harness: String,
    operator_app: Option<String>,
    peer_build: Option<String>,
    scope_present: bool,
    federated_scope: bool,
    program_scope: Option<Arc<serde_json::Value>>,
    /// At most one outstanding nonce per bind (issuing a new challenge replaces it).
    nonce: Option<Nonce>,
}

/// Who is bound to each route channel.
///
/// An approved write compares who can use each credential before and after it, so the
/// declarations must not change until it is on disk. But the loop that takes in every
/// request reads the binds, too, and must not wait for the disk. So there are two locks,
/// always taken in this order.
#[derive(Default)]
struct AdminBinds {
    /// Held during a whole approved write, and to add, replace or remove a bind.
    changes: Mutex<()>,
    /// Held only for a moment. A nonce can change with this lock alone: no write compares it.
    state: Mutex<HashMap<u16, BindState>>,
}

impl AdminBinds {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u16, BindState>> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn lock_changes(&self) -> std::sync::MutexGuard<'_, ()> {
        self.changes.lock().unwrap_or_else(|p| p.into_inner())
    }
}

pub(crate) enum AdminAdmission<'a> {
    Exempt(Option<(&'a OperatorBind, &'a RouteEpochMap)>),
    Direct(DirectApproval),
    /// A desktop `operator.op` prepared as `admin.op` prepares a master-key-signed
    /// request: any confirmation it needed was given, and the approval is rechecked
    /// when it applies.
    OperatorConfirmed(DirectApproval, &'a OperatorBind, &'a RouteEpochMap),
    /// A `manage.*` change from a paired phone or desktop app. Its own prompt confirmed it,
    /// except for a plan or charge label, which never asks on the phone.
    #[allow(dead_code)] // Only the daemon binary's `manage.*` layer builds it.
    Phone(PhoneApproval<'a>),
}

enum ShownRevokeRoute<'a> {
    Direct { channel: u16, epoch: u32 },
    Desktop(&'a OperatorBind, &'a RouteEpochMap),
}

impl ShownRevokeRoute<'_> {
    fn while_live<T>(&self, admin: &AdminSurface, start: impl FnOnce() -> T) -> Option<T> {
        match *self {
            Self::Direct { channel, epoch } => admin.while_direct(channel, epoch, start),
            Self::Desktop(bind, epochs) => bind.while_live(epochs, start),
        }
    }

    fn closed(&self) -> AdminDispatch {
        match self {
            Self::Direct { .. } => AdminDispatch::Daemon(approval_unavailable("route_closed")),
            Self::Desktop(..) => AdminDispatch::BindChanged,
        }
    }
}

/// What the `manage.*` layer authorized before handing a paired device's change over: the
/// route that must still be live, the widening effects it lets through (those its one
/// confirmation covered, or those of a label from a phone, which needs none), and the row
/// incarnation the change was reviewed against.
pub(crate) struct PhoneApproval<'a> {
    pub(crate) channel: u16,
    pub(crate) epoch: u32,
    pub(crate) epochs: &'a RouteEpochMap,
    pub(crate) effects: WideningEffects,
    pub(crate) incarnation: Option<String>,
}

pub(crate) enum AdminPreparationFailure {
    Store(StoreOpError),
    LoginMove(LoginMoveStop),
    Confirmation(AdminConfirmRefusal),
}

#[allow(dead_code)] // Only the daemon reads these fields; the probe refuses recovery ops.
pub(crate) enum RecoveryAdminOp {
    Prepare {
        replace: bool,
    },
    PasswordFile {
        password: Secret<String>,
        create_request_id: Option<String>,
    },
    Confirm {
        request_id: String,
        recovery_key_id: String,
    },
    Transfer(crate::recovery_transfer::local::Operation),
}

impl RecoveryAdminOp {
    fn split(op: AdminOpBody) -> ControlFlow<Self, AdminOpBody> {
        ControlFlow::Break(match op {
            AdminOpBody::RecoveryKeyCreatePrepare { replace, .. } => Self::Prepare { replace },
            AdminOpBody::RecoveryPasswordFileCreate {
                password,
                create_request_id,
                ..
            } => Self::PasswordFile {
                password: Secret::new(password),
                create_request_id,
            },
            AdminOpBody::RecoveryKeyCreateConfirm {
                request_id,
                recovery_key_id,
                ..
            } => Self::Confirm {
                request_id,
                recovery_key_id,
            },
            AdminOpBody::RecoveryTransferStatus(args) => {
                Self::Transfer(crate::recovery_transfer::local::Operation::Status {
                    request_id: args.request_id,
                    start_id: args.start_id,
                })
            }
            AdminOpBody::RecoveryTransferCancel(args) => Self::Transfer(
                crate::recovery_transfer::local::Operation::Cancel(args.request_id),
            ),
            AdminOpBody::RecoveryTransferStart(args) => {
                Self::Transfer(crate::recovery_transfer::local::Operation::Start(
                    crate::recovery_transfer::local::StartParams {
                        from: args.from,
                        expect_id: args.expect_id,
                        replace: args.replace,
                        start_id: args.start_id,
                    },
                ))
            }
            other => return ControlFlow::Continue(other),
        })
    }
}

pub(crate) struct DirectApproval {
    channel: u16,
    epoch: u32,
    effects: WideningEffects,
    account_approval: Option<credentials_core::admin_ops::AccountApprovalPlan>,
}

fn live_declarations(binds: &HashMap<u16, BindState>) -> Vec<DeclaredGrantSet> {
    binds
        .values()
        .map(|bind| (*bind.declared).clone())
        .collect()
}

fn advisory_plan(
    store: &EncryptedStore,
    binds: &AdminBinds,
    op: &AdminOpBody,
    automations: usize,
) -> Option<WideningPlan> {
    if op.widening_class() == WideningClass::Never
        || store.advisory_safety_settings().terminal_widening != TerminalWidening::Approve
    {
        return None;
    }
    let live = live_declarations(&binds.lock());
    Some(store.plan_admin_widening_with_flow_pins(op, &live, automations))
}

fn advisory_automation_count(
    store: &EncryptedStore,
    op: &AdminOpBody,
) -> Result<usize, StoreOpError> {
    if let Some((id, record)) = op.flow_pin_replacement() {
        return store.count_automations_for_replacement(id, Some(record));
    }
    if let AdminOpBody::TransferAccept {
        from,
        transfer_id,
        replace: true,
        ..
    } = op
    {
        if let Some(row) = store.incoming_transfer(from, transfer_id)?.filter(|row| {
            row.state == credentials_core::federation::IncomingTransferState::Pending
                && row.kind == credentials_core::record::CredentialKind::ApiKey.as_str()
        }) {
            return store.count_automations_for_replacement(&row.credential_id, None);
        }
    }
    Ok(0)
}

fn with_approval<T>(
    binds: &AdminBinds,
    effects: Option<&WideningEffects>,
    apply: impl FnOnce(ApprovalContext<'_>) -> T,
) -> T {
    let Some(effects) = effects else {
        return apply(ApprovalContext::Exempt);
    };
    // Keep live grant declarations stable while the transaction compares who can
    // use each credential before and after the write.
    let _unchanged = binds.lock_changes();
    let live = live_declarations(&binds.lock());
    apply(ApprovalContext::Confirmed {
        effects,
        live: &live,
    })
}

struct RecordingApproval<'a> {
    binds: &'a AdminBinds,
    effects: Option<&'a WideningEffects>,
    op: &'a AdminOpBody,
}

impl RecordingApproval<'_> {
    fn write<T>(&self, write: impl FnOnce(ApprovalGuard<'_>) -> T) -> T {
        with_approval(self.binds, self.effects, |context| {
            write(ApprovalGuard::for_op(self.op, context))
        })
    }
}

/// The module admin surface. Holds the engine (for the store + per-id lock), the
/// admin MAC key (derived from the master key), and the vault identity — plus the
/// per-bind registry, a global outstanding-nonce counter, and this vault's federation
/// home, which answers the calls a federation channel carries.
pub struct AdminSurface {
    engine: Arc<RefreshEngine>,
    mac_key: AdminMacKey,
    vault_id: [u8; VAULT_ID_LEN],
    key_id: KeyId,
    binds: Arc<AdminBinds>,
    outstanding_nonces: AtomicU64,
    home: crate::federation::HomeVault,
    /// This vault's transfer admin ops (send, resume, accept). They share the home's
    /// outbound client, attached at startup.
    transfers: crate::federation::Transfers,
    /// Moves of logins to other computers. The daemon's background task shares it.
    login_moves: Arc<crate::federation::login_move::LoginMoves>,
    /// The daemon's own remote reader, so `remote add` fetches and validates exactly as
    /// a consumer read does (same adapter set, same reply type). Attached at startup.
    remote: OnceLock<Arc<crate::federation::RemoteReader>>,
    desktop_confirmation: OnceLock<Arc<dyn crate::desktop_confirm::OperatorConfirmation>>,
    #[cfg(test)]
    plan_finished: OnceLock<Arc<tokio::sync::Notify>>,
    /// The one budget each federation admin op's outbound calls share. Only tests
    /// shorten it.
    federation_budget: Duration,
    github_apps: github_app_admin::GitHubAppAdmin,
    relay_keys: OnceLock<Arc<crate::relay_own::RelayKeys>>,
    github_app_approvals: github_app_approval::AppApprovals,
    phone_requests: OnceLock<Arc<dyn PhoneRecoveryAdmin>>,
    login_data_dir: Option<std::path::PathBuf>,
    /// The storage that the service registered, which a restore step has to name.
    storage: Option<cortexkit_store::StorageDescriptor>,
    fleet_recovery: Arc<crate::federation::hub_recovery_key::FleetRecovery>,
    /// The sync writer's latest view of each outgoing stream, which the secrets switch's
    /// preflight reads.
    sync_outgoing: Arc<crate::federation::sync_status::OutgoingObservations>,
    /// This computer's id in Connected Devices.
    fleet_machine: Option<String>,
    /// The other computers' latest grant-state reports for the Secrets page's copies.
    grant_states: Arc<crate::federation::secret_grant_states::GrantStateCache>,
    pub(crate) secret_watch_inputs: crate::secret_watch::Inputs,
    secret_checks: Arc<crate::secret_copies::Checks>,
    pub(crate) key_receipts: Arc<crate::key_take_back::Receipts>,
    #[cfg(test)]
    grant_state_test_asker:
        OnceLock<Arc<dyn crate::federation::secret_grant_states::GrantStateAsker>>,
}

/// The actor recorded in the audit trail for a route-driven admin write.
const ROUTE_ADMIN_ACTOR: &str = "route-admin";

fn declaration_warn_once(module: &str, digest: Option<&str>, reasons: &impl std::fmt::Debug) {
    type WarningKeys = Mutex<HashSet<(String, Option<String>)>>;
    static WARNED: OnceLock<WarningKeys> = OnceLock::new();
    if WARNED
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert((module.to_owned(), digest.map(str::to_owned)))
    {
        tracing::warn!(target: "ck_claustrum::admin_surface", module, digest, ?reasons, "declaration entries skipped");
    }
}

/// Log how a reserved module's bind attestation was judged whenever that differs from
/// the module's previous bind with the same claim, so the last line always describes
/// the current state. An operator can then tell why the module's declared grants did or
/// did not arrive on this computer: a claim other than `own`, a caller the daemon does
/// not count as first party, no declaration in the attestation, or a refusal after those
/// checks. A module that restarts binds unmarked first and marked later, each time, so
/// logging an outcome only once would hide whether the later bind happened. Claims are
/// compared separately because a module's own and brokered binds normally interleave.
/// The line carries only the attestation's claim, first-party flag, origin, whether a
/// declaration was present, and whether it was admitted; never the declaration body, its
/// digest or any token. The memory holds one entry per daemon-stamped module id and claim.
fn bind_attestation_info_on_change(
    module: &str,
    caller: Option<&subc_protocol::peer::CallerAttestation>,
    admitted: bool,
) {
    use subc_protocol::peer::{CallerClaim, CallerOrigin};
    type LastOutcomes = Mutex<HashMap<(String, &'static str), (bool, bool, bool)>>;
    static LAST: OnceLock<LastOutcomes> = OnceLock::new();
    let claim = caller.map_or("absent", |caller| match caller.claim {
        CallerClaim::Own => "own",
        CallerClaim::Brokered => "brokered",
        CallerClaim::Relay => "relay",
        CallerClaim::Legacy => "legacy",
        _ => "unknown",
    });
    let origin = caller.map_or("absent", |caller| match caller.origin {
        CallerOrigin::Release => "release",
        CallerOrigin::Development => "development",
        _ => "other",
    });
    let first_party = caller.is_some_and(|caller| caller.first_party);
    let declared = caller.is_some_and(|caller| caller.declaration.is_some());
    let outcome = (first_party, declared, admitted);
    if LAST
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert((module.to_owned(), claim), outcome)
        != Some(outcome)
    {
        let declaration = if declared { "present" } else { "absent" };
        tracing::info!(
            target: "ck_claustrum::admin_surface",
            %module,
            %claim,
            first_party,
            %declaration,
            admitted,
            %origin,
            "bind attestation"
        );
    }
}

/// Every call on a refused Callosum route answers `not_found`, which Callosum cannot tell
/// from a missing record. This line names the cause. The harness is the caller's own text,
/// so it is logged only when it is a short plain name, and never for the `fed-` prefix,
/// whose value names a device.
fn refused_callosum_route_warn_once(harness: &str) {
    static WARNED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let name = if harness.is_empty() {
        "(empty)"
    } else if harness.starts_with("fed-") {
        "fed-(other)"
    } else if harness.len() <= 32
        && harness
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
    {
        harness
    } else {
        "(other)"
    };
    let mut warned = WARNED
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    // Bounded, although only the local Callosum module can add a name.
    if warned.len() < 32 && warned.insert(name.to_owned()) {
        tracing::warn!(
            target: "ck_claustrum::admin_surface",
            harness = name,
            "Callosum route refused by its harness name; Callosum's own calls need callosum-self"
        );
    }
}

fn settings_refs_warn_once(module: &str, generation: u64) {
    type WarningKeys = Mutex<HashSet<(String, u64)>>;
    static WARNED: OnceLock<WarningKeys> = OnceLock::new();
    if WARNED
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert((module.to_owned(), generation))
    {
        tracing::warn!(target: "ck_claustrum::admin_surface", module, generation, "settings credential references ignored");
    }
}

impl AdminSurface {
    pub fn serve_permissions(
        &self,
        method: &str,
        params: &serde_json::Value,
        actor: &str,
    ) -> Result<serde_json::Value, credentials_core::agent_secret::SecretError> {
        Self::permissions_on(
            self.engine.store(),
            method,
            params,
            actor,
            self.fleet_machine.as_deref(),
        )
    }

    fn permissions_on(
        store: &EncryptedStore,
        method: &str,
        params: &serde_json::Value,
        actor: &str,
        machine: Option<&str>,
    ) -> Result<serde_json::Value, credentials_core::agent_secret::SecretError> {
        let object = params
            .as_object()
            .ok_or(credentials_core::agent_secret::SecretError::InvalidParams)?;
        let now = chrono::Utc::now().timestamp_millis();
        let result = match method {
            "permissions.list" => {
                if object.keys().any(|k| k != "agent_id")
                    || object.get("agent_id").is_some_and(|v| !v.is_string())
                {
                    return Err(credentials_core::agent_secret::SecretError::InvalidParams);
                }
                store.secret_permissions_list(
                    params.get("agent_id").and_then(serde_json::Value::as_str),
                    now,
                )
            }
            "permissions.revoke" => {
                if object.len() != 1 {
                    return Err(credentials_core::agent_secret::SecretError::InvalidParams);
                }
                let id = params
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(credentials_core::agent_secret::SecretError::InvalidParams)?;
                store.secret_permissions_revoke_on_machine(id, actor, now, machine)
            }
            _ => return Err(credentials_core::agent_secret::SecretError::InvalidParams),
        };
        Ok(result.unwrap_or_else(|e| e.body()))
    }
    pub(crate) fn serve_secret_use(
        &self,
        principal: Option<&Principal>,
        params: &serde_json::Value,
        fresh_card: bool,
        readiness: crate::secret_use::CardReadiness,
    ) -> Result<crate::secret_use::AgentUseAnswer, crate::secret_use::CardLookup> {
        crate::secret_use::serve_agent_use(
            self.engine.store(),
            self.fleet_machine.as_deref(),
            principal,
            params,
            fresh_card,
            readiness,
            || chrono::Utc::now().timestamp_millis(),
        )
    }
    pub(crate) async fn serve_secret_program_input(
        &self,
        principal: Option<&Principal>,
        params: &serde_json::Value,
    ) -> Result<crate::secret_use::UseAnswer, crate::ModuleError> {
        crate::secret_use::serve_program_input(
            self.engine.store(),
            self.fleet_machine.as_deref(),
            principal,
            params,
            || chrono::Utc::now().timestamp_millis(),
            async {
                if let Some(outbound) = self.home.outbound() {
                    crate::access_cingulate::Cingulate::new(outbound)
                        .program_input_readiness()
                        .await
                } else {
                    crate::secret_use::ProgramInputReadiness::Unavailable
                }
            },
        )
        .await
    }
    pub fn serve_secret_ssh_sign(
        &self,
        principal: Option<&Principal>,
        params: &serde_json::Value,
    ) -> crate::secret_use::UseAnswer {
        let machine = self.fleet_machine.as_deref();
        crate::secret_use::serve_ssh_sign_on_machine(
            self.engine.store(),
            machine,
            principal,
            params,
            || chrono::Utc::now().timestamp_millis(),
        )
    }

    pub fn serve_fresh_ssh_card(
        &self,
        principal: Option<&Principal>,
        params: &serde_json::Value,
    ) -> crate::secret_use::UseAnswer {
        crate::secret_use::serve_ssh_sign_attempt(
            self.engine.store(),
            self.fleet_machine.as_deref(),
            principal,
            params,
            true,
            || chrono::Utc::now().timestamp_millis(),
        )
    }
    pub fn serve_flow_approval(
        &self,
        principal: Option<&Principal>,
        params: &serde_json::Value,
    ) -> crate::secret_use::UseAnswer {
        let machine = self.fleet_machine.as_deref();
        crate::secret_use::serve_flow_approval_on_machine(
            self.engine.store(),
            machine,
            principal,
            params,
            || chrono::Utc::now().timestamp_millis(),
        )
    }
    pub fn serve_revoke_flow_grants(
        &self,
        principal: Option<&Principal>,
        params: &serde_json::Value,
    ) -> crate::secret_use::UseAnswer {
        crate::secret_use::serve_revoke_flow_grants(self.engine.store(), principal, params)
    }
    pub async fn serve_phone(
        &self,
        phone: &crate::federation::ingress::PhoneCaller,
        method: &str,
        params: &serde_json::Value,
    ) -> crate::secret_phone::PhoneAnswer {
        if crate::secret_copies::is_op(method) {
            return self.serve_copies(Some(phone), method, params).await;
        }
        use crate::secret_phone::{PageRead, REVOKE_OP};
        let read = if method == REVOKE_OP && params.get("shown").is_some() {
            Some(PageRead::ShownRevoke {
                machine: self.fleet_machine.as_deref(),
                asker: self.grant_state_asker(),
            })
        } else {
            self.secret_page_read(method)
        };
        crate::secret_phone::serve_approver_with_key_receipts(
            Arc::clone(self.engine.store()),
            self.home.outbound(),
            phone,
            method,
            params,
            read,
            Arc::clone(&self.key_receipts),
        )
        .await
    }

    /// The trusted Desktop's `secret.home`, `secret.list` and `secret.delete` requests.
    pub async fn serve_trusted_desktop_secrets(
        &self,
        method: &str,
        params: &serde_json::Value,
    ) -> crate::secret_phone::PhoneAnswer {
        if crate::secret_copies::is_op(method) {
            return self.serve_copies(None, method, params).await;
        }
        if method == crate::secret_phone::LIST_OP {
            crate::secret_ports::refresh(self.engine.store(), self.home.outbound()).await;
        }
        crate::secret_phone::serve_trusted_desktop_with_page(
            Arc::clone(self.engine.store()),
            method,
            params,
            self.secret_page_read(method),
        )
        .await
    }

    async fn serve_copies(
        &self,
        phone: Option<&crate::federation::ingress::PhoneCaller>,
        method: &str,
        params: &serde_json::Value,
    ) -> crate::secret_phone::PhoneAnswer {
        crate::secret_copies::serve(
            Arc::clone(self.engine.store()),
            Arc::clone(&self.secret_checks),
            phone,
            self.home.outbound(),
            self.fleet_machine.as_deref(),
            method,
            params,
        )
        .await
    }

    fn secret_page_read(&self, method: &str) -> Option<crate::secret_phone::PageRead<'_>> {
        use crate::secret_phone::{PageRead, DELETE_OP, LIST_OP};
        match method {
            LIST_OP => Some(PageRead::List(Box::new(|| Box::pin(self.secret_page())))),
            DELETE_OP => self.grant_state_asker().map(PageRead::DeleteRoster),
            _ => None,
        }
    }

    /// What a fleet-mode `secret.list` needs besides the store: this computer's machine
    /// id and the other computers' grant-state reports, refreshed first where stale.
    pub(crate) async fn secret_page(&self) -> crate::secret_phone::SecretPage {
        self.grant_states
            .refresh(
                Arc::clone(self.engine.store()),
                self.grant_state_asker(),
                Arc::new(crate::secret_phone::approval_clock()),
                self.fleet_machine.clone(),
            )
            .await
    }

    pub(crate) async fn secret_watch_page(
        &self,
    ) -> (
        Arc<crate::secret_phone::SecretPage>,
        Option<tokio::time::Instant>,
    ) {
        self.secret_watch_inputs
            .page(
                self.engine.store(),
                &self.grant_states,
                self.grant_state_asker(),
                self.fleet_machine.clone(),
                self.secret_peer_updates(),
            )
            .await
    }

    pub(crate) fn secret_peer_updates(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        self.home
            .outbound()
            .map(|client| client.subscribe_peer_key_updates())
    }

    pub(crate) fn secret_report_updates(&self) -> tokio::sync::watch::Receiver<()> {
        self.grant_states.subscribe()
    }

    fn grant_state_asker(
        &self,
    ) -> Option<Arc<dyn crate::federation::secret_grant_states::GrantStateAsker>> {
        #[cfg(test)]
        if let Some(asker) = self.grant_state_test_asker.get() {
            return Some(Arc::clone(asker));
        }
        self.home.outbound().map(|client| {
            Arc::new(crate::federation::secret_grant_states::OutboundAsker(
                client.clone(),
            )) as Arc<dyn crate::federation::secret_grant_states::GrantStateAsker>
        })
    }

    #[cfg(test)]
    pub(crate) fn attach_grant_state_test_asker(
        &self,
        asker: Arc<dyn crate::federation::secret_grant_states::GrantStateAsker>,
    ) {
        assert!(self.grant_state_test_asker.set(asker).is_ok());
    }

    /// The grant-state reports this surface keeps. Tests and recorded samples seed it.
    #[cfg(test)]
    pub(crate) fn grant_states(&self) -> &crate::federation::secret_grant_states::GrantStateCache {
        &self.grant_states
    }

    pub fn new(
        engine: Arc<RefreshEngine>,
        mac_key: AdminMacKey,
        vault_id: [u8; VAULT_ID_LEN],
        key_id: KeyId,
    ) -> Self {
        AdminSurface {
            home: crate::federation::HomeVault::new(Arc::clone(&engine)),
            transfers: crate::federation::Transfers::new(Arc::clone(engine.store())),
            login_moves: Arc::new(crate::federation::login_move::LoginMoves::new(Arc::clone(
                &engine,
            ))),
            remote: OnceLock::new(),
            desktop_confirmation: OnceLock::new(),
            #[cfg(test)]
            plan_finished: OnceLock::new(),
            federation_budget: crate::federation::ADMIN_OP_BUDGET,
            github_apps: github_app_admin::GitHubAppAdmin::default(),
            relay_keys: OnceLock::new(),
            github_app_approvals: Default::default(),
            phone_requests: OnceLock::new(),
            login_data_dir: None,
            storage: None,
            fleet_recovery: Arc::default(),
            sync_outgoing: Arc::default(),
            fleet_machine: None,
            grant_states: Arc::default(),
            secret_watch_inputs: Default::default(),
            secret_checks: Arc::default(),
            key_receipts: Arc::default(),
            #[cfg(test)]
            grant_state_test_asker: OnceLock::new(),
            engine,
            mac_key,
            vault_id,
            key_id,
            binds: Arc::default(),
            outstanding_nonces: AtomicU64::new(0),
        }
    }

    #[allow(dead_code)] // Only the daemon starts the hub workers for this admin surface.
    pub(crate) fn fleet_recovery(&self) -> Arc<crate::federation::hub_recovery_key::FleetRecovery> {
        Arc::clone(&self.fleet_recovery)
    }

    #[allow(dead_code)] // Only the daemon starts the hub workers for this admin surface.
    pub(crate) fn sync_outgoing(
        &self,
    ) -> Arc<crate::federation::sync_status::OutgoingObservations> {
        Arc::clone(&self.sync_outgoing)
    }

    #[allow(dead_code)] // Not used by the standalone test library's admin surface.
    pub(crate) fn attach_desktop_confirmation(
        &self,
        daemon: Arc<dyn crate::desktop_confirm::OperatorConfirmation>,
    ) {
        let _ = self.desktop_confirmation.set(daemon);
    }

    #[allow(dead_code)] // The daemon binary owns the route dispatcher.
    pub(crate) fn desktop_confirmation(
        &self,
    ) -> Option<&dyn crate::desktop_confirm::OperatorConfirmation> {
        self.desktop_confirmation.get().map(Arc::as_ref)
    }

    #[allow(dead_code)] // The daemon binary owns the phone's `manage.*` layer.
    pub(crate) fn manage_store(&self) -> &Arc<EncryptedStore> {
        self.engine.store()
    }

    /// Plan the access a paired phone's change would widen at this computer's safety
    /// level, with the same planner the terminal's confirmation uses. `None` when the
    /// level asks for no approval or the operation never widens access.
    #[allow(dead_code)] // The daemon binary owns the phone's `manage.*` layer.
    pub(crate) async fn plan_phone_widening(
        &self,
        op: &AdminOpBody,
    ) -> Result<Option<WideningPlan>, StoreOpError> {
        let store = Arc::clone(self.engine.store());
        let binds = Arc::clone(&self.binds);
        let op = op.clone();
        tokio::task::spawn_blocking(move || {
            op.validate_before_approval()?;
            Ok(advisory_plan(&store, &binds, &op, 0))
        })
        .await
        .unwrap_or_else(|_| Err(StoreOpError::Store("phone plan task failed".into())))
    }

    pub(crate) async fn preflight_operator_remove(
        &self,
        id: &str,
        items: Option<Vec<credentials_core::store::SyncResolveCandidate>>,
    ) -> Result<(), StoreOpError> {
        let store = Arc::clone(self.engine.store());
        let id = id.to_owned();
        // The confirmation wait must not hold the engine's credential lock.
        tokio::task::spawn_blocking(move || {
            store.preflight_remove(&id)?;
            store.check_credential_sync_change(&id, items.as_deref())
        })
        .await
        .unwrap_or_else(|_| Err(StoreOpError::Store("remove preflight task failed".into())))
    }

    #[allow(dead_code)] // The daemon binary owns the GitHub picker and clone routes.
    pub(crate) fn github_relay(&self) -> (&Arc<RefreshEngine>, &github_app_admin::GitHubAppAdmin) {
        (&self.engine, &self.github_apps)
    }

    /// Replace a channel's principal, harness and nonce on rebind. The wire epoch lets an
    /// in-flight request prove it still belongs to this binding before claiming a nonce.
    #[allow(dead_code)] // The test-only library's route harness binds without peer metadata.
    pub fn record_bind_at(&self, channel: u16, epoch: u32, principal: Principal, harness: &str) {
        self.record_connector_bind(channel, epoch, principal, harness, None, None, None, None);
    }

    /// Simulate the daemon's signed desktop stamp for the module's integration
    /// tests. This is not a request path and is not built into release binaries.
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    #[allow(dead_code)] // Only called by the integration tests.
    pub fn record_desktop_bind_for_test(&self, channel: u16, epoch: u32) {
        self.record_connector_bind(
            channel,
            epoch,
            Principal::Direct,
            "fixture",
            Some("alfonso-desktop".into()),
            None,
            None,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_connector_bind(
        &self,
        channel: u16,
        epoch: u32,
        principal: Principal,
        harness: &str,
        operator_app: Option<String>,
        scope: Option<&subc_protocol::scope::ScopeStamp>,
        caller: Option<&subc_protocol::peer::CallerAttestation>,
        peer_build: Option<String>,
    ) {
        let declared = Arc::new(
            self.admit_declaration(&principal, harness, caller)
                .with_settings_refs(self.admit_settings_refs(&principal, harness, scope, caller)),
        );
        if matches!(
            self.map_caller(&principal, harness),
            crate::federation::RouteCaller::Refused
        ) {
            refused_callosum_route_warn_once(harness);
        }
        let _change = self.binds.lock_changes();
        let mut binds = self.binds.lock();
        if let Some(prev) = binds.get(&channel) {
            // Draining the replaced bind's nonce keeps the global counter honest.
            if prev.nonce.is_some() {
                self.outstanding_nonces.fetch_sub(1, Ordering::SeqCst);
            }
        }
        // Cancellation must use the daemon's bound scope, not an asserted scope
        // in a request on a different route.
        let program_scope = match &principal {
            Principal::Reserved { module_id } if module_id == "aft" => scope
                .and_then(|stamp| serde_json::to_value(stamp).ok())
                .map(Arc::new),
            _ => None,
        };
        binds.insert(
            channel,
            BindState {
                epoch,
                principal,
                attestation: caller.cloned(),
                declared,
                harness: harness.to_string(),
                operator_app,
                peer_build,
                scope_present: scope.is_some(),
                federated_scope: scope
                    .is_some_and(|stamp| stamp.kind == subc_protocol::scope::ScopeKind::Federated),
                program_scope,
                nonce: None,
            },
        );
    }

    fn admit_settings_refs(
        &self,
        principal: &Principal,
        harness: &str,
        scope: Option<&subc_protocol::scope::ScopeStamp>,
        caller: Option<&subc_protocol::peer::CallerAttestation>,
    ) -> Option<SettingsRefSet> {
        use crate::federation::RouteCaller;
        use subc_protocol::{peer::CallerClaim, scope::ScopeKind};
        let Principal::Reserved { module_id } = principal else {
            return None;
        };
        let caller = caller?;
        let member = caller.settings_credentials.as_ref()?;
        if caller.claim != CallerClaim::Own
            || harness.starts_with("fed-")
            || scope.is_some_and(|scope| scope.kind == ScopeKind::Federated)
            || !matches!(self.map_caller(principal, harness), RouteCaller::Principal(ref mapped) if mapped.as_ref() == Some(principal))
        {
            return None;
        }
        let Some(set) = SettingsRefSet::new(module_id, member.generation, &member.refs) else {
            settings_refs_warn_once(module_id, member.generation);
            return None;
        };
        if self.engine.store().record_settings_refs_seen(&set).is_err() {
            tracing::warn!(target: "ck_claustrum::admin_surface", module = %module_id, generation = member.generation, "settings reference inventory unavailable; bind has no settings authority");
            return None;
        }
        Some(set)
    }

    fn admit_declaration(
        &self,
        principal: &Principal,
        harness: &str,
        caller: Option<&subc_protocol::peer::CallerAttestation>,
    ) -> DeclaredGrantSet {
        let Principal::Reserved { module_id } = principal else {
            return DeclaredGrantSet::empty();
        };
        let admitted = self.admit_reserved_declaration(module_id, principal, harness, caller);
        bind_attestation_info_on_change(module_id, caller, admitted.is_some());
        admitted.unwrap_or_else(DeclaredGrantSet::empty)
    }

    /// The declared grants a reserved module's bind may use, or `None` when the bind's
    /// attestation is refused: the claim is not `own`, the caller is not first party,
    /// the route maps to a different principal, the declaration and its digest disagree,
    /// or the store could not record what was seen. A bind that passes every check but
    /// carries no declaration is admitted with an empty set.
    fn admit_reserved_declaration(
        &self,
        module_id: &str,
        principal: &Principal,
        harness: &str,
        caller: Option<&subc_protocol::peer::CallerAttestation>,
    ) -> Option<DeclaredGrantSet> {
        use crate::federation::RouteCaller;
        use subc_protocol::peer::CallerClaim;
        let caller =
            caller.filter(|caller| caller.claim == CallerClaim::Own && caller.first_party)?;
        if !matches!(self.map_caller(principal, harness), RouteCaller::Principal(ref mapped) if mapped.as_ref() == Some(principal))
        {
            return None;
        }
        let (grants, skipped_count) =
            match (&caller.declaration, caller.declaration_digest.as_deref()) {
                (None, None) => (DeclaredGrantSet::empty(), 0),
                (Some(declaration), Some(digest)) if !digest.is_empty() => {
                    let (grants, diagnostics) = parse_declared_grants(
                        module_id,
                        &serde_json::Value::Object(declaration.clone()),
                    );
                    if diagnostics.whole_reason.is_some() || !diagnostics.skipped.is_empty() {
                        declaration_warn_once(module_id, Some(digest), &diagnostics);
                    }
                    (grants, diagnostics.skipped_count)
                }
                _ => {
                    declaration_warn_once(
                        module_id,
                        caller.declaration_digest.as_deref(),
                        &"partial_attestation",
                    );
                    return None;
                }
            };
        let origin = serde_json::to_value(caller.origin).ok();
        if self
            .engine
            .store()
            .record_declared_grants_seen(
                module_id,
                caller.declaration_digest.as_deref(),
                Some(&caller.approved_declarations_digest),
                origin.as_ref().and_then(serde_json::Value::as_str),
                &grants,
                skipped_count,
            )
            .is_err()
        {
            tracing::warn!(target: "ck_claustrum::admin_surface", module = %module_id, digest = ?caller.declaration_digest, "declared grant row unavailable; bind has no declared authority");
            return None;
        }
        Some(grants)
    }

    pub fn connector_admission(&self, channel: u16, epoch: u32) -> ConnectorAdmission {
        use ConnectorAdmission as Admission;
        let binds = self.binds.lock();
        let Some(bound) = binds.get(&channel).filter(|bound| bound.epoch == epoch) else {
            return Admission::Denied;
        };
        if crate::federation::ingress::is_callosum(&bound.principal) {
            if !Self::is_phone_carrier(bound) {
                return Admission::Denied;
            }
            if bound.federated_scope {
                // A valid phone carrier keeps its existing scope refusal.
                return Admission::PhoneScopeRefused;
            }
            return match self.engine.store().cached_mapping_gates() {
                Some((true, Some(true))) => Admission::Allowed,
                Some((true, Some(false))) => Admission::PhoneOff,
                _ => Admission::PhoneRefused,
            };
        }
        if bound.operator_app.as_deref() == Some(crate::operator_admission::DESKTOP_APP)
            || matches!(&bound.principal, Principal::Reserved { module_id } if module_id == "cingulate")
        {
            Admission::Allowed
        } else {
            Admission::Denied
        }
    }

    /// Identify a paired approver carrier even when a mapping gate is off. Its existing
    /// gate refusal is not a desktop admission failure.
    #[allow(dead_code)] // Only the daemon dispatch uses the carrier classification.
    pub(crate) fn is_phone_bind(&self, channel: u16, epoch: u32) -> bool {
        let binds = self.binds.lock();
        binds
            .get(&channel)
            .is_some_and(|bound| bound.epoch == epoch && Self::is_phone_carrier(bound))
    }

    fn is_phone_carrier(bound: &BindState) -> bool {
        use crate::federation::{ingress::map_route_caller_with_phone, MappingGate, RouteCaller};
        matches!(
            map_route_caller_with_phone(
                &bound.principal,
                &bound.harness,
                MappingGate::On,
                MappingGate::On
            ),
            RouteCaller::Phone(_)
        )
    }

    #[cfg(test)]
    pub fn record_bind(&self, channel: u16, principal: Principal) {
        self.record_bind_at(channel, 0, principal, "");
    }

    /// Test seam: backdate this channel's outstanding nonce so the TTL check sees it
    /// as expired, without sleeping through the real window.
    #[cfg(test)]
    fn backdate_nonce_for_test(&self, channel: u16, by: Duration) {
        let mut binds = self.binds.lock();
        if let Some(state) = binds.get_mut(&channel) {
            if let Some(nonce) = state.nonce.as_mut() {
                nonce.issued = Instant::now() - by;
            }
        }
    }

    /// Capture operator authority from the bind that accepted this frame.
    pub fn capture_operator_bind(&self, channel: u16, epoch: u32) -> Option<OperatorBind> {
        self.while_desktop_bound(channel, epoch, |bind| bind)
    }

    /// Keep a desktop bind live through a synchronous hand-off to the route writer.
    pub(crate) fn while_desktop_bound<T>(
        &self,
        channel: u16,
        epoch: u32,
        publish: impl FnOnce(OperatorBind) -> T,
    ) -> Option<T> {
        let binds = self.binds.lock();
        let bound = binds.get(&channel).filter(|bound| bound.epoch == epoch)?;
        OperatorBind::capture(
            channel,
            epoch,
            &bound.principal,
            bound.operator_app.as_deref(),
            bound.scope_present,
            bound.federated_scope,
        )
        .map(publish)
    }

    pub(crate) fn admits_restore_entry(&self, channel: u16, epoch: u32) -> bool {
        self.binds.lock().get(&channel).is_some_and(|bind| {
            bind.epoch == epoch
                && crate::restore_key_route::entry_bind(
                    &bind.principal,
                    bind.scope_present,
                    &bind.harness,
                )
        })
    }

    /// Snapshot who a route bind speaks for, through the federation ingress mapping
    /// (`federation::map_route_caller`). This is where the request path reads a channel's
    /// principal and harness for federation mapping. With the
    /// member-mapping gate off, callosum relaying another computer's call (a `fed-`
    /// harness) gets no principal. The gate is read
    /// from the store's committed snapshot, and only for callosum's routes, so the
    /// next request observes a completed gate change without waiting on SQLite.
    ///
    /// The route dispatcher captures this before spawning a request so a later channel
    /// rebind cannot change which caller authorized an already-accepted frame. An
    /// unbound channel speaks for no one.
    pub fn route_caller(&self, channel: u16) -> crate::federation::RouteCaller {
        let bound = {
            let binds = self.binds.lock();
            binds.get(&channel).map(|state| {
                (
                    state.principal.clone(),
                    state.harness.clone(),
                    Arc::clone(&state.declared),
                    state.peer_build.clone(),
                    state.attestation.clone(),
                    state.program_scope.clone(),
                )
            })
        };
        let Some((principal, harness, declared, peer_build, attestation, program_scope)) = bound
        else {
            return crate::federation::RouteCaller::Principal(
                crate::federation::ingress::ScopedCaller::hand_only(None),
            );
        };
        let mut mapped = self.map_caller(&principal, &harness);
        if let crate::federation::RouteCaller::Phone(phone) = &mut mapped {
            phone.peer_build = peer_build;
        }
        if let crate::federation::RouteCaller::Principal(caller) = &mut mapped {
            if caller.as_ref() == Some(&principal) {
                caller.declared = declared;
                caller.attestation = attestation;
                caller.program_scope = program_scope;
            }
        }
        mapped
    }

    fn map_caller(&self, principal: &Principal, harness: &str) -> crate::federation::RouteCaller {
        use crate::federation::MappingGate;
        let (gate, phone_gate) = if crate::federation::ingress::is_callosum(principal) {
            match self.engine.store().cached_mapping_gates() {
                Some((member, phone)) => (
                    if member {
                        MappingGate::On
                    } else {
                        MappingGate::Off
                    },
                    match phone {
                        Some(true) => MappingGate::On,
                        Some(false) => MappingGate::Off,
                        None => MappingGate::Unreadable,
                    },
                ),
                None => (MappingGate::Unreadable, MappingGate::Unreadable),
            }
        } else {
            // Not read for anyone else: their harness is ignored in every gate state.
            (MappingGate::Off, MappingGate::Off)
        };
        crate::federation::ingress::map_route_caller_with_phone(
            principal, harness, gate, phone_gate,
        )
    }

    /// The EFFECTIVE principal of a route bind: what [`Self::route_caller`] lends the
    /// read surface and the admin plane. `None` is what an unbound or unknown caller
    /// has, so the scoped surface answers the uniform `not_found` and the admin plane
    /// refuses; a federation or refused channel also has `None`. The request path takes
    /// the whole [`Self::route_caller`] instead, so only tests read this projection.
    #[cfg(test)]
    pub fn principal(&self, channel: u16) -> Option<Principal> {
        self.route_caller(channel).principal()
    }

    /// This vault as a federation home: what a federation channel's calls reach.
    pub fn home(&self) -> &crate::federation::HomeVault {
        &self.home
    }

    #[allow(dead_code)] // Only the daemon starts login sessions; the library tests federation.
    pub(crate) fn login_engine(&self) -> &RefreshEngine {
        &self.engine
    }

    #[allow(dead_code)] // Only the daemon starts login sessions; the library tests federation.
    pub(crate) fn with_login_data_dir(mut self, data_dir: std::path::PathBuf) -> Self {
        self.login_data_dir = Some(data_dir);
        self
    }

    #[allow(dead_code)] // Only the daemon is registered with the service.
    pub(crate) fn with_storage(mut self, storage: cortexkit_store::StorageDescriptor) -> Self {
        self.storage = Some(storage);
        self
    }

    #[allow(dead_code)] // Only the daemon is registered with the service.
    pub(crate) fn storage(&self) -> Option<&cortexkit_store::StorageDescriptor> {
        self.storage.as_ref()
    }

    #[allow(dead_code)] // Only the daemon knows its computer's id.
    pub(crate) fn with_fleet_machine(mut self, machine: Option<&str>) -> Self {
        if let Some(machine) = machine {
            self.home.set_fleet_machine(machine);
        }
        self.fleet_machine = machine.map(str::to_owned);
        self
    }

    #[allow(dead_code)] // Only the daemon starts login sessions; the library tests federation.
    pub(crate) fn login_data_dir(&self) -> Option<&std::path::Path> {
        self.login_data_dir.as_deref()
    }

    /// Attach the daemon's remote reader, which `remote add` fetches through. Only the
    /// first call takes effect; returns whether this one did.
    pub fn attach_remote_reader(&self, reader: Arc<crate::federation::RemoteReader>) -> bool {
        self.remote.set(reader).is_ok()
    }

    pub(crate) fn attach_relay_keys(&self, keys: Arc<crate::relay_own::RelayKeys>) {
        let _ = self.relay_keys.set(keys);
    }

    pub fn attach_phone_requests(&self, requests: Arc<dyn PhoneRecoveryAdmin>) -> bool {
        self.phone_requests.set(requests).is_ok()
    }

    /// Give every federation admin op `budget` for its outbound calls instead of
    /// [`crate::federation::ADMIN_OP_BUDGET`]. A test seam with no production caller,
    /// reached by the integration tests through the test-only library, so the daemon
    /// binary itself never calls it.
    #[allow(dead_code)]
    pub fn with_federation_budget(mut self, budget: Duration) -> Self {
        self.transfers =
            crate::federation::Transfers::new(Arc::clone(self.engine.store())).with_budget(budget);
        self.federation_budget = budget;
        self
    }

    /// The epoch of the bind that `channel` has now. Never waits for a write.
    pub(crate) fn bound_epoch(&self, channel: u16) -> Option<u32> {
        self.binds.lock().get(&channel).map(|bound| bound.epoch)
    }

    /// Forget a channel's admin state. Idempotent.
    #[allow(dead_code)] // Tests have no frame loop. The loop calls `drop_bind_at`.
    pub fn drop_bind(&self, channel: u16) {
        if let Some(epoch) = self.bound_epoch(channel) {
            self.drop_bind_at(channel, epoch);
        }
    }

    /// Forget the bind that `channel` had at `epoch`, and leave a later one alone. An
    /// approved write can make this wait for the disk, so the frame loop must not call it on
    /// its own thread.
    pub(crate) fn drop_bind_at(&self, channel: u16, epoch: u32) {
        let _change = self.binds.lock_changes();
        let mut binds = self.binds.lock();
        if binds.get(&channel).map(|bound| bound.epoch) != Some(epoch) {
            return;
        }
        if let Some(prev) = binds.remove(&channel) {
            if prev.nonce.is_some() {
                self.outstanding_nonces.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    /// Call `during` in the middle of an approved write.
    #[cfg(test)]
    pub fn approved_write_for_test(&self, during: impl FnOnce()) {
        with_approval(&self.binds, Some(&WideningEffects::new()), |_| during());
    }

    #[cfg(test)]
    pub fn challenge(&self, channel: u16) -> AdminOutcome {
        self.challenge_as(channel, 0, self.principal(channel).as_ref())
    }

    #[cfg(test)]
    pub async fn execute(&self, channel: u16, body: &[u8], tag: &str) -> AdminOutcome {
        self.execute_as(channel, 0, self.principal(channel).as_ref(), body, tag)
            .await
    }

    /// Issue a fresh challenge nonce for a bind. Gate 1 enforced. Replaces any prior
    /// nonce on this bind (at most one outstanding per bind). Refused if the global
    /// outstanding cap is reached (never evicts another bind's nonce).
    pub fn challenge_as(
        &self,
        channel: u16,
        epoch: u32,
        principal: Option<&Principal>,
    ) -> AdminOutcome {
        if !matches!(principal, Some(Principal::Direct)) {
            return AdminOutcome::Refused("admin ops require a direct bind".into());
        }
        let nonce_bytes = match credentials_core::admin_auth::generate_admin_nonce() {
            Ok(n) => n,
            Err(e) => return AdminOutcome::Refused(format!("csprng: {e}")),
        };

        let mut binds = self.binds.lock();
        // Sweep only expired challenges: a quiet peer must not hold a capacity slot
        // forever, and a flood must never evict another peer's live challenge.
        for state in binds.values_mut() {
            if state
                .nonce
                .as_ref()
                .is_some_and(|nonce| nonce.issued.elapsed() > NONCE_TTL)
            {
                state.nonce = None;
                self.outstanding_nonces.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let Some(state) = binds.get_mut(&channel) else {
            return AdminOutcome::Refused("admin ops require a direct bind".into());
        };
        if state.epoch != epoch || !matches!(state.principal, Principal::Direct) {
            return AdminOutcome::Refused("admin ops require the same direct bind".into());
        }
        // Reissuing replaces this bind's own nonce (net-zero on the counter); a fresh
        // nonce needs a global slot only when this bind had none.
        if state.nonce.is_none() {
            // Reserve a global slot; refuse if full (never evict a peer's live nonce).
            let prior = self.outstanding_nonces.fetch_add(1, Ordering::SeqCst);
            if prior as usize >= MAX_OUTSTANDING_NONCES {
                self.outstanding_nonces.fetch_sub(1, Ordering::SeqCst);
                return AdminOutcome::Refused("admin challenge capacity reached".into());
            }
        }
        state.nonce = Some(Nonce {
            bytes: nonce_bytes,
            issued: Instant::now(),
        });

        AdminOutcome::Challenge {
            nonce_hex: hex(&nonce_bytes),
            vault_id_hex: hex(&self.vault_id),
            key_id_hex: self.key_id.to_hex(),
        }
    }

    /// Execute an admin op. `op_body` is the EXACT authenticated bytes; `tag_hex` is
    /// the caller's MAC over the transcript. Verify-then-claim-then-parse-then-execute:
    /// the nonce is claimed atomically only after the MAC verifies, and the body is
    /// parsed only after the nonce is claimed.
    #[allow(dead_code)] // The probe has no recovery dispatcher.
    pub async fn execute_as(
        &self,
        channel: u16,
        epoch: u32,
        principal: Option<&Principal>,
        op_body: &[u8],
        tag_hex: &str,
    ) -> AdminOutcome {
        self.execute_as_with_recovery(
            channel,
            epoch,
            principal,
            op_body,
            tag_hex,
            None,
            None,
            |_| async { approval_unavailable("unsupported_platform") },
        )
        .await
    }

    /// Only the daemon supplies the shared recovery handlers. The callback receives
    /// a typed op after Direct admission, MAC verification and schema validation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_as_with_recovery<F: Future<Output = AdminOutcome>>(
        &self,
        channel: u16,
        epoch: u32,
        principal: Option<&Principal>,
        op_body: &[u8],
        tag_hex: &str,
        pending_confirmation: Option<Pending>,
        lock_context: Option<(&Arc<crate::ReadSurface>, &Arc<crate::RouteEpochs>)>,
        recover: impl FnOnce(RecoveryAdminOp) -> F,
    ) -> AdminOutcome {
        // Gate 1 uses the principal captured when the request was accepted.
        if !matches!(principal, Some(Principal::Direct)) {
            return AdminOutcome::Refused("admin ops require a direct bind".into());
        }
        if op_body.len() > MAX_OP_BODY_LEN {
            return AdminOutcome::Refused("admin op body too large".into());
        }
        let Some(tag) = decode_hex(tag_hex) else {
            return AdminOutcome::Refused("malformed auth tag".into());
        };

        // Gate 2 + atomic nonce claim. Hold the bind lock across verify+claim so two
        // concurrent replays of the same (nonce, tag) cannot both pass — exactly one
        // claims the nonce; the other sees it already taken.
        let claimed_nonce = {
            let mut binds = self.binds.lock();
            let Some(state) = binds.get_mut(&channel) else {
                return AdminOutcome::Refused("admin ops require a direct bind".into());
            };
            if state.epoch != epoch || !matches!(state.principal, Principal::Direct) {
                return AdminOutcome::Refused("admin ops require the same direct bind".into());
            }
            let Some(nonce) = state.nonce.as_ref() else {
                return AdminOutcome::Refused("no outstanding challenge".into());
            };
            if nonce.issued.elapsed() > NONCE_TTL {
                state.nonce = None;
                self.outstanding_nonces.fetch_sub(1, Ordering::SeqCst);
                return AdminOutcome::Refused("challenge expired".into());
            }
            // Verify the MAC over the exact op bytes BEFORE consuming the nonce, so a
            // wrong guess cannot burn a caller's outstanding challenge.
            let parts = TranscriptParts {
                vault_id: &self.vault_id,
                key_id: self.key_id,
                nonce: &nonce.bytes,
                op_body,
            };
            if !self.mac_key.verify(&parts, &tag) {
                return AdminOutcome::Refused("auth failed".into());
            }
            // Verified: claim the nonce (single-use). The next replay finds none.
            let claimed = state.nonce.take().expect("checked Some above");
            self.outstanding_nonces.fetch_sub(1, Ordering::SeqCst);
            claimed.bytes
        };
        let _ = claimed_nonce; // (kept for clarity; the claim is the side effect above)

        // Operator permissions calls use the same authenticated transcript as admin writes.
        // The provider's public parameters remain unchanged for Cingulate.
        if let Ok(mut body) = serde_json::from_slice::<serde_json::Value>(op_body) {
            if body["op"] == crate::recovery_lock_route::ADMIN_CONFIRM {
                use crate::recovery_lock_route::{ConfirmParams, Confirmation, Refusal};

                if self.while_direct(channel, epoch, || ()).is_none() {
                    return AdminOutcome::Ok(refusal("not_found", "permanent"));
                }
                if body["v"] != 1 {
                    return AdminOutcome::Ok(Refusal::InvalidParams.body());
                }
                let object = body.as_object_mut().expect("object has op and v");
                object.remove("op");
                object.remove("v");
                let pair = match ConfirmParams::parse(&body) {
                    Ok(pair) => pair,
                    Err(error) => return AdminOutcome::Ok(error.body()),
                };
                let Some((surface, routes)) = lock_context else {
                    return AdminOutcome::Ok(Refusal::Unavailable.body());
                };
                return self
                    .confirm_recovery_lock_from_terminal(
                        Confirmation::new(surface, self, pair),
                        routes,
                        channel,
                        epoch,
                        pending_confirmation,
                    )
                    .await;
            }
            if body["op"] == secret_edit_admin::OP {
                // A decode error can quote supplied data. The edit body can contain a value.
                let Ok(AdminOpBody::SecretEdit(edit)) = serde_json::from_slice(op_body) else {
                    return AdminOutcome::Ok(refusal("invalid_params", "permanent"));
                };
                if edit.v != 1 {
                    return AdminOutcome::Ok(refusal("invalid_params", "permanent"));
                }
                return self
                    .edit_secret_from_terminal(edit, channel, epoch, pending_confirmation)
                    .await;
            }
            if body["op"]
                .as_str()
                .is_some_and(AdminSecretProgramOp::recognizes)
            {
                let Ok(op) = serde_json::from_slice::<AdminSecretProgramOp>(op_body) else {
                    return refused("invalid_params", "permanent", None);
                };
                if !op.is_v1() {
                    return refused("invalid_params", "permanent", None);
                }
                let route = ProgramPlaceRoute::Terminal { channel, epoch };
                return match self
                    .execute_secret_program(route, op, pending_confirmation)
                    .await
                {
                    Ok(reply) => AdminOutcome::Ok(reply),
                    Err(ProgramPlaceRouteError::Place(error)) => program_place_refusal(error),
                    Err(ProgramPlaceRouteError::Confirmation(error)) => {
                        preparation_refusal(AdminPreparationFailure::Confirmation(error), false)
                    }
                };
            }
            if let Some(method) = body["op"]
                .as_str()
                .filter(|method| crate::secret_copies::is_op(method))
                .map(str::to_owned)
            {
                use crate::secret_copies::{Caller, Prepared, Request};
                if body["v"] != 2 {
                    return AdminOutcome::Refused(
                        "unsupported secret copies schema version".into(),
                    );
                }
                body.as_object_mut().expect("op member").remove("op");
                body.as_object_mut().expect("v member").remove("v");
                let Ok(request) = Request::parse(&method, &body) else {
                    return AdminOutcome::Refused("invalid secret copies parameters".into());
                };
                let prepared = match Prepared::new(
                    request,
                    Caller::Terminal,
                    None,
                    self.home.outbound(),
                    self.fleet_machine.as_deref(),
                    self.federation_budget,
                )
                .await
                {
                    Ok(prepared) => prepared,
                    Err(error) => return AdminOutcome::Ok(error),
                };
                let store = Arc::clone(self.engine.store());
                let checks = Arc::clone(&self.secret_checks);
                let Some(worker) = self.while_direct(channel, epoch, || {
                    tokio::task::spawn_blocking(move || prepared.run(&store, &checks))
                }) else {
                    return approval_unavailable("route_closed");
                };
                return match worker.await {
                    Ok(reply) => AdminOutcome::Ok(reply),
                    Err(_) => store_err(StoreOpError::Store("secret copies unavailable".into())),
                };
            }
            // Only this read is available here, not the other phone or desktop
            // operations. Recheck the bind after refreshing peer reports.
            if body["op"] == crate::secret_phone::LIST_OP {
                if body != serde_json::json!({"op": crate::secret_phone::LIST_OP, "v": 1}) {
                    return AdminOutcome::Refused("invalid secret list parameters".into());
                }
                let page = self.secret_page().await;
                let store = Arc::clone(self.engine.store());
                let clock = crate::secret_phone::approval_clock();
                let Some(worker) = self.while_direct(channel, epoch, || {
                    tokio::task::spawn_blocking(move || {
                        let reply = store.secret_terminal_list_with(page.inputs(), clock)?;
                        // Without a machine identity the page cannot select this
                        // computer's grants. Empty rows would be misleading.
                        if reply["mode"] == "fleet" && page.machine.is_none() {
                            return Err(credentials_core::agent_secret::SecretError::StoreError);
                        }
                        store.refresh_listed_program_places(page.machine.as_deref(), &reply);
                        Ok(crate::secret_phone::limit_shown_grants(reply))
                    })
                }) else {
                    return approval_unavailable("route_closed");
                };
                return match worker.await {
                    Ok(Ok(reply)) => AdminOutcome::Ok(reply),
                    _ => store_err(StoreOpError::Store("secret list unavailable".into())),
                };
            }
            if let Some(method) = body
                .get("op")
                .and_then(serde_json::Value::as_str)
                .filter(|m| matches!(*m, "permissions.list" | "permissions.revoke"))
                .map(str::to_owned)
            {
                if body.get("v").and_then(serde_json::Value::as_u64) != Some(1) {
                    return AdminOutcome::Refused("unsupported permissions schema version".into());
                }
                let object = body.as_object_mut().expect("object has op");
                object.remove("op");
                object.remove("v");
                let store = Arc::clone(self.engine.store());
                let machine = self.fleet_machine.clone();
                let Some(worker) = self.while_direct(channel, epoch, || {
                    tokio::task::spawn_blocking(move || {
                        Self::permissions_on(
                            &store,
                            &method,
                            &body,
                            ROUTE_ADMIN_ACTOR,
                            machine.as_deref(),
                        )
                    })
                }) else {
                    return approval_unavailable("route_closed");
                };
                return match worker.await {
                    Ok(Ok(v)) => AdminOutcome::Ok(v),
                    Ok(Err(_)) => AdminOutcome::Refused("invalid permissions params".into()),
                    Err(_) => store_err(StoreOpError::Store("permissions task failed".into())),
                };
            }
        }

        // Parse-AFTER-verify: the body is opaque until the MAC proves possession.
        let op: AdminOpBody = match serde_json::from_slice(op_body) {
            Ok(op) => op,
            Err(e) => {
                return AdminOutcome::Refused(AdminRefusal::Undecodable(e.to_string()).to_string())
            }
        };
        let version = validate_op(&op);
        let op = RecoveryAdminOp::split(op);
        if let Err(error) = version {
            if let ControlFlow::Break(RecoveryAdminOp::Transfer(transfer)) = &op {
                return self
                    .while_direct(channel, epoch, || {
                        AdminOutcome::Ok(transfer.invalid_params_body())
                    })
                    .unwrap_or_else(|| {
                        AdminOutcome::Refused("admin ops require the same direct bind".into())
                    });
            }
            return AdminDispatch::Local(Err(error)).into_admin_outcome();
        }
        let op = match op {
            ControlFlow::Break(op) => return recover(op).await,
            ControlFlow::Continue(op) => op,
        };
        if let AdminOpBody::ApprovalPreview { body, .. } = op {
            if matches!(*body, AdminOpBody::ApprovalPreview { .. }) {
                return refused("invalid_params", "permanent", None);
            }
            if let Err(error) = validate_op(&body) {
                return AdminDispatch::Local(Err(error)).into_admin_outcome();
            }
            let body = github_app_approval::asked_op(*body);
            if self.github_app_was_approved(&body) {
                return AdminOutcome::Ok(serde_json::json!({"confirm": false}));
            }
            let (body, question) = match self.prepare_login_move(body).await {
                Ok(prepared) => prepared,
                Err(refusal) => return login_move::admin_refusal(refusal),
            };
            let question = match question {
                Some(question) => Some(question),
                None => self.transfer_question(&body).await,
            };
            let store = Arc::clone(self.engine.store());
            let binds = Arc::clone(&self.binds);
            return match tokio::task::spawn_blocking(move || {
                if matches!(body, AdminOpBody::OperatorSign { .. }) {
                    return body.account_approval_summary();
                }
                // Material is intentionally blank in a preview. Only the authenticated
                // commit validates it, before any request for confirmation.
                let automations = advisory_automation_count(&store, &body).unwrap_or_default();
                advisory_plan(&store, &binds, &body, automations)
                    .and_then(|plan| plan.summary)
                    .map(|summary| question.unwrap_or(summary))
            })
            .await
            {
                Ok(Some(summary)) => {
                    AdminOutcome::Ok(serde_json::json!({"confirm": true, "summary": summary}))
                }
                Ok(None) => AdminOutcome::Ok(serde_json::json!({"confirm": false})),
                Err(_) => store_err(StoreOpError::Store("admin plan task failed".into())),
            };
        }
        let typed_not_found = matches!(
            op,
            AdminOpBody::SetChargeBasis { .. }
                | AdminOpBody::SetThisComputerOnly { .. }
                | AdminOpBody::SecretSetThisComputerOnly { .. }
        );
        if let AdminOpBody::GitHubAppCreateApprove { agent, .. } = op {
            return self.approve_github_app(agent, channel, epoch).await;
        }
        if let AdminOpBody::ModuleSecretSetAside {
            module,
            name,
            expected_version,
            ..
        } = op
        {
            return self
                .set_aside_module_secret_from_terminal(
                    module,
                    name,
                    expected_version,
                    channel,
                    epoch,
                    pending_confirmation,
                )
                .await;
        }
        let (op, approval) = match self.take_github_app_approval(&op, channel, epoch) {
            Some(approval) => (op, approval),
            None => match self
                .prepare_admin_with_cancel(op, channel, epoch, pending_confirmation)
                .await
            {
                Ok(value) => value,
                Err(failure) => return preparation_refusal(failure, typed_not_found),
            },
        };
        match self
            .dispatch(op, ROUTE_ADMIN_ACTOR, AdminAdmission::Direct(approval))
            .await
        {
            AdminDispatch::Local(Err(AdminApplyError::Store(StoreOpError::NotFound)))
                if typed_not_found =>
            {
                refused("not_found", "permanent", None)
            }
            result => result.into_admin_outcome(),
        }
    }

    async fn confirm_recovery_lock_from_terminal(
        &self,
        confirmation: crate::recovery_lock_route::Confirmation,
        routes: &Arc<crate::RouteEpochs>,
        channel: u16,
        epoch: u32,
        mut pending: Option<Pending>,
    ) -> AdminOutcome {
        use crate::recovery_lock_route::Refusal;

        let question = match confirmation.precheck(routes, channel, epoch).await {
            Ok(question) => question,
            Err(error) => return AdminOutcome::Ok(error.body()),
        };
        if self.while_direct(channel, epoch, || ()).is_none() {
            return AdminOutcome::Ok(Refusal::Unavailable.body());
        }
        let ask = confirm_admin(self.desktop_confirmation(), question);
        let answer = match &mut pending {
            Some(pending) => tokio::select! {
                biased;
                () = pending.cancelled() => return AdminOutcome::Ok(Refusal::Unavailable.body()),
                answer = ask => answer,
            },
            None => ask.await,
        };
        if let Err(error) = answer {
            return AdminOutcome::Ok(
                match error {
                    AdminConfirmRefusal::Declined(_) => Refusal::Declined,
                    AdminConfirmRefusal::Unavailable(_) => Refusal::Unavailable,
                }
                .body(),
            );
        }

        let routes = Arc::clone(routes);
        let binds = Arc::clone(&self.binds);
        let cancelled = pending.as_ref().map(Pending::cancellation);
        tokio::task::spawn_blocking(move || {
            let Ok(_guard) = routes.recovery_change_lock().lock() else {
                return AdminOutcome::Ok(Refusal::Store.body());
            };
            // Once the change starts, hold the route and cancellation state stable until commit.
            let _bind_changes = binds.lock_changes();
            if !binds.lock().get(&channel).is_some_and(|bind| {
                bind.epoch == epoch && matches!(bind.principal, Principal::Direct)
            }) {
                return AdminOutcome::Ok(Refusal::Unavailable.body());
            }
            let signal = cancelled.as_ref().map(|signal| signal.borrow());
            if signal.as_ref().is_some_and(|signal| **signal) {
                return AdminOutcome::Ok(Refusal::Unavailable.body());
            }
            AdminOutcome::Ok(
                confirmation
                    .accept(ROUTE_ADMIN_ACTOR)
                    .unwrap_or_else(Refusal::body),
            )
        })
        .await
        .unwrap_or_else(|_| AdminOutcome::Ok(Refusal::Store.body()))
    }

    async fn set_aside_module_secret_from_terminal(
        &self,
        module: String,
        name: String,
        expected_version: u64,
        channel: u16,
        epoch: u32,
        mut pending: Option<Pending>,
    ) -> AdminOutcome {
        use credentials_core::store::module_secrets::{ModuleSecretError, ModuleSecretOwner};

        let refusal = |error| store_err(StoreOpError::ModuleSecret(error));
        let store = Arc::clone(self.engine.store());
        let checked = tokio::task::spawn_blocking(move || {
            let owner = ModuleSecretOwner::new(&module)?;
            store.check_module_secret_set_aside(&owner, &name, Some(expected_version))
        })
        .await;
        let checked = match checked {
            Ok(Ok(checked)) => checked,
            Ok(Err(error)) => return refusal(error),
            Err(_) => return refusal(ModuleSecretError::Store),
        };
        // Use the terminal confirmation carrier so a headless vault can ask on
        // the command's terminal. Leave the confirmation kind unset so no safety
        // level can skip the question as routine.
        let request =
            OperatorConfirmRequest::new(crate::module_secret::SET_ASIDE_QUESTION, channel, epoch);
        let ask = confirm_admin(self.desktop_confirmation(), request);
        let answer = match &mut pending {
            Some(pending) => tokio::select! {
                biased;
                () = pending.cancelled() => return approval_unavailable("caller_cancelled"),
                answer = ask => answer,
            },
            None => ask.await,
        };
        if let Err(error) = answer {
            return preparation_refusal(AdminPreparationFailure::Confirmation(error), false);
        }

        let store = Arc::clone(self.engine.store());
        let binds = Arc::clone(&self.binds);
        let cancelled = pending.as_ref().map(Pending::cancellation);
        let result = tokio::task::spawn_blocking(move || {
            // Keep the direct bind stable until commit. Take the bind-change
            // lock before entering the store transaction, like other admin writes.
            let _bind_changes = binds.lock_changes();
            store.set_aside_module_secret(&checked, || {
                let live = binds.lock().get(&channel).is_some_and(|bind| {
                    bind.epoch == epoch && matches!(bind.principal, Principal::Direct)
                });
                let signal = cancelled.as_ref().map(|signal| signal.borrow());
                (live && !signal.as_ref().is_some_and(|signal| **signal)).then_some(signal)
            })
        })
        .await;
        match result {
            Ok(Ok(Some(done))) => {
                AdminOutcome::Ok(serde_json::json!({"set_aside": done.set_aside}))
            }
            Ok(Ok(None)) => approval_unavailable("route_closed"),
            Ok(Err(error)) => refusal(error),
            Err(_) => refusal(ModuleSecretError::Store),
        }
    }

    pub(crate) async fn execute_secret_program(
        &self,
        route: ProgramPlaceRoute<'_>,
        op: AdminSecretProgramOp,
        pending_confirmation: Option<Pending>,
    ) -> Result<serde_json::Value, ProgramPlaceRouteError> {
        use AdminSecretProgramOp::{Add, Check, Confirm, Remove};
        use ProgramPlaceUpdateTarget as Target;
        let live = || route.is_live(self);
        if !live() {
            return Err(ProgramPlaceOperationError::RouteClosed.into());
        }
        let actor = route.actor();
        let store = self.engine.store();
        let owner = |name, incarnation| self.secret_program_owner(name, incarnation);
        let (owner, target, selection) = match &op {
            Check { path, .. } => {
                return Ok(store.check_secret_program(path).await?.check_body(path))
            }
            Remove {
                name,
                incarnation,
                place_id,
                ..
            } => {
                let removed = store.remove_secret_program_audited(
                    owner(name, incarnation),
                    place_id,
                    actor,
                    route.is_terminal(),
                    live,
                )?;
                return Ok(serde_json::json!({"removed":removed}));
            }
            Add {
                name,
                incarnation,
                path,
                file,
                sha256,
                ..
            } => (
                owner(name, incarnation),
                Target::Add { path },
                ProgramPlaceSelection { file, sha256 },
            ),
            Confirm {
                name,
                incarnation,
                place_id,
                file,
                sha256,
                ..
            } => (
                owner(name, incarnation),
                Target::Confirm { place_id },
                ProgramPlaceSelection { file, sha256 },
            ),
        };
        let place = match store
            .prepare_secret_program_update(owner, target, selection)
            .await?
        {
            ProgramPlaceUpdatePlan::Unchanged(place) => place,
            ProgramPlaceUpdatePlan::Change(change) => {
                let summary = program_place_question(
                    matches!(target, Target::Confirm { .. }),
                    change.name(),
                    change.path(),
                    change.file(),
                )?;
                if !live() {
                    return Err(ProgramPlaceOperationError::RouteClosed.into());
                }
                let ask = confirm_admin(self.desktop_confirmation(), route.question(summary));
                let answer = if let Some(mut pending) = pending_confirmation {
                    tokio::select! {
                        biased;
                        () = pending.cancelled() => Err(AdminConfirmRefusal::Unavailable("caller_cancelled".into())),
                        answer = ask => answer,
                    }
                } else {
                    ask.await
                };
                answer.map_err(ProgramPlaceRouteError::Confirmation)?;
                store
                    .finish_secret_program_update(
                        change,
                        actor,
                        crate::secret_phone::approval_clock(),
                        live,
                    )
                    .await?
            }
        };
        Ok(serde_json::json!({"program":place.body()}))
    }

    pub(crate) fn secret_program_owner<'a>(
        &'a self,
        name: &'a str,
        incarnation: &'a str,
    ) -> SecretProgramPlaceOwner<'a> {
        SecretProgramPlaceOwner {
            machine_id: self.fleet_machine.as_deref(),
            name,
            incarnation,
        }
    }

    /// The question before a key is sent to another computer, with that computer's name.
    /// `None` when nobody is asked, or when the name isn't known: the store's own wording
    /// then names the member id.
    async fn transfer_question(&self, op: &AdminOpBody) -> Option<String> {
        use crate::manage_phone::{Fill, Sentence};
        let AdminOpBody::TransferSend {
            credential_id, to, ..
        } = op
        else {
            return None;
        };
        let store = Arc::clone(self.engine.store());
        let settings = tokio::task::spawn_blocking(move || store.advisory_safety_settings());
        if settings.await.ok()?.terminal_widening != TerminalWidening::Approve {
            return None;
        }
        let budget = tokio::time::Instant::now() + self.federation_budget;
        let names = self.login_moves().computer_names(budget).await;
        let question = Sentence::default()
            .words("Give ")
            .name(Fill::Computer, names.name(to)?)
            .words(" its own copy of ")
            .name(Fill::Row, credential_id)
            .words("?");
        Some(question.fit())
    }

    pub(crate) async fn prepare_admin(
        &self,
        op: AdminOpBody,
        channel: u16,
        epoch: u32,
    ) -> Result<(AdminOpBody, DirectApproval), AdminPreparationFailure> {
        self.prepare_admin_with_cancel(op, channel, epoch, None)
            .await
    }

    async fn prepare_admin_with_cancel(
        &self,
        op: AdminOpBody,
        channel: u16,
        epoch: u32,
        pending_confirmation: Option<Pending>,
    ) -> Result<(AdminOpBody, DirectApproval), AdminPreparationFailure> {
        let (op, question) = self
            .prepare_login_move(op)
            .await
            .map_err(AdminPreparationFailure::LoginMove)?;
        let question = match question {
            Some(question) => Some(question),
            None => self.transfer_question(&op).await,
        };
        let store = Arc::clone(self.engine.store());
        let binds = Arc::clone(&self.binds);
        let plan = tokio::task::spawn_blocking(move || {
            op.validate_before_approval()?;
            let account_approval = op.plan_account_approval(&store)?;
            if let AdminOpBody::SetThisComputerOnly {
                credential_id,
                incarnation,
                items,
                ..
            } = &op
            {
                let marked =
                    store.check_this_computer_only_target(credential_id, incarnation.as_deref())?;
                // A stale or missing reviewed set refuses before the person is asked.
                // Setting an existing mark is a no-op and reviews nothing.
                if op.keeps_only_here().is_some() && !marked {
                    store.check_keep_here_sync_change(
                        "credential",
                        credential_id,
                        items.as_deref(),
                    )?;
                }
            }
            if let AdminOpBody::SecretSetThisComputerOnly {
                name,
                incarnation,
                items,
                ..
            } = &op
            {
                let keep = op.keeps_secret_only_here().is_some();
                let marked = store.check_secret_this_computer_only_target(
                    name,
                    incarnation.as_deref(),
                    keep,
                )?;
                // As for a saved key: refuse a stale or missing set before asking.
                if keep && !marked {
                    store.check_keep_here_sync_change("secret", name, items.as_deref())?;
                }
            }
            if let AdminOpBody::SetChargeBasis {
                credential_id,
                incarnation,
                items,
                ..
            } = &op
            {
                if op.widening_class() != WideningClass::Never {
                    store.check_credential_sync_change(credential_id, items.as_deref())?;
                    store.validate_charge_basis_target(credential_id, incarnation.as_deref())?;
                }
            }
            let automations = advisory_automation_count(&store, &op)?;
            let plan = advisory_plan(&store, &binds, &op, automations);
            // The write checks this set again, but a person must not confirm a change
            // that is then refused because the synced values were not reviewed.
            if let AdminOpBody::SetCategory {
                credential_id,
                items,
                ..
            } = &op
            {
                if plan.as_ref().is_some_and(|plan| !plan.effects.is_empty()) {
                    store.check_credential_sync_change(credential_id, items.as_deref())?;
                }
            }
            Ok::<_, StoreOpError>((op, plan, account_approval))
        })
        .await;
        let (op, plan, account_approval) = match plan {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => return Err(AdminPreparationFailure::Store(error)),
            Err(_) => {
                return Err(AdminPreparationFailure::Store(StoreOpError::Store(
                    "admin plan task failed".into(),
                )))
            }
        };
        #[cfg(test)]
        if let Some(planned) = self.plan_finished.get() {
            planned.notify_one();
        }
        let mut effects = WideningEffects::new();
        let mandatory = plan.filter(|plan| !plan.effects.is_empty());
        let summary = mandatory
            .as_ref()
            .and_then(|plan| plan.summary.clone())
            .map(|summary| question.unwrap_or(summary));
        if let Some(plan) = &account_approval {
            if self.while_direct(channel, epoch, || ()).is_none() {
                return Err(AdminPreparationFailure::Confirmation(
                    AdminConfirmRefusal::Unavailable("route_closed".into()),
                ));
            }
            let ask = confirm_account_approval(
                self.desktop_confirmation(),
                plan.summary(),
                channel,
                epoch,
            );
            let answer = if let Some(mut pending) = pending_confirmation {
                tokio::select! {
                    biased;
                    () = pending.cancelled() => Err(AdminConfirmRefusal::Unavailable("caller_cancelled".into())),
                    answer = ask => answer,
                }
            } else {
                ask.await
            };
            answer.map_err(AdminPreparationFailure::Confirmation)?;
        } else if let Some(summary) = summary {
            let request = OperatorConfirmRequest::new(summary, channel, epoch);
            confirm_admin(self.desktop_confirmation(), request)
                .await
                .map_err(AdminPreparationFailure::Confirmation)?;
            if let Some(plan) = mandatory {
                effects = plan.effects;
            }
        }
        Ok((
            op,
            DirectApproval {
                channel,
                epoch,
                effects,
                account_approval,
            },
        ))
    }

    pub(crate) fn while_direct<T>(
        &self,
        channel: u16,
        epoch: u32,
        start: impl FnOnce() -> T,
    ) -> Option<T> {
        let binds = self.binds.lock();
        if !binds
            .get(&channel)
            .is_some_and(|bind| bind.epoch == epoch && matches!(bind.principal, Principal::Direct))
        {
            return None;
        }
        Some(start())
    }

    pub(crate) fn direct_route_live(
        &self,
        channel: u16,
        epoch: u32,
    ) -> impl Fn() -> bool + Send + 'static {
        let binds = Arc::clone(&self.binds);
        move || {
            binds.lock().get(&channel).is_some_and(|bind| {
                bind.epoch == epoch && matches!(bind.principal, Principal::Direct)
            })
        }
    }

    pub(crate) async fn dispatch(
        &self,
        op: AdminOpBody,
        actor: &str,
        admission: AdminAdmission<'_>,
    ) -> AdminDispatch {
        let ControlFlow::Continue(op) = RecoveryAdminOp::split(op) else {
            return AdminDispatch::Daemon(match admission {
                AdminAdmission::Exempt(_)
                | AdminAdmission::OperatorConfirmed(..)
                | AdminAdmission::Phone(_) => refused("operator_op_not_allowed", "permanent", None),
                AdminAdmission::Direct(_) => approval_unavailable("unsupported_platform"),
            });
        };
        // Validate even the ops that take the asynchronous daemon path: a version
        // this build does not understand must never reach an outbound call.
        if let Err(error) = validate_op(&op) {
            return AdminDispatch::Local(Err(error));
        }
        if let AdminOpBody::SecretRevokeGrant {
            request: SecretRevokeGrantRequest::Shown { shown },
            ..
        } = op
        {
            let route = match admission {
                AdminAdmission::Direct(approval) => ShownRevokeRoute::Direct {
                    channel: approval.channel,
                    epoch: approval.epoch,
                },
                AdminAdmission::Exempt(Some((bind, epochs))) => {
                    ShownRevokeRoute::Desktop(bind, epochs)
                }
                _ => {
                    return AdminDispatch::Daemon(refused(
                        "operator_op_not_allowed",
                        "permanent",
                        None,
                    ))
                }
            };
            return self.dispatch_shown_revoke(shown, actor, route).await;
        }
        if op.saves_port_or_address() {
            crate::secret_ports::refresh(self.engine.store(), self.home.outbound()).await;
        }
        // Daemon-only ops never reach the synchronous `apply` path.
        if op.requires_daemon() {
            let started = tokio::time::Instant::now();
            let budget = started + self.federation_budget;
            let (op, approval) = match admission {
                AdminAdmission::Direct(approval)
                    if matches!(
                        op,
                        AdminOpBody::RecoveryPasskeyPhoneRequest { .. }
                            | AdminOpBody::RecoveryPasskeyPhoneStatus { .. }
                    ) =>
                {
                    // Neither operation can widen access or change the store. Keep
                    // the live-bind check without queuing a store admission task.
                    if self
                        .while_direct(approval.channel, approval.epoch, || ())
                        .is_none()
                    {
                        return AdminDispatch::Daemon(approval_unavailable("route_closed"));
                    }
                    (op, None)
                }
                AdminAdmission::Direct(approval) => {
                    let guard = if let Some(id) = op
                        .lock_id()
                        .filter(|_| op.widening_class() != WideningClass::Never)
                    {
                        match tokio::time::timeout_at(budget, self.engine.acquire_admin_lock(id))
                            .await
                        {
                            Ok(guard) => Some(guard),
                            Err(_) => {
                                return AdminDispatch::Daemon(refused(
                                    "admin_lock_busy",
                                    "transient",
                                    None,
                                ))
                            }
                        }
                    } else {
                        None
                    };
                    let store = Arc::clone(self.engine.store());
                    let binds = Arc::clone(&self.binds);
                    let DirectApproval {
                        channel,
                        epoch,
                        effects,
                        ..
                    } = approval;
                    let Some(worker) = self.while_direct(channel, epoch, || {
                        tokio::task::spawn_blocking(move || {
                            let _guard = guard;
                            with_approval(&binds, Some(&effects), |context| {
                                store.check_admin_approval(ApprovalGuard::for_op(&op, context))
                            })?;
                            Ok::<_, StoreOpError>((op, effects))
                        })
                    }) else {
                        return AdminDispatch::Daemon(approval_unavailable("route_closed"));
                    };
                    match worker.await {
                        Ok(Ok((op, effects))) => (op, Some(effects)),
                        Ok(Err(error)) => return AdminDispatch::Daemon(store_err(error)),
                        Err(_) => {
                            return AdminDispatch::Daemon(store_err(StoreOpError::Store(
                                "admin admission task failed".into(),
                            )))
                        }
                    }
                }
                AdminAdmission::Exempt(_) => (op, None),
                AdminAdmission::OperatorConfirmed(approval, bind, epochs)
                    if matches!(
                        op,
                        AdminOpBody::LoginMove { .. } | AdminOpBody::LoginMoveCancel { .. }
                    ) =>
                {
                    if bind.while_live(epochs, || ()).is_none() {
                        return AdminDispatch::BindChanged;
                    }
                    (op, Some(approval.effects))
                }
                AdminAdmission::OperatorConfirmed(..) | AdminAdmission::Phone(_) => {
                    return AdminDispatch::Daemon(refused(
                        "operator_op_not_allowed",
                        "permanent",
                        None,
                    ))
                }
            };
            if matches!(
                op,
                AdminOpBody::LoginMove { .. } | AdminOpBody::LoginMoveCancel { .. }
            ) {
                return AdminDispatch::LoginMove(
                    self.dispatch_login_move(&op, actor, approval.as_ref(), budget)
                        .await,
                );
            }
            return AdminDispatch::Daemon(match op {
                AdminOpBody::SecretSwitchDryRun(args) => {
                    self.secret_switch_dry_run(args.confirmed_readers, budget)
                        .await
                }
                AdminOpBody::SecretSwitchStart(args) => {
                    self.secret_switch_start(args.confirmed_readers, budget)
                        .await
                }
                // Answered on the authenticated route before any op is dispatched.
                op @ AdminOpBody::GitHubAppCreateApprove { .. } => no_daemon_admin_path(&op),
                AdminOpBody::GitHubAppRelaySlotOpen { .. } => {
                    self.github_apps.relay_slot_open(&self.engine).await
                }
                AdminOpBody::RelayKey(args) => match self.relay_keys.get() {
                    Some(keys) => match keys.command(&self.engine, args).await {
                        Some(value) => AdminOutcome::Ok(value),
                        None => no_daemon_admin_path(&AdminOpBody::RelayKey(args)),
                    },
                    None => no_daemon_admin_path(&AdminOpBody::RelayKey(args)),
                },
                AdminOpBody::GitHubAppCreateComplete {
                    code, agent, slot, ..
                } => {
                    // The exchange returns the only copy of the App credential. Once
                    // admitted, always record it, even if the setting or bind changes.
                    self.github_apps
                        .create_complete(&self.engine, code.into(), &agent, slot.as_deref())
                        .await
                }
                AdminOpBody::GitHubAppRelayRetry { slug, .. } => {
                    self.github_apps.relay_retry(&self.engine, &slug).await
                }
                AdminOpBody::GitHubAppInstallCheck { agent, .. } => {
                    self.github_apps
                        .install_check(&self.engine, self.home.outbound(), &agent)
                        .await
                }
                AdminOpBody::GitHubAppWebhookRotate { slug, .. } => {
                    self.github_apps.webhook_rotate(&self.engine, &slug).await
                }
                op @ AdminOpBody::RecoveryPasskeyPhoneRequest { .. } => {
                    match self.phone_requests.get() {
                        Some(requests) => {
                            Arc::clone(requests)
                                .request_file(
                                    self.engine.store(),
                                    self.home.outbound(),
                                    started + REQUEST_OP_LIMIT,
                                )
                                .await
                        }
                        None => no_daemon_admin_path(&op),
                    }
                }
                ref op @ AdminOpBody::RecoveryPasskeyPhoneStatus { ref request_id, .. } => {
                    match self.phone_requests.get() {
                        Some(requests) => requests.request_status(request_id),
                        None => no_daemon_admin_path(op),
                    }
                }
                other => {
                    self.dispatch_federation(other, approval.as_ref(), budget)
                        .await
                }
            });
        }
        // Apply through the SHARED core applier so the online and offline admin paths
        // can never diverge in what an op does. A credential-scoped op runs under the
        // engine's per-credential single-flight lock (same lock a refresh holds), so
        // an admin write and a refresh for one credential are strictly serialized;
        // revoke-by-handle names no credential, so it commits directly.
        let is_status = matches!(op, AdminOpBody::Status { .. });
        let recovery_status = if is_status {
            self.login_data_dir()
                .map(|dir| (dir.to_path_buf(), self.fleet_recovery()))
        } else {
            None
        };
        let guard = match op.lock_id() {
            Some(id) => Some(self.engine.acquire_admin_lock(id).await),
            None => None,
        };
        let store = Arc::clone(self.engine.store());
        let binds = Arc::clone(&self.binds);
        let machine = match (&op, &self.fleet_machine) {
            (AdminOpBody::GitHubAppManifestPrepare { .. }, Some(machine)) => Some(machine.clone()),
            _ => None,
        };
        let new_app_agent = match &op {
            AdminOpBody::GitHubAppManifestPrepare { agent, .. } => Some(agent.clone()),
            _ => None,
        };
        let outbound = self.home.outbound().cloned();
        let actor = actor.to_owned();
        let spawn = move |effects: Option<WideningEffects>,
                          incarnation: Option<String>,
                          terminal: bool,
                          account_approval: Option<
            credentials_core::admin_ops::AccountApprovalPlan,
        >| {
            tokio::task::spawn_blocking(move || {
                // The worker owns the admission guard: a dropped reply cannot unlock
                // the credential before this mutation commits.
                let _guard = guard;
                let actor = actor.as_str();
                // The removal deletes who the App belonged to, so read that first.
                let removed_app = match &op {
                    AdminOpBody::Remove { id, .. } => {
                        github_app_admin::RemovedApp::read(&store, id)
                    }
                    _ => None,
                };
                let mut result = with_approval(&binds, effects.as_ref(), |context| {
                    if let Some(plan) = account_approval {
                        credentials_core::admin_ops::apply_with_confirmed_account_approval(
                            &store, op, actor, context, plan,
                        )
                        .map_err(AdminApplyError::Store)
                    } else if terminal {
                        credentials_core::admin_ops::apply_terminal(
                            &store,
                            op,
                            actor,
                            context,
                            machine.as_deref(),
                        )
                        .map_err(AdminApplyError::Store)
                    } else if let Some(incarnation) = incarnation.as_deref() {
                        credentials_core::admin_ops::apply_fenced(
                            &store,
                            op,
                            actor,
                            context,
                            IncarnationFence::expect(incarnation),
                        )
                        .map_err(AdminApplyError::Store)
                    } else if let Some(machine) = machine.as_deref() {
                        credentials_core::admin_ops::apply_on_machine(
                            &store, op, actor, context, machine,
                        )
                        .map_err(AdminApplyError::Store)
                    } else {
                        apply_unlocked(&store, op, actor, context)
                    }
                });
                if let (Ok(_), Some(app)) = (&result, removed_app) {
                    github_app_admin::clear_after_removal(outbound, app);
                }
                if is_status {
                    if let Ok(value) = &mut result {
                        value["recovery_opens_with"] = serde_json::json!([]);
                        if let Some((dir, fleet)) = recovery_status {
                            let (fleet_id, conflict) = fleet.status();
                            if let Ok(status) =
                                store.live_recovery_status(&dir, (fleet_id.as_deref(), conflict))
                            {
                                value["recovery_key_id"] = serde_json::json!(status.key_id);
                                value["recovery_change_pending"] =
                                    serde_json::json!(status.change_pending);
                                value["recovery_key_unreadable"] =
                                    serde_json::json!(status.unreadable);
                                status.coverage.attach(value);
                            }
                        }
                    }
                    if let (Ok(value), Ok(Some(copy))) = (&mut result, store.trusted_catalog_copy())
                    {
                        credentials_core::charge_basis::CatalogCopyStatus::new(
                            &copy,
                            store.catalog_copy_confirmed_at_ms(&copy),
                            chrono::Utc::now().timestamp_millis().max(0) as u64,
                        )
                        .attach(value);
                    }
                }
                result
            })
        };
        let worker = match admission {
            AdminAdmission::Exempt(Some((bind, epochs))) => {
                match bind.while_live(epochs, || spawn(None, None, false, None)) {
                    Some(worker) => worker,
                    None => return AdminDispatch::BindChanged,
                }
            }
            AdminAdmission::Exempt(None) => spawn(None, None, false, None),
            AdminAdmission::OperatorConfirmed(DirectApproval { effects, .. }, bind, epochs) => {
                match bind.while_live(epochs, || spawn(Some(effects), None, false, None)) {
                    Some(worker) => worker,
                    None => return AdminDispatch::BindChanged,
                }
            }
            AdminAdmission::Phone(PhoneApproval {
                channel,
                epoch,
                epochs,
                effects,
                incarnation,
            }) => {
                // A rebound phone route gets no write and no reply.
                let live = crate::operator_admission::while_live(epochs, channel, epoch, || {
                    spawn(Some(effects), incarnation, false, None)
                });
                match live {
                    Some(worker) => worker,
                    None => return AdminDispatch::BindChanged,
                }
            }
            AdminAdmission::Direct(DirectApproval {
                channel,
                epoch,
                effects,
                account_approval,
            }) => {
                let Some(worker) = self.while_direct(channel, epoch, || {
                    spawn(Some(effects), None, true, account_approval)
                }) else {
                    return AdminDispatch::Daemon(approval_unavailable("route_closed"));
                };
                worker
            }
        };
        let mut result = worker.await.unwrap_or_else(|_| {
            Err(AdminApplyError::Store(StoreOpError::Store(
                "admin store task failed".into(),
            )))
        });
        if let (Ok(value), Some(agent)) = (&mut result, new_app_agent) {
            if value["status"] == "absent" {
                match self
                    .github_apps
                    .check_new_app(self.engine.store(), self.home.outbound(), &agent)
                    .await
                {
                    Ok(Some(slug)) => value["replaces"] = serde_json::json!(slug),
                    Ok(None) => {}
                    Err(refusal) => return AdminDispatch::Daemon(refusal),
                }
            }
        }
        if let Ok(value) = &mut result {
            if is_status {
                let (id, conflict, known) = self.fleet_recovery.status_with_known();
                value["fleet_recovery_key_id"] = serde_json::json!(id);
                value["fleet_recovery_key_conflict"] = serde_json::json!(conflict);
                value["fleet_recovery_key_known"] = serde_json::json!(known);
                if self.engine.store().connected_devices_update_needed() {
                    value["connected_devices"] = serde_json::json!("update_needed");
                }
            }
            if value
                .get("declared_grants_incomplete")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
            {
                tracing::warn!(target: "ck_claustrum::admin_surface", "declared grants could not be read completely");
            }
        }
        AdminDispatch::Local(result)
    }

    async fn dispatch_shown_revoke(
        &self,
        shown: ShownRevokeRequest,
        actor: &str,
        route: ShownRevokeRoute<'_>,
    ) -> AdminDispatch {
        if route.while_live(self, || ()).is_none() {
            return route.closed();
        }
        if !shown.is_valid() {
            return AdminDispatch::Local(Err(AdminApplyError::Store(StoreOpError::Encode(
                "invalid_params: invalid shown grant reference".into(),
            ))));
        }
        // The submitted reference is the operator's choice from the list, not proof
        // that the list is still current. Only evidence from this request can be used.
        let store = Arc::clone(self.engine.store());
        let machine = self.fleet_machine.clone();
        let clock = crate::secret_phone::approval_clock();
        let asker = self.grant_state_asker();
        let evidence = crate::federation::shown_revoke::collect(
            Arc::clone(&store),
            &shown,
            machine.as_deref(),
            clock(),
            asker.as_deref(),
        )
        .await;
        let actor = actor.to_owned();
        let terminal = matches!(route, ShownRevokeRoute::Direct { .. });
        let Some(worker) = route.while_live(self, || {
            tokio::task::spawn_blocking(move || {
                if terminal {
                    store.secret_terminal_revoke_shown(
                        &shown,
                        machine.as_deref(),
                        &evidence,
                        &actor,
                        clock,
                    )
                } else {
                    store.secret_operator_revoke_shown(
                        &shown,
                        machine.as_deref(),
                        &evidence,
                        &actor,
                        clock,
                    )
                }
            })
        }) else {
            return route.closed();
        };
        let result = match worker.await {
            Ok(Ok(Ok(reply))) => Ok(reply),
            Ok(Ok(Err(SecretError::PairingUnavailable))) => {
                Err(AdminApplyError::ShownRevokeUnavailable)
            }
            Ok(Err(error)) => Err(AdminApplyError::Store(error)),
            _ => Err(AdminApplyError::Store(StoreOpError::Store(
                "secret grant revoke failed".into(),
            ))),
        };
        AdminDispatch::Local(result)
    }
}

// ---------------------------------------------------------------------------------
// The federation admin hook
// ---------------------------------------------------------------------------------

/// The callosum method whose reply names this computer (`self`) and every paired
/// member's current pairing id.
const PAIRED_DEVICES_READ: &str = "callosum.paired_devices_read";

impl AdminSurface {
    /// The transfer ops, with the outbound client the home was given at startup. The
    /// attach takes effect once; later calls find it already set.
    fn transfers(&self) -> &crate::federation::Transfers {
        if let Some(client) = self.home.outbound() {
            let _ = self.transfers.attach_outbound(client.clone());
        }
        &self.transfers
    }

    /// Run `commit` under `credential_id`'s admin lock, the lock a refresh of that
    /// record holds. `commit` is synchronous, so no lock is ever held across an
    /// outbound await. Waiting for the lock counts against the op's `budget`: a lock
    /// not obtained in time commits nothing and answers `admin_lock_busy` (transient).
    async fn locked<T>(
        &self,
        credential_id: &str,
        budget: tokio::time::Instant,
        commit: impl FnOnce(&EncryptedStore) -> Result<T, StoreOpError>,
    ) -> Result<T, AdminOutcome> {
        match tokio::time::timeout_at(budget, self.engine.with_admin_lock(credential_id, commit))
            .await
        {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(store_err(error)),
            Err(_) => Err(refused("admin_lock_busy", "transient", None)),
        }
    }

    /// The admin ops that await outbound calls. Each runs only the stages it needs, in
    /// this order: an outbound pre-step (a key or pairing lookup, a home fetch), then one
    /// synchronous store commit, under the record's admin lock where the op writes a
    /// record, then an outbound post-step (a send's delivery, only after its commit). A
    /// send has all three; a resume only redelivers. Every outbound call of one op
    /// shares the budget started at admission, including waits for the record lock.
    async fn dispatch_federation(
        &self,
        op: AdminOpBody,
        effects: Option<&WideningEffects>,
        budget: tokio::time::Instant,
    ) -> AdminOutcome {
        let store = self.engine.store();
        let approval = RecordingApproval {
            binds: &self.binds,
            effects,
            op: &op,
        };
        match op.clone() {
            AdminOpBody::FederationSelfSet { member, .. } => {
                if let Err(refusal) = self.check_self_member(&member, budget).await {
                    return refusal;
                }
                match store.set_federation_self_member_audited(
                    &member,
                    AuditCtx::route_admin(AuditOp::FederationSelfSet, ROUTE_ADMIN_ACTOR),
                ) {
                    Ok(changed) => AdminOutcome::Ok(
                        serde_json::json!({ "self_member": member, "changed": changed }),
                    ),
                    Err(error) => store_err(error),
                }
            }
            AdminOpBody::TransferInit { self_member, .. } => {
                if let Err(refusal) = self.check_self_member(&self_member, budget).await {
                    return refusal;
                }
                match self
                    .locked(VAULT_TRANSFER_ID, budget, |store| {
                        approval.write(|guard| {
                            init_transfer_key(store, &self_member, ROUTE_ADMIN_ACTOR, guard)
                        })
                    })
                    .await
                {
                    Ok(reply) => AdminOutcome::Ok(reply),
                    Err(refusal) => refusal,
                }
            }
            AdminOpBody::TransferSend {
                credential_id, to, ..
            } => {
                let transfers = self.transfers();
                let plan = match transfers.send_prepare(&credential_id, &to).await {
                    Ok(plan) => plan,
                    Err(refusal) => return transfer_refused(&refusal),
                };
                let row = match self
                    .locked(plan.credential_id(), plan.budget(), |_| {
                        Ok(transfers.send_commit(&plan))
                    })
                    .await
                {
                    Ok(Ok(row)) => row,
                    Ok(Err(refusal)) => return transfer_refused(&refusal),
                    Err(refusal) => return refusal,
                };
                AdminOutcome::Ok(send_report(&transfers.send_deliver(&row, &plan).await))
            }
            AdminOpBody::TransferResume { transfer_id, .. } => {
                match self.transfers().resume(&transfer_id).await {
                    Ok(report) => AdminOutcome::Ok(send_report(&report)),
                    Err(refusal) => transfer_refused(&refusal),
                }
            }
            AdminOpBody::TransferAccept {
                transfer_id,
                from,
                replace,
                ..
            } => {
                let transfers = self.transfers();
                let plan = match transfers.accept_prepare(&transfer_id, &from, replace).await {
                    Ok(crate::federation::AcceptStep::Decided(report)) => {
                        return AdminOutcome::Ok(accept_report(&report))
                    }
                    Ok(crate::federation::AcceptStep::Ready(plan)) => plan,
                    Err(refusal) => return transfer_refused(&refusal),
                };
                match self
                    .locked(plan.credential_id(), budget, |_| {
                        Ok(approval.write(|guard| transfers.accept_commit_approved(&plan, guard)))
                    })
                    .await
                {
                    Ok(Ok(report)) => AdminOutcome::Ok(accept_report(&report)),
                    Ok(Err(refusal)) => transfer_refused(&refusal),
                    Err(refusal) => refusal,
                }
            }
            AdminOpBody::RemoteAdd {
                credential_id,
                home,
                ..
            } => {
                if credentials_core::store::is_relay_own_id(&credential_id) {
                    return refused("not_found", "permanent", None);
                }
                if !valid_member_id(&home) {
                    return store_err(StoreOpError::InvalidMemberId);
                }
                // Refused before the home fetch, so a conflicting id costs no outbound
                // call. The store's id-uniqueness triggers decide again at the commit.
                match store.meta(&credential_id) {
                    Ok(_) => return store_err(StoreOpError::CredentialIdIsLocal),
                    Err(StoreOpError::NotFound) => {}
                    Err(error) => return store_err(error),
                }
                match store.remote_record(&credential_id) {
                    Ok(None) => {}
                    Ok(Some(record)) if record.source == RemoteRecordSource::Operator => {
                        return store_err(StoreOpError::AlreadyExists);
                    }
                    Ok(Some(_)) => {
                        // Taking ownership uses the stored description, even when the
                        // home cannot serve tokens or cannot be reached at all.
                        return match self
                            .locked(&credential_id, budget, |store| {
                                let record = approval.write(|guard| {
                                    store.remote_convert_home_watch_audited_approved(
                                        &credential_id,
                                        &home,
                                        guard,
                                    )
                                })?;
                                let categories = store.categories(&credential_id)?;
                                Ok((record, categories))
                            })
                            .await
                        {
                            Ok((record, categories)) => remote_add_reply(record, categories),
                            Err(refusal) => refusal,
                        };
                    }
                    Err(error) => return store_err(error),
                }
                let Some(reader) = self.remote.get() else {
                    return refused("home_unreachable", "transient", None);
                };
                let mut new = match reader.fetch_for_add(&credential_id, &home, budget).await {
                    Ok(new) => new,
                    Err(refusal) => {
                        return refused(
                            refusal.code,
                            refusal.class,
                            refusal.remedy_member.as_deref(),
                        )
                    }
                };
                new.provider_ids = credentials_core::catalog::default_provider_ids(&credential_id)
                    .iter()
                    .map(|id| (*id).to_owned())
                    .collect();
                match self
                    .locked(&credential_id, budget, |store| {
                        approval.write(|guard| store.remote_add_audited_approved(&new, guard))
                    })
                    .await
                {
                    Ok(record) => remote_add_reply(record, new.categories),
                    Err(refusal) => refusal,
                }
            }
            AdminOpBody::MemberGrant {
                member,
                operation,
                selector,
                ..
            } => {
                if !valid_member_id(&member) {
                    return store_err(StoreOpError::InvalidMemberId);
                }
                if let Err(why) = member_grant_shape(operation, &selector) {
                    return refused("invalid_params", "permanent", None).with_detail(why);
                }
                let reply = crate::federation::callosum_lookup(
                    self.home.outbound(),
                    PAIRED_DEVICES_READ,
                    budget,
                )
                .await;
                let pairing_id =
                    match crate::federation::ingress::lookup_paired_device(&reply, &member) {
                        crate::federation::Lookup::Found(pairing_id) => pairing_id,
                        crate::federation::Lookup::Absent => {
                            return refused("member_not_paired", "permanent", Some(&member))
                        }
                        crate::federation::Lookup::Unavailable => {
                            return refused("callosum_unavailable", "transient", None)
                        }
                    };
                match approval.write(|guard| {
                    store.create_member_grant_audited_approved(
                        &member,
                        operation,
                        &selector,
                        &pairing_id,
                        guard,
                    )
                }) {
                    Ok(changed) => AdminOutcome::Ok(serde_json::json!({
                        "member": member,
                        "operation": operation.as_str(),
                        "selector_kind": selector.kind_str(),
                        "selector": selector.selector_str(),
                        "pairing_id": pairing_id,
                        "changed": changed,
                    })),
                    Err(error) => store_err(error),
                }
            }
            AdminOpBody::SecretHomeSet {
                home: SecretHomeTarget::Member(member),
                ..
            } => {
                let stored = match self.check_home_member(&member, budget).await {
                    Ok(stored) => stored,
                    Err(refusal) => return refusal,
                };
                match approval.write(|guard| {
                    store.set_secret_home_audited_approved(
                        Some(&stored),
                        AuditCtx::route_admin(AuditOp::SecretHomeSet, ROUTE_ADMIN_ACTOR),
                        guard,
                    )
                }) {
                    Ok(change) => AdminOutcome::Ok(serde_json::json!({
                        "home_member": change.stored,
                        "changed": change.changed,
                    })),
                    Err(error) => store_err(error),
                }
            }
            // `requires_daemon` sent only the ops above here; anything else is a
            // mismatch between that table and this match, and is refused unrun.
            other => no_daemon_admin_path(&other),
        }
    }

    /// The value `home set <member>` stores: `self` when the id is this computer's (the
    /// stored self id, or the id callosum computes from this computer's own static key),
    /// otherwise the id itself once callosum's pairing shows that member is paired. A
    /// member callosum does not know is refused, and so is a lookup that fails, so an id
    /// is never stored unchecked.
    async fn check_home_member(
        &self,
        member: &str,
        budget: tokio::time::Instant,
    ) -> Result<String, AdminOutcome> {
        if !valid_member_id(member) {
            return Err(store_err(StoreOpError::InvalidMemberId));
        }
        let this_vault = || credentials_core::store::SECRET_HOME_SELF.to_string();
        match self.engine.store().federation_self_member() {
            Ok(Some(self_member)) if self_member == member => return Ok(this_vault()),
            Ok(_) => {}
            Err(error) => return Err(store_err(error)),
        }
        let reply =
            crate::federation::callosum_lookup(self.home.outbound(), PAIRED_DEVICES_READ, budget)
                .await;
        if reply.as_ref().is_ok_and(|body| {
            matches!(crate::federation::decode_self_member(body), crate::federation::Lookup::Found(actual) if actual == member)
        }) {
            return Ok(this_vault());
        }
        match crate::federation::ingress::lookup_paired_device(&reply, member) {
            crate::federation::Lookup::Found(_) => Ok(member.to_string()),
            crate::federation::Lookup::Absent => {
                Err(refused("member_not_paired", "permanent", Some(member)))
            }
            crate::federation::Lookup::Unavailable => {
                Err(refused("callosum_unavailable", "transient", None))
            }
        }
    }

    /// Refuse `typed` unless it is the member id callosum computes for this computer
    /// from its own static key. An id that cannot be checked (a callosum older than
    /// 1.3 sends no `self`) is refused too, never accepted unchecked.
    async fn check_self_member(
        &self,
        typed: &str,
        budget: tokio::time::Instant,
    ) -> Result<(), AdminOutcome> {
        if !valid_member_id(typed) {
            return Err(store_err(StoreOpError::InvalidMemberId));
        }
        let reply =
            crate::federation::callosum_lookup(self.home.outbound(), PAIRED_DEVICES_READ, budget)
                .await;
        match reply.as_ref().map(crate::federation::decode_self_member) {
            Ok(crate::federation::Lookup::Found(actual)) if actual == typed => Ok(()),
            Ok(crate::federation::Lookup::Found(actual)) => Err(AdminOutcome::Refused(format!(
                "self_member_mismatch/permanent: the id given is {typed}, but callosum computes \
                 {actual} for this computer from its own static key"
            ))),
            Ok(crate::federation::Lookup::Absent) => Err(AdminOutcome::Refused(
                "self_member_unchecked/permanent: callosum's paired_devices_read reply has no \
                 `self` key (callosum is older than 1.3), so this computer's member id cannot \
                 be checked; upgrade callosum and run the command again"
                    .to_string(),
            )),
            Ok(crate::federation::Lookup::Unavailable) | Err(_) => {
                Err(refused("callosum_unavailable", "transient", None))
            }
        }
    }
}

/// `transfer init --self`: create the transfer key when this vault has none, grant
/// callosum the one announce read on it (so callosum can publish its public half), and
/// set the self id. An existing key is kept: replacing it is `transfer init --replace`.
fn init_transfer_key(
    store: &EncryptedStore,
    self_member: &str,
    actor: &str,
    approval: ApprovalGuard<'_>,
) -> Result<serde_json::Value, StoreOpError> {
    let created =
        crate::federation::transfer::ensure_transfer_key_approved(store, actor, approval)?;
    let changed = store.set_federation_self_member_audited_approved(
        self_member,
        AuditCtx::route_admin(AuditOp::FederationSelfSet, actor),
        approval,
    )?;
    Ok(serde_json::json!({
        "transfer_key": if created { "created" } else { "existing" },
        "self_member": self_member,
        "self_changed": changed,
    }))
}

/// The selector a member grant operation takes: `remote_read` an exact id or a valid
/// category, `transfer_deliver` and `secret_use` none. Checked before the pairing lookup, so a
/// malformed grant costs no outbound call; the store checks again when it writes.
fn member_grant_shape(
    operation: MemberGrantOperation,
    selector: &MemberGrantSelector,
) -> Result<(), &'static str> {
    match (operation, selector) {
        (MemberGrantOperation::RemoteRead, MemberGrantSelector::Exact(id)) if !id.is_empty() => {
            Ok(())
        }
        (MemberGrantOperation::RemoteRead, MemberGrantSelector::Category(category))
            if credentials_core::catalog::valid_category_name(category) =>
        {
            Ok(())
        }
        (MemberGrantOperation::RemoteRead, _) => {
            Err("remote_read needs an exact credential id or a valid category")
        }
        (MemberGrantOperation::TransferDeliver, MemberGrantSelector::None) => Ok(()),
        (MemberGrantOperation::TransferDeliver, _) => Err("transfer_deliver takes no selector"),
        (MemberGrantOperation::SecretUse, MemberGrantSelector::None) => Ok(()),
        (MemberGrantOperation::SecretUse, _) => Err("secret_use takes no selector"),
    }
}

/// A refusal in the `code/class` shape the admin route answers with, naming the member
/// whose operator must fix it when there is one.
pub(crate) fn refused(code: &str, class: &str, remedy_member: Option<&str>) -> AdminOutcome {
    match remedy_member {
        Some(member) => AdminOutcome::Refused(format!("{code}/{class}: remedy_member={member}")),
        None => AdminOutcome::Refused(format!("{code}/{class}")),
    }
}

fn no_daemon_admin_path(op: &AdminOpBody) -> AdminOutcome {
    AdminOutcome::Refused(format!(
        "internal: {} has no federation admin path",
        op.op_name()
    ))
}

/// `typed_not_found` marks the ops whose missing target has a code of its own.
fn preparation_refusal(failure: AdminPreparationFailure, typed_not_found: bool) -> AdminOutcome {
    match failure {
        AdminPreparationFailure::Store(StoreOpError::NotFound) if typed_not_found => {
            refused("not_found", "permanent", None)
        }
        AdminPreparationFailure::Store(error) => store_err(error),
        AdminPreparationFailure::LoginMove(refusal) => login_move::admin_refusal(refusal),
        AdminPreparationFailure::Confirmation(AdminConfirmRefusal::Declined(decline)) => {
            let refusal = refused("approval_declined", "permanent", None);
            match decline {
                Decline::Now => refusal,
                Decline::Earlier { retry_after_ms } => {
                    refusal.with_detail(&asked_too_soon_detail(retry_after_ms))
                }
                Decline::WrongPassword => {
                    refusal.with_detail(&format!("reason={}", decline.reason()))
                }
            }
        }
        AdminPreparationFailure::Confirmation(AdminConfirmRefusal::Unavailable(reason)) => {
            approval_unavailable(&reason)
        }
    }
}

/// The detail of an `approval_declined` refusal when nobody was asked, because the service
/// had asked a moment before.
pub(crate) fn asked_too_soon_detail(retry_after_ms: Option<u64>) -> String {
    match retry_after_ms {
        Some(wait) => format!("reason=backoff, retry_after_ms={wait}"),
        None => "reason=backoff".into(),
    }
}

fn approval_unavailable(reason: &str) -> AdminOutcome {
    refused("approval_unavailable", "transient", None).with_detail(&format!("reason={reason}"))
}

fn program_place_refusal(error: ProgramPlaceOperationError) -> AdminOutcome {
    let reply = refused(error.code(), error.class(), error.remedy_member());
    match error.reason() {
        Some(reason) => reply.with_detail(&format!("reason={reason}")),
        None => reply,
    }
}

pub(crate) enum ProgramPlaceRoute<'a> {
    Terminal { channel: u16, epoch: u32 },
    Desktop(&'a OperatorBind, &'a RouteEpochMap),
}

impl ProgramPlaceRoute<'_> {
    fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminal { .. })
    }

    fn is_live(&self, admin: &AdminSurface) -> bool {
        match self {
            Self::Terminal { channel, epoch } => admin.while_direct(*channel, *epoch, || ()),
            Self::Desktop(bind, epochs) => bind.while_live(epochs, || ()),
        }
        .is_some()
    }

    fn actor(&self) -> &'static str {
        match self {
            Self::Terminal { .. } => ROUTE_ADMIN_ACTOR,
            Self::Desktop(bind, _) => bind.actor(),
        }
    }

    fn question(&self, summary: String) -> OperatorConfirmRequest {
        match self {
            Self::Terminal { channel, epoch } => {
                OperatorConfirmRequest::new(summary, *channel, *epoch)
            }
            Self::Desktop(bind, _) => bind.operation_question(summary),
        }
    }
}

pub(crate) enum ProgramPlaceRouteError {
    Place(ProgramPlaceOperationError),
    Confirmation(AdminConfirmRefusal),
}

impl From<ProgramPlaceOperationError> for ProgramPlaceRouteError {
    fn from(error: ProgramPlaceOperationError) -> Self {
        Self::Place(error)
    }
}

fn program_place_question(
    confirm: bool,
    name: &str,
    path: &str,
    file: &str,
) -> Result<String, ProgramPlaceOperationError> {
    let program = if path == file {
        path.to_owned()
    } else {
        format!("{path} ({file})")
    };
    let summary = if confirm {
        format!("Let the changed {program} use {name} here?")
    } else {
        format!("Let {program} use {name} on this computer?")
    };
    if summary.chars().count() > crate::manage_phone::MAX_MANAGE_SUMMARY_CHARS {
        return Err(ProgramPlaceOperationError::QuestionTooLong);
    }
    Ok(summary)
}

impl AdminOutcome {
    /// Append `detail` to a refusal's text; any other outcome is returned unchanged.
    pub(crate) fn with_detail(self, detail: &str) -> Self {
        match self {
            AdminOutcome::Refused(text) => AdminOutcome::Refused(format!("{text}: {detail}")),
            other => other,
        }
    }
}

fn transfer_refused(refusal: &crate::federation::TransferRefusal) -> AdminOutcome {
    let outcome = refused(
        refusal.code,
        refusal.class,
        refusal.remedy_member.as_deref(),
    );
    if let Some(detail) = &refusal.admin_detail {
        return outcome.with_detail(detail);
    }
    match refusal.reason {
        Some(reason) => outcome.with_detail(&format!("reason={reason}")),
        None => outcome,
    }
}

/// A send's or resume's report: the committed row and the receiver's reply to this
/// attempt. A transient reply keeps the row for `--resume`.
fn send_report(report: &crate::federation::SendReport) -> serde_json::Value {
    let class = match &report.reply {
        crate::federation::DeliveryReply::Refused { class, .. } => Some(class.as_str()),
        crate::federation::DeliveryReply::State(_) => None,
    };
    serde_json::json!({
        "transfer_id": report.transfer_id,
        "credential_id": report.credential_id,
        "receiver": report.receiver,
        "reply": report.reply.code(),
        "reply_class": class,
        "row_kept": report.row_kept,
    })
}

fn accept_report(report: &crate::federation::AcceptReport) -> serde_json::Value {
    match report {
        crate::federation::AcceptReport::Accepted {
            credential_id,
            record_version,
            pins,
        } => {
            let mut reply = serde_json::json!({
                "state": "accepted",
                "credential_id": credential_id,
                "record_version": record_version,
            });
            pins.report(&mut reply);
            reply
        }
        crate::federation::AcceptReport::AlreadyDecided(state) => serde_json::json!({
            "state": state.as_str(),
            "already_decided": true,
        }),
    }
}

fn remote_add_reply(record: RemoteRecord, categories: Vec<String>) -> AdminOutcome {
    AdminOutcome::Ok(serde_json::json!({
        "credential_id": record.credential_id,
        "home": record.home_member,
        "incarnation": record.incarnation,
        "last_home_version": record.last_home_version,
        "refresh_adapter": record.refresh_adapter,
        "categories": categories,
    }))
}

pub(crate) fn encoded_refusal(message: &str) -> Option<(&'static str, &str)> {
    [
        credentials_core::admin_ops::FEDERATION_REQUIRES_DAEMON,
        credentials_core::admin_ops::REMOTE_RECORD_CODE,
        "invalid_params",
        "agent_invalid",
        "agent_held_elsewhere",
        "github_app_agent_exists",
        "fleet_unnamed",
        "machine_id_missing",
        "invalid_state",
        "policy_identity_agent_mismatch",
        "policy_not_converged",
        "policy_identity_not_active_github_app",
        "policy_binding_conflict",
        "rules_release_unknown",
        "not_found",
        "stale_base",
        "policy_unavailable",
    ]
    .into_iter()
    .find_map(|code| Some((code, message.strip_prefix(code)?.strip_prefix(':')?)))
}

/// Map a store error to a non-secret refusal. Admin ops are authenticated, so a bit
/// more detail than the anonymous read surface is acceptable (the caller holds the
/// master key), but never secret material.
pub(crate) fn store_err(e: StoreOpError) -> AdminOutcome {
    if let Some(refusal) = AdminRefusal::of_store(&e) {
        return AdminOutcome::Refused(refusal.to_string());
    }
    if matches!(e, StoreOpError::MemberGrantSharingSwitch { .. }) {
        return AdminOutcome::Refused(format!("member_grant_sharing_switch/permanent: {e}"));
    }
    if matches!(e, StoreOpError::RemoteRecordHomeWatch { .. }) {
        return AdminOutcome::Refused(e.to_string());
    }
    // Refusals `apply` names with their own code (`<code>: <why>`) keep it in front,
    // as `<code>/permanent: <why>`, instead of reading as an encoding failure.
    if let StoreOpError::Encode(message) = &e {
        if let Some((code, why)) = encoded_refusal(message) {
            return AdminOutcome::Refused(format!("{code}/permanent:{why}"));
        }
    }
    // Keep rule tokens and enrollment grant guidance instead of reducing them to a
    // bare code/class. These Display implementations never include header values.
    if matches!(
        e,
        StoreOpError::InvalidProviderId { .. }
            | StoreOpError::InvalidGatewaySettings { .. }
            | StoreOpError::GatewayFixed { .. }
            | StoreOpError::EnrollmentNameHasGrants { .. }
            | StoreOpError::DeclaredGrant { .. }
            | StoreOpError::SettingsGrant { .. }
    ) {
        return AdminOutcome::Refused(e.to_string());
    }
    // These refusals already print the route's `code/class: detail` shape.
    if matches!(
        e,
        StoreOpError::SecretHomeElsewhere { .. }
            | StoreOpError::SecretRemoteSetupIncomplete { .. }
            | StoreOpError::SecretHomeNotEmpty { .. }
            | StoreOpError::PolicyRootProtected
            | StoreOpError::GitHubAppCompanionProtected
            | StoreOpError::RelayOwnKeyProtected(_)
            | StoreOpError::PolicyRootAbsent
            | StoreOpError::SigningKeyNotFound
            | StoreOpError::NotSigningKey
    ) {
        return AdminOutcome::Refused(e.to_string());
    }
    if let (Some(code), Some(class)) = (e.wire_code(), e.wire_class()) {
        let outcome = refused(code, class, None);
        return if matches!(
            e,
            StoreOpError::KindMismatch { .. }
                | StoreOpError::OwnClientScopeNotGranted(_)
                | StoreOpError::AccountChanged(_)
                | StoreOpError::SyncUpdateNeeded
                | StoreOpError::SyncConflictUnresolved { .. }
                | StoreOpError::CredentialIdIsRemote(_)
                | StoreOpError::ReplacementLoginBlocked(_)
        ) {
            outcome.with_detail(&e.to_string())
        } else {
            outcome
        };
    }
    let reason = match e {
        StoreOpError::NotFound => "credential not found".to_string(),
        StoreOpError::CasMismatch => "version/hash mismatch (concurrent change)".to_string(),
        StoreOpError::Fenced { .. } => "fenced out by a newer writer".to_string(),
        e @ (StoreOpError::AccountIdentityMismatch { .. }
        | StoreOpError::SuppliedIdentityContradictsClaim { .. }) => e.to_string(),
        other => format!("store error: {other}"),
    };
    AdminOutcome::Refused(reason)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn declared_inventory_incomplete_warns_once_without_stored_or_request_values() {
        let r = rig(176);
        r.admin.record_bind(1, Principal::Direct);
        let conn = rusqlite::Connection::open(r._root.join("store.db")).unwrap();
        conn.execute("INSERT INTO declared_grant_sets (module_id, declaration_digest, grants_json, skipped_count, first_seen_ms) VALUES ('module-canary', 'digest-canary', 'raw-json-canary', 0, 1)", []).unwrap();
        let logs = credentials_core::test_support::log_capture::CapturedLogs::new();
        let _capture = logs.on_this_thread();
        for missing_table in [false, true] {
            if missing_table {
                conn.execute("DROP TABLE declared_grant_sets", []).unwrap();
            }
            let body = r#"{"op":"admin.status","v":1}"#;
            let (tag, _) = challenge_and_sign(&r, 1, body);
            let AdminOutcome::Ok(result) = r.admin.execute(1, body.as_bytes(), &tag).await else {
                panic!("status refused");
            };
            assert_eq!(result["declared_grants_incomplete"], true);
            assert!(result.get("declared_grants").is_none());
            let warnings: Vec<_> = logs
                .take_lines()
                .iter()
                .filter(|line| line.level == tracing::Level::WARN)
                .map(|line| line.fields_text())
                .collect();
            assert_eq!(
                warnings,
                ["message=declared grants could not be read completely;"]
            );
        }
        logs.assert_never_logged(
            "declared grants could not be read completely",
            ["module-canary", "digest-canary", "raw-json-canary"],
        );
    }

    /// Released commands compare these texts byte by byte, so they are written out here
    /// instead of being made with the function under test.
    #[test]
    fn refusals_a_command_acts_on_keep_their_exact_error_frame() {
        use credentials_core::agent_secret::UnusableKeyReason;
        for (error, message) in [
            (StoreOpError::AlreadyExists, "credential already exists"),
            (
                StoreOpError::SecretPortUnsupported,
                "secret_port_unsupported/permanent",
            ),
            (
                StoreOpError::SecretKeyUnusable(UnusableKeyReason::TooShort),
                "secret_key_unusable/permanent: reason=too_short min_length=16",
            ),
        ] {
            let AdminOutcome::Refused(reason) = store_err(error) else {
                panic!("expected refusal");
            };
            let frame = crate::route_error_frame(
                subc_protocol::PROTOCOL_VERSION,
                7,
                3,
                101,
                "admin_refused",
                &reason,
            )
            .unwrap();
            assert_eq!(frame.header.ty, subc_protocol::FrameType::Error);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap(),
                serde_json::json!({"code": "admin_refused", "message": message})
            );
        }
    }

    #[test]
    fn declared_grant_refusal_keeps_the_permanent_code_and_rebind_remedy() {
        let AdminOutcome::Refused(message) = store_err(StoreOpError::DeclaredGrant {
            module_id: "agent".into(),
        }) else {
            panic!("expected refusal");
        };
        assert!(message.starts_with("declared_grant/permanent:"));
        for text in [
            "agent",
            "approved declaration",
            "daemon's configuration",
            "re-binds",
            "restart the module",
            "stored row is replaced",
        ] {
            assert!(message.contains(text), "{message}");
        }
    }

    #[test]
    fn switch_grant_refusal_keeps_its_typed_code_and_operator_remedy() {
        let error = StoreOpError::MemberGrantSharingSwitch {
            member_id: "fed-computer:648aa5c579fb30f38af744d97d6ec840".into(),
        };
        let AdminOutcome::Refused(message) = store_err(error) else {
            panic!("expected refusal");
        };
        assert!(message.starts_with("member_grant_sharing_switch/permanent: Turn"));
        assert!(message
            .contains("ck callosum share 648aa5c579fb30f38af744d97d6ec840 claustrum/vault off"));
    }
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::audit::{AuditCtx, AuditOp};
    use credentials_core::key::{MasterKey, MASTER_KEY_LEN};
    use credentials_core::record::{CredentialKind, RecordIdentity, VaultRecord};
    use credentials_core::store::{mint_handle, EncryptedStore};
    use credentials_core::test_support::TestTempDir;
    use credentials_core::vault_id_for;

    /// A test rig: the AdminSurface plus everything a caller-side signer needs
    /// (the same MAC key derivation the CLI would perform from the keychain key).
    struct Rig {
        _root: TestTempDir,
        admin: AdminSurface,
        store: Arc<EncryptedStore>,
        caller_mac: AdminMacKey,
        vault_id: [u8; VAULT_ID_LEN],
        key_id: KeyId,
    }

    fn rig(seed: u8) -> Rig {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = TestTempDir::new(format!(
            "ck-admin-surface-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let descriptor = StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let store = credentials_core::test_support::open_ready_sqlite(&descriptor).expect("open");
        EncryptedStore::migrate(&store).expect("migrate");
        let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
        let mac_key = AdminMacKey::derive(&key);
        let caller_mac = AdminMacKey::derive(&MasterKey::from_bytes([seed; MASTER_KEY_LEN]));
        let key_id = key.key_id();
        let vault_id = vault_id_for(&root).expect("vault id");
        let store = Arc::new(EncryptedStore::open(store, key).expect("open vault"));
        let http = Arc::new(crate::test_support::NoHttp);
        let engine = Arc::new(RefreshEngine::new(Arc::clone(&store), Vec::new(), http));
        Rig {
            _root: root,
            admin: AdminSurface::new(engine, mac_key, vault_id, key_id),
            store,
            caller_mac,
            vault_id,
            key_id,
        }
    }

    /// Caller side: fetch a challenge and sign the op body exactly as the CLI would.
    fn challenge_and_sign(rig: &Rig, channel: u16, op_body: &str) -> (String, String) {
        let AdminOutcome::Challenge { nonce_hex, .. } = rig.admin.challenge(channel) else {
            panic!("challenge refused");
        };
        sign_challenge(rig, nonce_hex, op_body)
    }

    fn sign_challenge(rig: &Rig, nonce_hex: String, op_body: &str) -> (String, String) {
        let nonce_vec = decode_hex(&nonce_hex).expect("nonce hex");
        let nonce: [u8; ADMIN_NONCE_LEN] = nonce_vec.as_slice().try_into().expect("nonce len");
        let parts = TranscriptParts {
            vault_id: &rig.vault_id,
            key_id: rig.key_id,
            nonce: &nonce,
            op_body: op_body.as_bytes(),
        };
        (hex(&rig.caller_mac.sign(&parts)), nonce_hex)
    }

    fn raise_terminal_approval(store: &EncryptedStore) {
        store
            .record_safety_raises(credentials_core::settings::SafetySettings {
                terminal_widening: TerminalWidening::Approve,
                ..Default::default()
            })
            .unwrap();
    }

    fn grant_exact(store: &EncryptedStore, id: &str) {
        store
            .create_read_grant_audited(
                "reserved",
                "model-runner",
                credentials_core::SelectorKind::Exact,
                id,
                credentials_core::store::GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    fn approval_refusal(outcome: AdminOutcome) -> String {
        match outcome {
            AdminOutcome::Refused(text) => text,
            AdminOutcome::Ok(_) => panic!("admin operation unexpectedly committed"),
            AdminOutcome::Challenge { .. } => panic!("unexpected challenge"),
        }
    }

    async fn execute_direct(rig: &Rig, op: &AdminOpBody) -> AdminOutcome {
        let body = op.to_bytes().unwrap();
        let (tag, _) = challenge_and_sign(rig, 5, std::str::from_utf8(&body).unwrap());
        rig.admin.execute(5, &body, &tag).await
    }

    async fn terminal_edit_fixture(
        rig: &Rig,
        programs_only: bool,
    ) -> credentials_core::admin_ops::SecretEditArgs {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
        let material = |text: &[u8]| {
            URL_SAFE_NO_PAD
                .encode(deposit_plaintext(&SecretMaterial::ApiKey(text.to_vec().into())).expose())
        };
        rig.admin.record_bind(5, Principal::Direct);
        let mut put = serde_json::json!({
            "op":"admin.secret_put", "v":2, "kind":"agent_api_key", "name":"edit-fixture",
            "host":"x.test", "location":"authorization_bearer", "material_b64url":material(b"initial-fixture-key"),
        });
        if programs_only {
            rig.store
                .set_secret_local_programs_audited(
                    true,
                    AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
                )
                .unwrap();
            put["v"] = serde_json::json!(4);
            put["programs_only"] = serde_json::json!(true);
            let fields = put.as_object_mut().unwrap();
            fields.remove("host");
            fields.remove("location");
        }
        let AdminOutcome::Ok(created) =
            execute_direct(rig, &serde_json::from_value(put).unwrap()).await
        else {
            panic!("failed to save the test secret");
        };
        credentials_core::admin_ops::SecretEditArgs {
            v: 1,
            edit_id: "01HF7YAT000000000000000001".into(),
            name: "edit-fixture".into(),
            incarnation: created["incarnation"].as_str().unwrap().into(),
            revision: 1,
            scope: programs_only.then(|| serde_json::json!({"host":"x.test", "path_prefix":"/reports/full", "location":"authorization_bearer"})),
            material_b64url: (!programs_only).then(|| material(b"replacement-fixture-key")),
            items: None,
        }
    }

    #[tokio::test]
    async fn terminal_secret_edit_asks_before_writing_and_replays_without_asking() {
        use crate::operator_confirmation::StandIn;
        for (programs_only, ask_for_widening) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let rig = rig(203);
            let edit = terminal_edit_fixture(&rig, programs_only).await;
            if ask_for_widening {
                raise_terminal_approval(&rig.store);
            }
            let (stand, mut prompts) = StandIn::hold(&rig.admin);
            let before = rig.store.audit_tip().unwrap();
            let op = AdminOpBody::SecretEdit(edit);
            let call = execute_direct(&rig, &op);
            tokio::pin!(call);
            let answer = tokio::select! {
                answer = prompts.recv() => answer.unwrap(),
                _ = &mut call => panic!("terminal edit ended before the question"),
            };
            assert_eq!(rig.store.audit_tip().unwrap(), before);
            {
                let requests = stand.requests.lock().unwrap();
                assert_eq!(requests.len(), 1);
                let expected = if programs_only {
                    "Edit edit-fixture: add x.test/reports/full."
                } else {
                    "Edit edit-fixture: replace the value."
                };
                assert_eq!(requests[0].summary, expected);
                let request = serde_json::json!(requests[0]);
                assert_eq!(request["route_channel"], 5);
                assert_eq!(request["route_epoch"], 0);
            }
            answer.send(()).unwrap();
            let AdminOutcome::Ok(done) = call.await else {
                panic!("edit refused")
            };
            assert_eq!(done["status"], "edited");
            assert_eq!(done["revision"], 2);
            let after = rig.store.audit_tip().unwrap();
            assert_ne!(after, before);
            let repeat = execute_direct(&rig, &op);
            let repeat = tokio::select! {
                _ = prompts.recv() => panic!("a completed edit asked again"),
                outcome = repeat => outcome,
            };
            let AdminOutcome::Ok(repeat) = repeat else {
                panic!("repeat refused")
            };
            assert_eq!(repeat["status"], "already_edited");
            assert_eq!(repeat["incarnation"], done["incarnation"]);
            assert_eq!(repeat["revision"], done["revision"]);
            assert_eq!(rig.store.audit_tip().unwrap(), after);
        }
    }

    #[tokio::test]
    async fn terminal_secret_edit_returns_typed_stale_rows_but_plain_confirmation_refusals() {
        let rig = rig(204);
        let edit = terminal_edit_fixture(&rig, false).await;
        let mut stale = edit.clone();
        stale.revision += 1;
        let before = rig.store.audit_tip().unwrap();
        let AdminOutcome::Ok(refusal) = execute_direct(&rig, &AdminOpBody::SecretEdit(stale)).await
        else {
            panic!("row refusal was not typed")
        };
        assert_eq!(refusal["error"]["code"], "row_changed");
        assert_eq!(refusal["error"]["class"], "permanent");
        assert_eq!(refusal["error"]["row"]["name"], edit.name);
        assert_eq!(refusal["error"]["row"]["revision"], edit.revision);
        let mut last_website = edit.clone();
        last_website.scope = Some(serde_json::json!({"rules":[]}));
        let AdminOutcome::Ok(refusal) =
            execute_direct(&rig, &AdminOpBody::SecretEdit(last_website)).await
        else {
            panic!("the terminal asked before refusing the last website")
        };
        assert_eq!(refusal["error"]["code"], "last_website");
        assert_eq!(refusal["error"]["class"], "permanent");
        assert_eq!(
            approval_refusal(execute_direct(&rig, &AdminOpBody::SecretEdit(edit)).await),
            "approval_unavailable/transient: reason=unsupported_platform"
        );
        assert_eq!(rig.store.audit_tip().unwrap(), before);
    }

    #[tokio::test]
    async fn terminal_secret_edit_refuses_invalid_bodies_without_echoing_them_or_asking() {
        use crate::operator_confirmation::StandIn;

        let rig = rig(204);
        let edit = terminal_edit_fixture(&rig, false).await;
        let before = rig.store.audit_tip().unwrap();
        let (stand, mut prompts) = StandIn::hold(&rig.admin);
        let valid: serde_json::Value =
            serde_json::from_slice(&AdminOpBody::SecretEdit(edit).to_bytes().unwrap()).unwrap();
        let mut malformed = valid.clone();
        malformed["revision"] = serde_json::json!("not a revision");
        let mut future_version = valid;
        future_version["v"] = serde_json::json!(2);

        for body in [malformed, future_version] {
            let body = body.to_string();
            let (tag, _) = challenge_and_sign(&rig, 5, &body);
            let outcome = tokio::select! {
                _ = prompts.recv() => panic!("an invalid edit asked for approval"),
                outcome = rig.admin.execute(5, body.as_bytes(), &tag) => outcome,
            };
            let AdminOutcome::Ok(reply) = outcome else {
                panic!("expected a typed invalid edit refusal");
            };
            assert!(
                reply == refusal("invalid_params", "permanent"),
                "expected a generic refusal with no supplied data"
            );
        }
        assert!(stand.requests.lock().unwrap().is_empty());
        assert_eq!(rig.store.audit_tip().unwrap(), before);
    }

    #[tokio::test]
    async fn terminal_secret_edit_does_not_write_after_a_rebind() {
        use crate::operator_confirmation::StandIn;
        for (epoch, principal) in [(1, Principal::Direct), (0, Principal::Unverified)] {
            let rig = rig(205);
            let edit = terminal_edit_fixture(&rig, false).await;
            let before = rig.store.audit_tip().unwrap();
            let (_, mut prompts) = StandIn::hold(&rig.admin);
            let op = AdminOpBody::SecretEdit(edit);
            let call = execute_direct(&rig, &op);
            tokio::pin!(call);
            let answer = tokio::select! {
                answer = prompts.recv() => answer.unwrap(),
                _ = &mut call => panic!("terminal edit ended before the question"),
            };
            rig.admin.record_bind_at(5, epoch, principal, "admin");
            answer.send(()).unwrap();
            assert_eq!(
                approval_refusal(call.await),
                "approval_unavailable/transient: reason=route_closed"
            );
            assert_eq!(rig.store.audit_tip().unwrap(), before);
        }
    }

    #[test]
    fn program_place_refusal_details_are_exact_for_terminal() {
        use credentials_core::program_place_reading::ProgramRefusal;
        use credentials_core::store::secret_program_places::SecretProgramPlaceError as E;
        use ProgramPlaceOperationError as O;
        let samples: serde_json::Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/program-input-v1/refusals.json"
        ))
        .unwrap();
        let admin = |case: &str| {
            samples["admin_transport_errors"][case]["message"]
                .as_str()
                .unwrap()
        };
        const HOME: &str = "fed-computer:22222222222222222222222222222222";
        for (error, expected) in [
            (E::InvalidParams.into(), admin("invalid_params")),
            (E::WrongKind.into(), admin("invalid_params")),
            (E::NotFound.into(), "not_found/permanent"),
            (E::RowChanged.into(), admin("row_changed")),
            (E::ProgramChanged.into(), "program_changed/permanent"),
            (E::TooManyPrograms.into(), admin("too_many_programs")),
            (
                E::SetupIncomplete.into(),
                "secret_setup_incomplete/permanent",
            ),
            (E::Store.into(), "store_error/transient"),
            (O::Refused(ProgramRefusal::Missing), admin("file_refused")),
            (
                O::Refused(ProgramRefusal::Unreadable),
                "program_refused/permanent: reason=unreadable",
            ),
            (
                O::Refused(ProgramRefusal::TooLarge),
                "program_refused/permanent: reason=too_large",
            ),
            (
                O::Refused(ProgramRefusal::PathUnsafe),
                "program_refused/permanent: reason=path_unsafe",
            ),
            (O::ValueUnusable, "program_value_unusable/permanent"),
            (O::UnsupportedPlatform, "unsupported_platform/permanent"),
            (O::Disabled, "secret_local_programs_disabled/permanent"),
            (O::RouteClosed, admin("route_closed")),
            (
                O::RemoteSetupIncomplete(None),
                "remote_setup_incomplete/permanent",
            ),
            (O::HomeElsewhere(HOME.into()), admin("home_elsewhere")),
            (O::QuestionTooLong, admin("question_too_long")),
        ] {
            assert_eq!(approval_refusal(program_place_refusal(error)), expected);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn program_place_ops_require_the_admin_mac_and_use_closed_v1_bodies() {
        use crate::operator_confirmation::{confirmed, refused, StandIn};
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
        use serde_json::json;
        use std::{fs, os::unix::fs::PermissionsExt};

        const MACHINE: &str = "11111111111111111111111111111111";
        const HOME: &str = "fed-computer:22222222222222222222222222222222";
        let mut rig = rig(158);
        rig.admin.fleet_machine = Some(MACHINE.into());
        rig.admin.record_bind(5, Principal::Direct);
        let send = |body: serde_json::Value| {
            let body = body.to_string();
            let rig = &rig;
            async move {
                let (tag, _) = challenge_and_sign(rig, 5, &body);
                rig.admin.execute(5, body.as_bytes(), &tag).await
            }
        };
        // The confirmation question is capped at 200 characters. Use one short canonical path
        // so macOS's temporary directory aliases don't put both paths in the question.
        let program_dir = TestTempDir::new("p");
        let path = program_dir.canonicalize().unwrap().join("p");
        #[cfg(target_os = "linux")]
        let bytes = b"\x7fELF synthetic program";
        #[cfg(target_os = "macos")]
        let bytes = b"\xcf\xfa\xed\xfe synthetic program";
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let check = json!({"op":"admin.secret_program_check","v":1,"path":path});
        let check_body = check.to_string();
        let (tag, _) = challenge_and_sign(&rig, 5, &check_body);
        let wrong_tag = hex(&[0; 32]);
        assert_eq!(
            approval_refusal(
                rig.admin
                    .execute(5, check_body.as_bytes(), &wrong_tag)
                    .await
            ),
            "auth failed"
        );
        assert_eq!(
            approval_refusal(rig.admin.execute(5, check_body.as_bytes(), &tag).await),
            "secret_local_programs_disabled/permanent"
        );
        let manifest = crate::manifest("claustrum", None);
        assert!(manifest
            .capabilities
            .unwrap()
            .provides
            .iter()
            .any(|cap| cap == "program-input/v1"));

        rig.store
            .set_federation_self_member_audited(
                &format!("fed-computer:{MACHINE}"),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        rig.store
            .set_secret_home_audited(Some(HOME), AuditCtx::admin(AuditOp::SecretHomeSet))
            .unwrap();
        let sha = "00".repeat(32);
        for body in [
            check.clone(),
            json!({"op":"admin.secret_program_add","v":1,"name":"fixture","incarnation":MACHINE,"path":path,"file":path,"sha256":sha}),
            json!({"op":"admin.secret_program_confirm","v":1,"name":"fixture","incarnation":MACHINE,"place_id":MACHINE,"file":path,"sha256":sha}),
        ] {
            assert_eq!(
                approval_refusal(send(body).await),
                format!("secret_home_elsewhere/permanent: remedy_member={HOME}")
            );
        }
        rig.store
            .set_secret_home_audited(None, AuditCtx::admin(AuditOp::SecretHomeSet))
            .unwrap();
        rig.store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        let AdminOutcome::Ok(checked) = send(check.clone()).await else {
            panic!("expected a reading")
        };
        assert_eq!(checked["size"], bytes.len());
        let put =
            AdminOpBody::SecretPut(credentials_core::admin_ops::SecretPutBody::programs_only(
                "fixture".into(),
                URL_SAFE_NO_PAD.encode(
                    deposit_plaintext(&SecretMaterial::ApiKey(b"test-only".to_vec().into()))
                        .expose(),
                ),
                None,
            ));
        let AdminOutcome::Ok(created) = execute_direct(&rig, &put).await else {
            panic!("expected a saved key");
        };
        let add = json!({"op":"admin.secret_program_add","v":1,"name":"fixture","incarnation":created["incarnation"],"path":path,"file":checked["file"],"sha256":checked["sha256"]});
        let before = rig.store.audit_tip().unwrap();
        assert_eq!(
            approval_refusal(send(add.clone()).await),
            "approval_unavailable/transient: reason=unsupported_platform"
        );
        let confirmer = StandIn::attach(
            &rig.admin,
            Ok(refused(
                subc_protocol::error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
                json!({"reason":"app_only"}),
            )),
            None,
        );
        assert_eq!(
            approval_refusal(send(add.clone()).await),
            "approval_unavailable/transient: reason=app_only"
        );
        confirmer.set_reply(Ok(refused(
            subc_protocol::error_codes::OPERATOR_DECLINED,
            json!({"reason":"person"}),
        )));
        assert_eq!(
            approval_refusal(send(add.clone()).await),
            "approval_declined/permanent"
        );
        assert_eq!(rig.store.audit_tip().unwrap(), before);
        confirmer.set_reply(Ok(confirmed()));
        let AdminOutcome::Ok(added) = send(add.clone()).await else {
            panic!("expected a place")
        };
        assert_eq!(added["program"]["state"], "ok");
        let AdminOutcome::Ok(page) = send(json!({"op":"secret.list","v":1})).await else {
            panic!("expected a program in the terminal list");
        };
        assert_eq!(
            page["program_secrets"][0]["programs"],
            json!([added["program"]])
        );
        let confirm = json!({"op":"admin.secret_program_confirm","v":1,"name":"fixture","incarnation":created["incarnation"],"place_id":added["program"]["place_id"],"file":checked["file"],"sha256":checked["sha256"]});
        let remove = json!({"op":"admin.secret_program_remove","v":1,"name":"fixture","incarnation":created["incarnation"],"place_id":added["program"]["place_id"]});
        for mut body in [check.clone(), add.clone(), confirm.clone(), remove.clone()] {
            body["v"] = json!(2);
            assert_eq!(
                approval_refusal(send(body.clone()).await),
                "invalid_params/permanent"
            );
            body["v"] = json!(1);
            body["extra"] = json!(true);
            assert_eq!(
                approval_refusal(send(body).await),
                "invalid_params/permanent"
            );
        }
        assert!(matches!(send(confirm.clone()).await, AdminOutcome::Ok(reply) if reply == added));
        assert!(matches!(send(add).await, AdminOutcome::Ok(reply) if reply == added));
        assert_eq!(confirmer.requests.lock().unwrap().len(), 3);

        fs::write(&path, [bytes.as_slice(), b" changed"].concat()).unwrap();
        let AdminOutcome::Ok(new) = send(check).await else {
            panic!("expected a new reading");
        };
        let mut confirm = confirm;
        confirm["sha256"] = new["sha256"].clone();
        let before = rig.store.audit_tip().unwrap();
        confirmer.set_reply(Ok(refused(
            subc_protocol::error_codes::OPERATOR_DECLINED,
            json!({"reason":"person"}),
        )));
        assert_eq!(
            approval_refusal(send(confirm.clone()).await),
            "approval_declined/permanent"
        );
        assert_eq!(rig.store.audit_tip().unwrap(), before);
        confirmer.set_reply(Ok(confirmed()));
        let AdminOutcome::Ok(updated) = send(confirm).await else {
            panic!("expected the changed program to be confirmed");
        };
        assert_eq!(updated["program"]["sha256"], new["sha256"]);
        let samples: serde_json::Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/program-input-v1/places.json"
        ))
        .unwrap();
        let normalize = |body: &serde_json::Value| -> serde_json::Value {
            let canonical = path.canonicalize().unwrap();
            let text = body
                .to_string()
                .replace(canonical.to_str().unwrap(), "/opt/archive/bin/archive-tool")
                .replace(path.to_str().unwrap(), "/opt/archive/bin/archive-tool")
                .replace(checked["sha256"].as_str().unwrap(), &"ab".repeat(32))
                .replace(new["sha256"].as_str().unwrap(), &"cd".repeat(32))
                .replace(
                    added["program"]["place_id"].as_str().unwrap(),
                    &"f".repeat(32),
                );
            serde_json::from_str(&text).unwrap()
        };
        assert_eq!(normalize(&checked), samples["check"]);
        assert_eq!(normalize(&added), samples["add"]);
        assert_eq!(normalize(&updated), samples["confirm"]);
        assert_eq!(confirmer.requests.lock().unwrap().len(), 5);
        rig.store
            .set_secret_local_programs_audited(
                false,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        // A vault serving elsewhere may still hold a synced copy. The home setter
        // requires an empty vault, so arrange the retained copy and setting directly.
        rusqlite::Connection::open(rig._root.join("store.db"))
            .unwrap()
            .execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('secrets.home_member', ?1, 0)",
                [HOME],
            )
            .unwrap();
        let desktop = OperatorBind::capture(
            6,
            1,
            &Principal::Direct,
            Some(crate::operator_admission::DESKTOP_APP),
            false,
            false,
        )
        .unwrap();
        let epochs = RouteEpochMap::new([(6, 1)].into());
        let op = serde_json::from_value::<AdminSecretProgramOp>(remove.clone()).unwrap();
        let before = rig.store.audit_tip().unwrap();
        let desktop_removal = rig
            .admin
            .execute_secret_program(ProgramPlaceRoute::Desktop(&desktop, &epochs), op, None)
            .await;
        assert!(matches!(desktop_removal,
            Err(ProgramPlaceRouteError::Place(ProgramPlaceOperationError::HomeElsewhere(member)))
                if member == HOME));
        assert_eq!(rig.store.audit_tip().unwrap(), before);
        // A signed removal request from the terminal can still clean up this computer's place.
        for sample in ["remove", "remove_again"] {
            assert!(
                matches!(send(remove.clone()).await, AdminOutcome::Ok(reply) if reply == samples[sample])
            );
        }
    }

    #[test]
    fn program_place_questions_match_samples_and_refuse_over_200_characters() {
        let samples: serde_json::Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/program-place-questions.json"
        ))
        .unwrap();
        let name = samples["name"].as_str().unwrap();
        let path = samples["path"].as_str().unwrap();
        let file = samples["file"].as_str().unwrap();
        for (confirm, field) in [(false, "add"), (true, "confirm")] {
            let question = program_place_question(confirm, name, path, file).unwrap();
            assert_eq!(question, samples[field].as_str().unwrap());
            assert!(question.chars().count() - name.len() - path.len() - file.len() <= 40);
            assert!(crate::operator_admission::valid_remove_summary(&question));
            let path = format!("{path}{}", "é".repeat(200 - question.chars().count()));
            let exact = program_place_question(confirm, name, &path, file).unwrap();
            assert_eq!(exact.chars().count(), 200);
            let error =
                program_place_question(confirm, name, &format!("{path}é"), file).unwrap_err();
            assert_eq!(
                approval_refusal(program_place_refusal(error)),
                "limit_exceeded/permanent: reason=question_too_long"
            );
            assert!(!program_place_question(confirm, name, file, file)
                .unwrap()
                .contains('('));
        }
    }

    const ACCOUNT_SIGNING_ID: &str = "signing:ck-account-machine:1";
    const ACCOUNT_APPROVAL_QUESTION: &str =
        "Let the new device with the code 0902-8992-6003 into your CortexKit account?";

    fn account_approval_op() -> AdminOpBody {
        use base64::Engine as _;
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../credentials-core/tests/fixtures/account-approval-v1/transcripts.json"
        ))
        .unwrap();
        AdminOpBody::OperatorSign {
            v: 1,
            id: ACCOUNT_SIGNING_ID.into(),
            payload_b64: base64::engine::general_purpose::STANDARD
                .encode(vectors["approvals"][0]["transcript"].as_str().unwrap()),
        }
    }

    fn account_signing_record() -> VaultRecord {
        use base64::Engine as _;
        let der = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(der.as_ref())
        );
        let mut record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "operator",
            pem.into_bytes(),
            None,
        );
        record.operator_sign = true;
        record
    }

    fn account_confirm_control(
        r: &Rig,
        capable: bool,
    ) -> (
        crate::federation::outbound::RegistrationClaims,
        tokio::sync::mpsc::Receiver<subc_protocol::Frame>,
    ) {
        let (writer, frames) = tokio::sync::mpsc::channel(8);
        let control = crate::federation::outbound::RegistrationClaims::new(writer);
        if capable {
            control.note_capabilities(&["operator-confirm-answer-at/v1".into()]);
        }
        r.admin
            .attach_desktop_confirmation(Arc::new(control.clone()));
        (control, frames)
    }

    fn account_answer(
        prompt: &subc_protocol::Frame,
        ty: subc_protocol::FrameType,
        body: serde_json::Value,
    ) -> subc_protocol::Frame {
        subc_protocol::Frame::build(
            ty,
            crate::control_flags(),
            0,
            0,
            prompt.header.corr,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap()
    }

    fn yes_here() -> serde_json::Value {
        serde_json::json!({"op":"operator.confirm", "outcome":"confirmed", "answered_at":"this_computer", "interactive":true})
    }

    #[tokio::test]
    async fn account_approval_previews_and_requires_a_declared_local_question_at_every_safety_level(
    ) {
        use serde_json::json;
        use subc_protocol::FrameType;
        // The vault stores two terminal policies; the service distinguishes all four levels.
        for (level, raises) in [
            ("Open", false),
            ("Balanced", false),
            ("Careful", true),
            ("Locked", true),
        ] {
            let r = rig(0x71);
            r.admin.record_bind(5, Principal::Direct);
            r.store
                .create(ACCOUNT_SIGNING_ID, &account_signing_record())
                .unwrap();
            if raises {
                raise_terminal_approval(&r.store);
            }
            let (control, mut frames) = account_confirm_control(&r, true);
            let op = account_approval_op();
            let before = r.store.audit_tip().unwrap();
            assert!(
                matches!(execute_direct(&r, &op.approval_preview().unwrap()).await,
                AdminOutcome::Ok(value) if value == json!({"confirm":true, "summary":ACCOUNT_APPROVAL_QUESTION})),
                "{level}"
            );
            assert!(frames.try_recv().is_err());

            let mut request = Box::pin(execute_direct(&r, &op));
            let prompt = tokio::select! {
                prompt = frames.recv() => prompt.unwrap(),
                _ = &mut request => panic!("{level}: finished without asking"),
            };
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&prompt.body).unwrap(),
                json!({
                    "op":"operator.confirm", "kind":"operation", "operation":"admin.op",
                    "route_channel":5, "route_epoch":0, "answer_at":"this_computer",
                    "summary":ACCOUNT_APPROVAL_QUESTION,
                }),
                "{level}"
            );
            assert_eq!(r.store.audit_tip().unwrap(), before);
            assert!(control.dispatch(&account_answer(&prompt, FrameType::Response, yes_here())));
            let AdminOutcome::Ok(result) = request.await else {
                panic!("{level}: a local yes must sign")
            };
            let rows = r.store.read_audit(None).unwrap();
            let row = rows.last().unwrap();
            assert_eq!(row.op, "sign");
            assert_eq!(result["audit_seq"].as_i64(), Some(row.seq));
            assert_eq!(result["signature_hex"].as_str().unwrap().len(), 128);
        }
    }

    #[tokio::test]
    async fn the_service_gets_the_route_of_the_program_that_asked_beside_the_vaults_own() {
        use crate::desktop_confirm::{AskedOver, OperatorConfirmation};
        use serde_json::json;
        use subc_protocol::{session::OperatorConfirmRequest, FrameType};
        let r = rig(0x76);
        let (control, mut frames) = account_confirm_control(&r, true);
        let question = || OperatorConfirmRequest::new("A question?".to_owned(), 5, 2);
        let today = json!({
            "op":"operator.confirm", "summary":"A question?", "route_channel":5, "route_epoch":2,
        });
        let mut with_route = today.clone();
        with_route["asked_over"] = json!({"route_channel":9, "route_epoch":70_000});
        let asked_over = AskedOver {
            route_channel: 9,
            route_epoch: 70_000,
        };
        for (asked_over, body) in [(None, today), (Some(asked_over), with_route)] {
            let mut request = match asked_over {
                Some(asked_over) => control.confirm_asked_over(question(), asked_over),
                None => control.confirm(question()),
            };
            let prompt = tokio::select! {
                prompt = frames.recv() => prompt.unwrap(),
                _ = &mut request => panic!("finished without asking"),
            };
            let sent: serde_json::Value = serde_json::from_slice(&prompt.body).unwrap();
            assert_eq!(sent, body);
            let yes = json!({"op":"operator.confirm", "outcome":"confirmed"});
            assert!(control.dispatch(&account_answer(&prompt, FrameType::Response, yes)));
            assert!(request.await.is_ok());
        }
    }

    #[tokio::test]
    async fn account_approval_uses_the_service_expiry_not_the_vault_clock() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use ring::signature::{UnparsedPublicKey, ED25519};
        use serde_json::json;
        use subc_protocol::FrameType;

        let r = rig(0x75);
        r.admin.record_bind(5, Principal::Direct);
        r.store
            .create(ACCOUNT_SIGNING_ID, &account_signing_record())
            .unwrap();
        let (control, mut frames) = account_confirm_control(&r, true);
        let mut op = account_approval_op();
        let AdminOpBody::OperatorSign { payload_b64, .. } = &mut op else {
            unreachable!()
        };
        let recorded = String::from_utf8(STANDARD.decode(payload_b64.as_bytes()).unwrap()).unwrap();
        let (prefix, _) = recorded.rsplit_once('|').unwrap();
        // A canonical epoch-zero expiry is in the past on the vault's clock.
        let transcript = format!("{prefix}|0");
        *payload_b64 = STANDARD.encode(&transcript);

        let before = r.store.read_audit(None).unwrap().len();
        let preview = op
            .approval_preview()
            .expect("the vault's clock must not suppress the approval preview");
        assert!(matches!(execute_direct(&r, &preview).await,
            AdminOutcome::Ok(value) if value == json!({"confirm":true, "summary":ACCOUNT_APPROVAL_QUESTION})));
        assert!(frames.try_recv().is_err());

        let mut request = Box::pin(execute_direct(&r, &op));
        let prompt = tokio::select! {
            prompt = frames.recv() => prompt.unwrap(),
            _ = &mut request => panic!("the vault's clock must not suppress the approval question"),
        };
        let body: serde_json::Value = serde_json::from_slice(&prompt.body).unwrap();
        assert_eq!(body["summary"], ACCOUNT_APPROVAL_QUESTION);
        assert_eq!(r.store.read_audit(None).unwrap().len(), before);
        assert!(control.dispatch(&account_answer(&prompt, FrameType::Response, yes_here())));
        let AdminOutcome::Ok(result) = request.await else {
            panic!("the vault must sign after a local yes regardless of its clock")
        };
        let public = decode_hex(result["public_key_hex"].as_str().unwrap()).unwrap();
        let signature = decode_hex(result["signature_hex"].as_str().unwrap()).unwrap();
        UnparsedPublicKey::new(&ED25519, public)
            .verify(transcript.as_bytes(), &signature)
            .unwrap();
        let rows = r.store.read_audit(None).unwrap();
        assert_eq!(rows.len(), before + 1);
        assert_eq!(rows[before].op, "sign");
        assert_eq!(result["audit_seq"].as_i64(), Some(rows[before].seq));
        assert!(frames.try_recv().is_err());
    }

    #[tokio::test]
    async fn account_approval_refusals_and_replaced_key_write_no_signature() {
        use serde_json::json;
        use subc_protocol::{error_codes, FrameType};
        let r = rig(0x72);
        r.admin.record_bind(5, Principal::Direct);
        r.store
            .create(ACCOUNT_SIGNING_ID, &account_signing_record())
            .unwrap();
        let (control, mut frames) = account_confirm_control(&r, false);
        let op = account_approval_op();
        let before = r.store.audit_tip().unwrap();
        assert_eq!(
            approval_refusal(execute_direct(&r, &op).await),
            "approval_unavailable/transient: reason=unsupported_service"
        );
        assert!(frames.try_recv().is_err());
        control.note_capabilities(&["operator-confirm-answer-at/v1".into()]);
        let error =
            |code, reason| json!({"code":code,"message":"test refusal","detail":{"reason":reason}});
        for (ty, answer, expected) in [
            (
                FrameType::Error,
                error(error_codes::OPERATOR_DECLINED, "person"),
                "approval_declined/permanent",
            ),
            (
                FrameType::Error,
                error(error_codes::OPERATOR_DECLINED, "backoff"),
                "approval_declined/permanent: reason=backoff",
            ),
            (
                FrameType::Error,
                json!({"code":error_codes::OPERATOR_DECLINED,"message":"test refusal",
                    "detail":{"reason":"backoff","retry_after_ms":24_000}}),
                "approval_declined/permanent: reason=backoff, retry_after_ms=24000",
            ),
            (
                FrameType::Error,
                error(error_codes::OPERATOR_DECLINED, "not_authenticated"),
                "approval_declined/permanent: reason=not_authenticated",
            ),
            (
                FrameType::Error,
                error(error_codes::OPERATOR_PRESENCE_UNAVAILABLE, "app_only"),
                "approval_unavailable/transient: reason=app_only",
            ),
            (
                FrameType::Error,
                error(error_codes::OPERATOR_PRESENCE_UNAVAILABLE, "no_presence"),
                "approval_unavailable/transient: reason=no_presence",
            ),
            (
                FrameType::Response,
                json!({"op":"operator.confirm", "outcome":"confirmed", "answered_at":"paired_device", "interactive":true}),
                "approval_unavailable/transient: reason=provider_error",
            ),
            (
                FrameType::Response,
                json!({"op":"operator.confirm", "outcome":"confirmed", "answered_at":"this_computer", "interactive":false}),
                "approval_unavailable/transient: reason=provider_error",
            ),
            (
                FrameType::Response,
                json!({"op":"operator.confirm", "outcome":"confirmed"}),
                "approval_unavailable/transient: reason=provider_error",
            ),
        ] {
            let mut request = Box::pin(execute_direct(&r, &op));
            let prompt = tokio::select! {
                prompt = frames.recv() => prompt.unwrap(),
                _ = &mut request => panic!("finished without asking"),
            };
            assert!(control.dispatch(&account_answer(&prompt, ty, answer)));
            assert_eq!(approval_refusal(request.await), expected);
            assert_eq!(r.store.audit_tip().unwrap(), before);
        }

        let mut request = Box::pin(execute_direct(&r, &op));
        let prompt = tokio::select! {
            prompt = frames.recv() => prompt.unwrap(),
            _ = &mut request => panic!("finished without asking"),
        };
        r.store
            .overwrite_unconditional_audited(
                ACCOUNT_SIGNING_ID,
                &account_signing_record(),
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
        let replaced = r.store.audit_tip().unwrap();
        assert!(control.dispatch(&account_answer(&prompt, FrameType::Response, yes_here())));
        assert_eq!(approval_refusal(request.await), "approval_stale/transient");
        assert_eq!(r.store.audit_tip().unwrap(), replaced);
    }

    #[tokio::test]
    async fn concurrent_account_approvals_need_separate_answers_and_cancel_withdraws_only_one() {
        use crate::read_surface::confirmed_account_token::Requests;
        use subc_protocol::{Frame, FrameType};
        let r = rig(0x73);
        r.admin.record_bind_at(5, 1, Principal::Direct, "ck-auth");
        r.store
            .create(ACCOUNT_SIGNING_ID, &account_signing_record())
            .unwrap();
        let (control, mut frames) = account_confirm_control(&r, true);
        let op = account_approval_op().to_bytes().unwrap();
        let challenge = || {
            let AdminOutcome::Challenge { nonce_hex, .. } =
                r.admin.challenge_as(5, 1, Some(&Principal::Direct))
            else {
                panic!("challenge refused")
            };
            sign_challenge(&r, nonce_hex, std::str::from_utf8(&op).unwrap()).0
        };
        let requests = Requests::default();
        let headers = [10, 11].map(|corr| {
            Frame::build(
                FrameType::Request,
                crate::control_flags(),
                5,
                1,
                corr,
                Vec::new(),
            )
            .unwrap()
            .header
        });
        let send = async |tag: String, header| {
            r.admin
                .execute_as_with_recovery(
                    5,
                    1,
                    Some(&Principal::Direct),
                    &op,
                    &tag,
                    requests.register(header),
                    None,
                    |_| async { panic!("unexpected recovery") },
                )
                .await
        };
        let before = r.store.audit_tip().unwrap();
        let mut first = Box::pin(send(challenge(), headers[0]));
        let first_prompt = tokio::select! {
            prompt = frames.recv() => prompt.unwrap(),
            _ = &mut first => panic!("first request finished without a question"),
        };
        let mut second = Box::pin(send(challenge(), headers[1]));
        let second_prompt = tokio::select! {
            prompt = frames.recv() => prompt.unwrap(),
            _ = &mut second => panic!("second request finished without a question"),
        };
        assert_ne!(first_prompt.header.corr, second_prompt.header.corr);
        assert_eq!(r.store.audit_tip().unwrap(), before);
        requests.cancel(headers[1]);
        assert_eq!(
            approval_refusal(second.await),
            "approval_unavailable/transient: reason=caller_cancelled"
        );
        let cancel = frames
            .try_recv()
            .expect("cancellation withdraws the prompt");
        assert_eq!(
            (cancel.header.ty, cancel.header.corr),
            (FrameType::Cancel, second_prompt.header.corr)
        );
        assert!(!control.dispatch(&account_answer(
            &second_prompt,
            FrameType::Response,
            yes_here()
        )));
        assert_eq!(r.store.audit_tip().unwrap(), before);
        assert!(control.dispatch(&account_answer(
            &first_prompt,
            FrameType::Response,
            yes_here()
        )));
        assert!(matches!(first.await, AdminOutcome::Ok(_)));

        let before = r.store.audit_tip().unwrap();
        let mut closing = Box::pin(send(challenge(), headers[0]));
        let prompt = tokio::select! {
            prompt = frames.recv() => prompt.unwrap(),
            _ = &mut closing => panic!("request finished without a question"),
        };
        requests.close(5, 1);
        r.admin.drop_bind_at(5, 1);
        assert_eq!(
            approval_refusal(closing.await),
            "approval_unavailable/transient: reason=caller_cancelled"
        );
        let cancel = frames.try_recv().expect("route close withdraws the prompt");
        assert_eq!(
            (cancel.header.ty, cancel.header.corr),
            (FrameType::Cancel, prompt.header.corr)
        );
        assert!(!control.dispatch(&account_answer(&prompt, FrameType::Response, yes_here())));
        assert_eq!(r.store.audit_tip().unwrap(), before);
    }

    #[tokio::test]
    async fn malformed_account_approval_texts_never_ask_or_sign() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let r = rig(0x74);
        r.admin.record_bind(5, Principal::Direct);
        r.store
            .create(ACCOUNT_SIGNING_ID, &account_signing_record())
            .unwrap();
        let (_, mut frames) = account_confirm_control(&r, true);
        let AdminOpBody::OperatorSign { payload_b64, .. } = account_approval_op() else {
            unreachable!()
        };
        let transcript = String::from_utf8(STANDARD.decode(payload_b64).unwrap()).unwrap();
        let (prefix, _) = transcript.rsplit_once('|').unwrap();
        let before = r.store.audit_tip().unwrap();
        for text in [
            format!(" \r\n{transcript}"),
            transcript.replacen("|v1|", "|v2|", 1),
            format!("{prefix}|00"),
        ] {
            let op = AdminOpBody::OperatorSign {
                v: 1,
                id: ACCOUNT_SIGNING_ID.into(),
                payload_b64: STANDARD.encode(text),
            };
            assert!(op.approval_preview().is_none());
            let mut request = Box::pin(execute_direct(&r, &op));
            let result = tokio::select! {
                result = &mut request => result,
                _ = frames.recv() => panic!("invalid approval must not ask"),
            };
            assert!(approval_refusal(result).starts_with("invalid_params/permanent:"));
            assert_eq!(r.store.audit_tip().unwrap(), before);
        }
    }

    #[tokio::test]
    async fn approval_preview_of_static_and_oauth_deposits_only_plans() {
        use crate::operator_confirmation::{confirmed, StandIn};
        let r = rig(209);
        r.admin.record_bind(5, Principal::Direct);
        let confirmer = StandIn::attach(&r.admin, Ok(confirmed()), None);
        let static_id = "apikey:openai:approval-preview";
        let oauth_id = "opencode:openai:approval-preview";
        let static_op: AdminOpBody = serde_json::from_str(&store_op_body(static_id)).unwrap();
        let oauth_op = AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: 1,
            id: oauth_id.into(),
            record: Box::new(openai_record("acct", b"fixture")),
            audit_op: credentials_core::admin_ops::AdminAuditOp::Put,
            mode: credentials_core::admin_ops::StoreMode::Create,
        };
        grant_exact(&r.store, static_id);
        grant_exact(&r.store, oauth_id);
        let before = r.store.audit_tip().unwrap();
        assert!(matches!(
            execute_direct(&r, &static_op.approval_preview().unwrap()).await,
            AdminOutcome::Ok(value) if value == serde_json::json!({"confirm":false})
        ));
        raise_terminal_approval(&r.store);
        for (id, op) in [(static_id, static_op), (oauth_id, oauth_op)] {
            assert!(matches!(
                execute_direct(&r, &op.approval_preview().unwrap()).await,
                AdminOutcome::Ok(value) if value["confirm"] == true
                    && value["summary"].as_str().is_some_and(|summary| summary.contains(id))
            ));
            assert!(matches!(r.store.meta(id), Err(StoreOpError::NotFound)));
        }
        assert!(confirmer.requests.lock().unwrap().is_empty());
        assert_eq!(r.store.audit_tip().unwrap(), before);
    }

    #[tokio::test]
    async fn approval_preview_validates_both_versions_and_refuses_nesting() {
        let r = rig(210);
        r.admin.record_bind(5, Principal::Direct);
        let wrap = |v, body| AdminOpBody::ApprovalPreview {
            v,
            body: Box::new(body),
        };
        for op in [
            wrap(1, AdminOpBody::Status { v: 1 }),
            wrap(2, AdminOpBody::Status { v: 2 }),
        ] {
            assert!(approval_refusal(execute_direct(&r, &op).await).contains("schema version"));
        }
        let nested = wrap(2, wrap(2, AdminOpBody::Status { v: 1 }));
        assert_eq!(
            approval_refusal(execute_direct(&r, &nested).await),
            "invalid_params/permanent"
        );
    }

    #[tokio::test]
    async fn live_approval_rechecks_raise_and_new_grant_after_negative_plan() {
        use tokio::sync::Notify;
        let id = "apikey:openai:approval";
        for raises_setting in [true, false] {
            let r = rig(203);
            r.admin.record_bind(5, Principal::Direct);
            if raises_setting {
                grant_exact(&r.store, id);
            } else {
                raise_terminal_approval(&r.store);
            }
            let lock = r.admin.engine.acquire_admin_lock(id).await;
            let planned = Arc::new(Notify::new());
            r.admin.plan_finished.set(Arc::clone(&planned)).unwrap();
            let body = store_op_body(id);
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            let request = r
                .admin
                .execute_as(5, 0, Some(&Principal::Direct), body.as_bytes(), &tag);
            tokio::pin!(request);
            tokio::select! {
                _ = planned.notified() => {}
                _ = &mut request => panic!("operation completed while the admin lock was held"),
            }
            if raises_setting {
                raise_terminal_approval(&r.store);
            } else {
                grant_exact(&r.store, id);
            }
            let before = r.store.audit_tip().unwrap();
            drop(lock);
            assert_eq!(approval_refusal(request.await), "approval_stale/transient");
            assert!(matches!(r.store.meta(id), Err(StoreOpError::NotFound)));
            assert_eq!(r.store.audit_tip().unwrap(), before);
        }
    }

    #[tokio::test]
    async fn live_approval_refuses_route_closed_while_a_confirmed_mint_waits_for_the_lock() {
        use crate::operator_confirmation::{confirmed, StandIn};
        let r = rig(204);
        let id = "apikey:openai:approval";
        r.store
            .create(id, &openai_record("acct", b"fixture"))
            .unwrap();
        raise_terminal_approval(&r.store);
        r.admin.record_bind(5, Principal::Direct);
        let lock = r.admin.engine.acquire_admin_lock(id).await;
        let prompted = Arc::new(tokio::sync::Notify::new());
        let signal = Arc::clone(&prompted);
        let confirmer = StandIn::attach(
            &r.admin,
            Ok(confirmed()),
            Some(Box::new(move || signal.notify_one())),
        );
        let body = serde_json::json!({"op":"admin.mint_handle","v":1,"id":id}).to_string();
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        let request = r
            .admin
            .execute_as(5, 0, Some(&Principal::Direct), body.as_bytes(), &tag);
        tokio::pin!(request);
        tokio::select! {
            _ = prompted.notified() => {}
            _ = &mut request => panic!("operation completed while the admin lock was held"),
        }
        assert_eq!(confirmer.requests.lock().unwrap().len(), 1);
        r.admin.drop_bind(5);
        let before = r.store.audit_tip().unwrap();
        drop(lock);
        assert_eq!(
            approval_refusal(request.await),
            "approval_unavailable/transient: reason=route_closed"
        );
        assert_eq!(r.store.audit_tip().unwrap(), before);

        r.admin.record_bind(5, Principal::Direct);
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        let outcome = r
            .admin
            .execute_as(5, 0, Some(&Principal::Direct), body.as_bytes(), &tag)
            .await;
        let AdminOutcome::Ok(result) = outcome else {
            panic!("confirmed mint was refused");
        };
        assert_eq!(
            r.store
                .resolve_handle(result["handle"].as_str().unwrap())
                .unwrap(),
            id
        );
    }

    #[tokio::test]
    async fn live_approval_maps_typed_refusals_without_repeating_other_detail() {
        use crate::operator_confirmation::{refused, StandIn};
        use serde_json::json;
        use subc_protocol::error_codes;

        for (reply, expected) in [
            (
                None,
                "approval_unavailable/transient: reason=unsupported_platform",
            ),
            (
                Some(Err("timeout")),
                "approval_unavailable/transient: reason=timeout",
            ),
            (
                Some(Ok(refused(
                    error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
                    json!({"reason":"app_only"}),
                ))),
                "approval_unavailable/transient: reason=app_only",
            ),
            (
                Some(Ok(refused(
                    error_codes::OPERATOR_DECLINED,
                    json!({"reason":"private_detail"}),
                ))),
                "approval_unavailable/transient: reason=provider_error",
            ),
            (
                Some(Ok(refused(
                    error_codes::OPERATOR_DECLINED,
                    json!({"reason":"person"}),
                ))),
                "approval_declined/permanent",
            ),
            (
                Some(Ok(refused(
                    error_codes::OPERATOR_REQUEST_NOT_PERMITTED,
                    json!({"reason":"private_detail"}),
                ))),
                "approval_unavailable/transient: reason=not_permitted",
            ),
        ] {
            let r = rig(205);
            r.admin.record_bind(5, Principal::Direct);
            raise_terminal_approval(&r.store);
            let confirmation = reply.map(|reply| StandIn::attach(&r.admin, reply, None));
            let body =
                json!({"op":"admin.secret_desktop_confirm_set","v":2,"enabled":true}).to_string();
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            let before = r.store.audit_tip().unwrap();
            assert_eq!(
                approval_refusal(
                    r.admin
                        .execute_as(5, 0, Some(&Principal::Direct), body.as_bytes(), &tag)
                        .await
                ),
                expected
            );
            if let Some(confirmation) = confirmation {
                let requests = confirmation.requests.lock().unwrap();
                assert_eq!(requests.len(), 1);
                let request = json!(requests[0]);
                for field in ["kind", "operation", "answer_at"] {
                    assert!(
                        request.get(field).is_none(),
                        "ordinary admin question declared {field}"
                    );
                }
            }
            assert_eq!(r.store.audit_tip().unwrap(), before);
        }
    }

    #[tokio::test]
    async fn live_approval_incomplete_access_list_does_not_cover_a_new_known_reader() {
        use crate::operator_confirmation::{confirmed, StandIn};
        let r = rig(206);
        let id = "apikey:openai:approval";
        raise_terminal_approval(&r.store);
        r.admin.record_bind(5, Principal::Direct);
        grant_exact(&r.store, id);
        rusqlite::Connection::open(r._root.join("store.db"))
            .unwrap()
            .execute_batch("DROP TABLE declared_grant_sets")
            .unwrap();
        let store = Arc::clone(&r.store);
        let confirmer = StandIn::attach(
            &r.admin,
            Ok(confirmed()),
            Some(Box::new(move || {
                store
                    .create_read_grant_audited(
                        "reserved",
                        "routing",
                        credentials_core::SelectorKind::Exact,
                        id,
                        credentials_core::store::GrantOperation::Read,
                        AuditCtx::admin(AuditOp::GrantCreate),
                    )
                    .unwrap();
            })),
        );
        let body = store_op_body(id);
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        assert_eq!(
            approval_refusal(
                r.admin
                    .execute_as(5, 0, Some(&Principal::Direct), body.as_bytes(), &tag)
                    .await
            ),
            "approval_stale/transient"
        );
        assert_eq!(confirmer.requests.lock().unwrap().len(), 1);
        assert!(matches!(r.store.meta(id), Err(StoreOpError::NotFound)));
    }

    #[tokio::test]
    async fn live_approval_validates_secret_put_before_requesting_confirmation() {
        use crate::operator_confirmation::{confirmed, StandIn};
        let r = rig(207);
        raise_terminal_approval(&r.store);
        r.admin.record_bind(5, Principal::Direct);
        let confirmer = StandIn::attach(&r.admin, Ok(confirmed()), None);
        let body = serde_json::json!({"op":"admin.secret_put","v":2,"name":"fixture","kind":"agent_api_key","material_b64url":"!"}).to_string();
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        let before = r.store.audit_tip().unwrap();
        assert_eq!(
            approval_refusal(
                r.admin
                    .execute_as(5, 0, Some(&Principal::Direct), body.as_bytes(), &tag)
                    .await
            ),
            "invalid_credential_id/permanent"
        );
        assert!(confirmer.requests.lock().unwrap().is_empty());
        assert_eq!(r.store.audit_tip().unwrap(), before);
    }

    #[tokio::test]
    async fn policy_root_admin_requires_direct_bind_and_mac_and_uses_v1() {
        let r = rig(228);
        r.admin.record_bind(5, Principal::Direct);
        r.admin.record_bind(
            6,
            Principal::Reserved {
                module_id: "test".into(),
            },
        );
        let tip = r.store.audit_tip().unwrap();
        let show = r#"{"op":"admin.policy_root_show","v":1}"#;
        let (tag, _) = challenge_and_sign(&r, 5, show);
        let scoped = r.admin.execute(6, show.as_bytes(), &tag).await;
        assert!(
            matches!(scoped, AdminOutcome::Refused(message) if message == "admin ops require a direct bind")
        );
        let bad = r
            .admin
            .execute(5, show.as_bytes(), &"00".repeat(tag.len() / 2))
            .await;
        assert!(matches!(bad, AdminOutcome::Refused(message) if message == "auth failed"));
        assert_eq!(r.store.audit_tip().unwrap(), tip);
        let (tag, _) = challenge_and_sign(&r, 5, show);
        let absent = r.admin.execute(5, show.as_bytes(), &tag).await;
        assert!(
            matches!(absent, AdminOutcome::Refused(message) if message.starts_with("policy_root_absent/permanent: "))
        );
    }

    #[tokio::test]
    async fn signing_public_key_admin_requires_v2_and_returns_public_fields_only() {
        let r = rig(229);
        r.admin.record_bind(5, Principal::Direct);
        r.admin.record_bind(
            6,
            Principal::Reserved {
                module_id: "test".into(),
            },
        );
        let record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "test",
            crate::tests::test_ed25519_pem().into_bytes(),
            None,
        );
        let id = credentials_core::store::GH_MANIFEST_ROOT_KEY_ID;
        r.store
            .put_policy_root_for_tests(id, &record, AuditCtx::admin(AuditOp::Put))
            .unwrap();
        let root = credentials_core::admin_ops::apply(
            &r.store,
            AdminOpBody::PolicyRootShow { v: 1 },
            "test",
            credentials_core::admin_approval::ApprovalContext::Exempt,
        )
        .unwrap();
        r.store
            .create_audited(
                "opaque:public-lookup",
                &VaultRecord::new_static(
                    CredentialKind::Opaque,
                    "test",
                    b"opaque test value".to_vec(),
                    None,
                ),
                AuditCtx::route_admin(AuditOp::Put, "test"),
            )
            .unwrap();
        let tip = r.store.audit_tip().unwrap();
        let body = |id: &str, v| {
            serde_json::json!({"op":"admin.signing_public_key", "v":v, "id":id}).to_string()
        };

        let success = body(root["credential_id"].as_str().unwrap(), 2);
        let (tag, _) = challenge_and_sign(&r, 5, &success);
        assert!(matches!(r.admin.execute(6, success.as_bytes(), &tag).await,
            AdminOutcome::Refused(message) if message == "admin ops require a direct bind"));
        assert!(
            matches!(r.admin.execute(5, success.as_bytes(), &"00".repeat(tag.len()/2)).await,
            AdminOutcome::Refused(message) if message == "auth failed")
        );
        let expected =
            serde_json::json!({"public_key_hex":root["public_key_hex"], "key_id":root["key_id"]});
        assert!(matches!(r.admin.execute(5, success.as_bytes(), &tag).await,
            AdminOutcome::Ok(result) if result == expected));

        for (id, v, reason) in [
            (
                "signing:policy-root:1",
                1,
                "unsupported admin op schema version/variant pairing",
            ),
            ("signing:absent:1", 2, "signing_key_not_found/permanent:"),
            ("opaque:public-lookup", 2, "not_signing_key/permanent:"),
        ] {
            let body = body(id, v);
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            assert!(matches!(r.admin.execute(5, body.as_bytes(), &tag).await,
                AdminOutcome::Refused(message) if message.starts_with(reason)));
        }
        assert_eq!(r.store.audit_tip().unwrap(), tip);
    }

    #[tokio::test]
    async fn enrollment_label_dispatches_through_authenticated_admin_plane() {
        let r = rig(177);
        let request = r
            .store
            .propose_enrollment("plugin", &"a".repeat(64))
            .unwrap();
        r.store
            .approve_enrollment(&request.request_id, "plugin", "operator")
            .unwrap();
        r.admin.record_bind(5, Principal::Direct);
        for (display_name, changed) in [
            (Some("  My plugin  "), true),
            (Some("My plugin"), false),
            (None, true),
        ] {
            let body = serde_json::to_string(&AdminOpBody::EnrollLabel {
                v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
                name: "plugin".into(),
                display_name: display_name.map(str::to_owned),
            })
            .unwrap();
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            let outcome = r.admin.execute(5, body.as_bytes(), &tag).await;
            let value = match outcome {
                AdminOutcome::Ok(value) => value,
                AdminOutcome::Refused(reason) => panic!("enrollment label refused: {reason}"),
                AdminOutcome::Challenge { .. } => {
                    panic!("expected a label result, not a challenge")
                }
            };
            assert_eq!(
                value,
                serde_json::json!({
                    "name":"plugin", "display_name":display_name.map(str::trim), "changed":changed,
                })
            );
        }
        let audit =
            credentials_core::store::read_audit_read_only(&r._root.join("store.db"), None).unwrap();
        let labels: Vec<_> = audit
            .iter()
            .filter(|entry| entry.op == "enroll.label")
            .collect();
        assert_eq!(labels.len(), 2);
        assert!(labels.iter().all(|entry| entry.actor == ROUTE_ADMIN_ACTOR));
    }

    #[test]
    fn module_secret_admin_refusals_match_the_module_route_contract() {
        use credentials_core::store::module_secrets::ModuleSecretError as Error;
        for (error, code, class) in [
            (Error::InvalidParams, "invalid_params", "permanent"),
            (Error::NotFound, "not_found", "permanent"),
            (Error::Protected, "module_secret_protected", "permanent"),
            (
                Error::VersionConflict,
                "module_secret_version_conflict",
                "permanent",
            ),
            (Error::Limit, "module_secret_limit", "permanent"),
            (Error::Corrupt, "corrupt", "permanent"),
            (Error::VaultLocked, "vault_locked", "transient"),
            (Error::Store, "store_error", "transient"),
        ] {
            let wrapped = StoreOpError::ModuleSecret(error);
            assert_eq!(wrapped.wire_code(), Some(code));
            assert_eq!(wrapped.wire_class(), Some(class));
            assert_eq!(
                crate::module_secret::reply(error),
                serde_json::json!({"error":{"code":code,"class":class}})
            );
            assert!(
                matches!(store_err(wrapped), AdminOutcome::Refused(message) if message == format!("{code}/{class}"))
            );
        }
    }

    #[tokio::test]
    async fn module_secret_verbs_dispatch_through_authenticated_admin_plane() {
        use credentials_core::store::module_secrets::ModuleSecretOwner;
        let r = rig(213);
        r.admin.record_bind(5, Principal::Direct);
        let from = ModuleSecretOwner::new("old").unwrap();
        r.store
            .put_module_secret(&from, "key", b"operator-canary", None, Some(true))
            .unwrap();
        let v = credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2;
        for op in [
            AdminOpBody::ModuleSecretList {
                v,
                module: Some("old".into()),
            },
            AdminOpBody::ModuleSecretMove {
                v,
                from: "old".into(),
                to: "new".into(),
            },
            AdminOpBody::ModuleSecretDelete {
                v,
                module: "new".into(),
                name: "key".into(),
            },
        ] {
            let body = serde_json::to_string(&op).unwrap();
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            match r.admin.execute(5, body.as_bytes(), &tag).await {
                AdminOutcome::Ok(value) => assert!(!value.to_string().contains("operator-canary")),
                _ => panic!("module-secret admin operation was refused"),
            }
        }
        assert!(r.store.list_all_module_secrets().unwrap().is_empty());
        let audit = r.store.read_audit(None).unwrap();
        for op in ["module_secret_move", "module_secret_delete"] {
            let rows: Vec<_> = audit.iter().filter(|row| row.op == op).collect();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].actor, ROUTE_ADMIN_ACTOR);
            assert_eq!(rows[0].alarm_reason.as_deref(), Some("admin_write"));
        }
    }

    #[tokio::test]
    async fn module_secret_set_aside_is_signed_direct_and_asks_once_at_both_safety_levels() {
        use crate::operator_confirmation::{confirmed, StandIn};
        use credentials_core::store::module_secrets::ModuleSecretOwner;

        for (seed, strict) in [(210, false), (211, true)] {
            let r = rig(seed);
            r.admin.record_bind(5, Principal::Direct);
            r.admin.record_bind(
                6,
                Principal::Reserved {
                    module_id: "callosum".into(),
                },
            );
            let owner = ModuleSecretOwner::new("callosum").unwrap();
            r.store
                .put_module_secret(&owner, "identity", b"synthetic identity", None, Some(true))
                .unwrap();
            if strict {
                raise_terminal_approval(&r.store);
            }
            let confirmer = StandIn::attach(&r.admin, Ok(confirmed()), None);
            let op = |name: &str, expected_version| AdminOpBody::ModuleSecretSetAside {
                v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
                module: "callosum".into(),
                name: name.into(),
                expected_version,
            };
            let body = op("identity", 1).to_bytes().unwrap();
            let (tag, _) = challenge_and_sign(&r, 5, std::str::from_utf8(&body).unwrap());
            assert_eq!(
                approval_refusal(r.admin.execute(6, &body, &tag).await),
                "admin ops require a direct bind"
            );
            assert_eq!(
                approval_refusal(r.admin.execute(5, &body, &"00".repeat(tag.len() / 2)).await),
                "auth failed"
            );
            let audit = r.store.audit_tip().unwrap();
            for (name, version, code) in [
                ("identity", 0, "invalid_params/permanent"),
                ("identity", 2, "module_secret_version_conflict/permanent"),
                ("unknown", 1, "module_secret_protected/permanent"),
            ] {
                assert_eq!(
                    approval_refusal(execute_direct(&r, &op(name, version)).await),
                    code
                );
            }
            assert!(confirmer.requests.lock().unwrap().is_empty());
            assert_eq!(r.store.audit_tip().unwrap(), audit);
            match execute_direct(&r, &op("identity", 1)).await {
                AdminOutcome::Ok(body) => {
                    assert_eq!(body, serde_json::json!({"set_aside":"identity.before-1"}))
                }
                _ => panic!("expected a confirmed set-aside"),
            }
            {
                let requests = confirmer.requests.lock().unwrap();
                assert_eq!(requests.len(), 1);
                assert_eq!(
                    requests[0].summary,
                    crate::module_secret::SET_ASIDE_QUESTION
                );
                assert!(requests[0].kind.is_none());
            }
            let entries = r.store.read_audit(None).unwrap();
            let set_aside: Vec<_> = entries
                .iter()
                .filter(|row| row.op == "module_secret_set_aside")
                .collect();
            assert_eq!(set_aside.len(), 1);
            assert_eq!(
                set_aside[0].credential_id.as_deref(),
                Some("module-secret|callosum|identity->module-secret|callosum|identity.before-1")
            );
            assert!(set_aside[0].payload_hash.is_none());
            let put_back = AdminOpBody::ModuleSecretPutBack {
                v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
                module: "callosum".into(),
                name: "identity.before-1".into(),
            };
            assert!(matches!(
                execute_direct(&r, &put_back).await,
                AdminOutcome::Ok(_)
            ));
            assert!(
                r.store
                    .get_module_secret(&owner, "identity")
                    .unwrap()
                    .value
                    .expose()
                    == b"synthetic identity"
            );
        }
    }

    #[tokio::test]
    async fn module_secret_set_aside_does_not_write_on_no_closed_route_or_changed_row() {
        use crate::operator_confirmation::{refused as prompt_refused, StandIn};
        use credentials_core::audit::{AuditCtx, AuditOp};
        use credentials_core::store::module_secrets::{ModuleSecretError, ModuleSecretOwner};

        for (seed, refusal) in [
            (216, "approval_declined/permanent"),
            (217, "approval_unavailable/transient"),
            (218, "module_secret_version_conflict/permanent"),
        ] {
            let r = rig(seed);
            r.admin.record_bind(5, Principal::Direct);
            let owner = ModuleSecretOwner::new("callosum").unwrap();
            r.store
                .put_module_secret(&owner, "identity", b"synthetic identity", None, Some(true))
                .unwrap();
            let audit = r.store.audit_tip().unwrap();
            let (held, prompts) = if seed == 216 {
                (
                    None,
                    StandIn::attach(
                        &r.admin,
                        Ok(prompt_refused(
                            "operator_declined",
                            serde_json::json!({"reason":"person"}),
                        )),
                        None,
                    ),
                )
            } else {
                let (stand, held) = StandIn::hold(&r.admin);
                (Some(held), stand)
            };
            let op = AdminOpBody::ModuleSecretSetAside {
                v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
                module: "callosum".into(),
                name: "identity".into(),
                expected_version: 1,
            };
            let mut operation = std::pin::pin!(execute_direct(&r, &op));
            if let Some(mut held) = held {
                let answer = tokio::select! {
                    answer = held.recv() => answer.unwrap(),
                    _ = operation.as_mut() => panic!("set-aside did not wait for the person"),
                };
                if seed == 217 {
                    r.admin.drop_bind(5);
                    answer.send(()).unwrap();
                } else {
                    // Let the command receive the yes. Keep the bind-change lock
                    // until a competing writer replaces the identity.
                    let _write_fence = r.admin.binds.lock_changes();
                    answer.send(()).unwrap();
                    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                    assert!(operation.as_mut().poll(&mut cx).is_pending());
                    r.store
                        .delete_module_secret_as_operator(
                            &owner,
                            "identity",
                            AuditCtx::admin(AuditOp::ModuleSecretDelete),
                        )
                        .unwrap();
                    r.store
                        .put_module_secret(
                            &owner,
                            "identity",
                            b"competing identity",
                            None,
                            Some(true),
                        )
                        .unwrap();
                }
            }
            let outcome = operation.await;
            assert_eq!(approval_refusal(outcome).split(':').next(), Some(refusal));
            assert_eq!(prompts.requests.lock().unwrap().len(), 1);
            let row = r.store.get_module_secret(&owner, "identity").unwrap();
            assert_eq!(row.version, 1);
            let expected = if seed == 218 {
                b"competing identity"
            } else {
                b"synthetic identity"
            };
            assert!(row.value.expose() == expected);
            assert!(matches!(
                r.store.get_module_secret(&owner, "identity.before-1"),
                Err(ModuleSecretError::NotFound)
            ));
            if seed != 218 {
                assert_eq!(r.store.audit_tip().unwrap(), audit);
            } else {
                assert!(!r
                    .store
                    .read_audit(None)
                    .unwrap()
                    .iter()
                    .any(|entry| entry.op == "module_secret_set_aside"));
            }
        }
    }

    #[tokio::test]
    async fn module_secret_set_aside_writes_nothing_after_the_command_was_cancelled() {
        use crate::operator_confirmation::StandIn;
        use crate::read_surface::confirmed_account_token::Requests;
        use credentials_core::store::module_secrets::ModuleSecretOwner;
        use subc_protocol::{Frame, FrameType};

        let r = rig(219);
        r.admin.record_bind_at(5, 1, Principal::Direct, "ck-auth");
        let owner = ModuleSecretOwner::new("callosum").unwrap();
        r.store
            .put_module_secret(&owner, "identity", b"synthetic identity", None, Some(true))
            .unwrap();
        let before = r.store.audit_tip().unwrap();
        let (_stand, mut held) = StandIn::hold(&r.admin);
        let body = AdminOpBody::ModuleSecretSetAside {
            v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
            module: "callosum".into(),
            name: "identity".into(),
            expected_version: 1,
        }
        .to_bytes()
        .unwrap();
        let AdminOutcome::Challenge { nonce_hex, .. } =
            r.admin.challenge_as(5, 1, Some(&Principal::Direct))
        else {
            panic!("challenge refused")
        };
        let tag = sign_challenge(&r, nonce_hex, std::str::from_utf8(&body).unwrap()).0;
        let flags = crate::control_flags();
        let header = Frame::build(FrameType::Request, flags, 5, 1, 10, Vec::new())
            .unwrap()
            .header;
        let requests = Requests::default();
        let mut operation = std::pin::pin!(r.admin.execute_as_with_recovery(
            5,
            1,
            Some(&Principal::Direct),
            &body,
            &tag,
            requests.register(header),
            None,
            |_| async { panic!("unexpected recovery") },
        ));
        let answer = tokio::select! {
            answer = held.recv() => answer.unwrap(),
            _ = operation.as_mut() => panic!("set-aside did not wait for the person"),
        };
        {
            // The command has its yes and waits to write when the cancellation arrives.
            let _write_fence = r.admin.binds.lock_changes();
            answer.send(()).unwrap();
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(operation.as_mut().poll(&mut cx).is_pending());
            requests.cancel(header);
        }
        assert!(approval_refusal(operation.await).starts_with("approval_unavailable/transient"));
        assert_eq!(r.store.audit_tip().unwrap(), before);
        assert!(r.store.get_module_secret(&owner, "identity").is_ok());
    }

    #[tokio::test]
    async fn module_secret_put_back_is_signed_direct_only_and_uses_widening_approval() {
        use crate::operator_confirmation::{confirmed, StandIn};
        use credentials_core::store::module_secrets::ModuleSecretOwner;

        let r = rig(214);
        r.admin.record_bind(5, Principal::Direct);
        r.admin.record_bind(
            6,
            Principal::Reserved {
                module_id: "callosum".into(),
            },
        );
        let owner = ModuleSecretOwner::new("callosum").unwrap();
        r.store
            .put_module_secret(
                &owner,
                "identity",
                b"old synthetic identity",
                None,
                Some(true),
            )
            .unwrap();
        let checked = r
            .store
            .check_module_secret_set_aside(&owner, "identity", Some(1))
            .unwrap();
        r.store
            .set_aside_module_secret(&checked, || Some(()))
            .unwrap();
        raise_terminal_approval(&r.store);
        let op = AdminOpBody::ModuleSecretPutBack {
            v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
            module: "callosum".into(),
            name: "identity.before-1".into(),
        };
        let body = op.to_bytes().unwrap();
        let (tag, _) = challenge_and_sign(&r, 5, std::str::from_utf8(&body).unwrap());
        let before = r.store.audit_tip().unwrap();
        assert_eq!(
            approval_refusal(r.admin.execute(6, &body, &tag).await),
            "admin ops require a direct bind"
        );
        assert!(approval_refusal(execute_direct(&r, &op).await)
            .starts_with("approval_unavailable/transient"));
        assert_eq!(r.store.audit_tip().unwrap(), before);

        let confirmer = StandIn::attach(&r.admin, Ok(confirmed()), None);
        match execute_direct(&r, &op).await {
            AdminOutcome::Ok(value) => assert_eq!(value, serde_json::json!({"set_aside":null})),
            _ => panic!("signed put-back did not commit"),
        }
        assert_eq!(confirmer.requests.lock().unwrap().len(), 1);
        assert!(
            r.store
                .get_module_secret(&owner, "identity")
                .unwrap()
                .value
                .expose()
                == b"old synthetic identity"
        );
    }

    #[tokio::test]
    async fn module_secret_put_back_refuses_a_recreated_identity_even_at_the_same_version() {
        use crate::operator_confirmation::{confirmed, StandIn};
        use credentials_core::store::module_secrets::ModuleSecretOwner;

        let r = rig(215);
        r.admin.record_bind(5, Principal::Direct);
        let owner = ModuleSecretOwner::new("callosum").unwrap();
        r.store
            .put_module_secret(&owner, "identity", b"archived value", None, Some(true))
            .unwrap();
        let checked = r
            .store
            .check_module_secret_set_aside(&owner, "identity", Some(1))
            .unwrap();
        r.store
            .set_aside_module_secret(&checked, || Some(()))
            .unwrap();
        r.store
            .put_module_secret(&owner, "identity", b"current value", None, Some(true))
            .unwrap();
        raise_terminal_approval(&r.store);
        let store = Arc::clone(&r.store);
        let current = owner.clone();
        let confirmer = StandIn::attach(
            &r.admin,
            Ok(confirmed()),
            Some(Box::new(move || {
                let checked = store
                    .check_module_secret_set_aside(&current, "identity", Some(1))
                    .unwrap();
                store
                    .set_aside_module_secret(&checked, || Some(()))
                    .unwrap();
                let written = store
                    .put_module_secret(&current, "identity", b"new version one", None, Some(true))
                    .unwrap();
                assert_eq!(written.version, 1);
            })),
        );
        let result = execute_direct(
            &r,
            &AdminOpBody::ModuleSecretPutBack {
                v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
                module: "callosum".into(),
                name: "identity.before-1".into(),
            },
        )
        .await;
        assert_eq!(
            approval_refusal(result),
            "module_secret_version_conflict/permanent"
        );
        assert_eq!(confirmer.requests.lock().unwrap().len(), 1);
        assert!(
            r.store
                .get_module_secret(&owner, "identity")
                .unwrap()
                .value
                .expose()
                == b"new version one"
        );
        assert!(
            r.store
                .get_module_secret(&owner, "identity.before-1")
                .unwrap()
                .value
                .expose()
                == b"archived value"
        );
        assert!(!r
            .store
            .read_audit(None)
            .unwrap()
            .iter()
            .any(|entry| entry.op == "module_secret_put_back"));
    }

    fn store_op_body(id: &str) -> String {
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "test", b"sk-1".to_vec(), None);
        serde_json::json!({
            "v": 1,
            "op": "admin.store",
            "id": id,
            "record": record,
            "audit_op": "put",
            "mode": { "kind": "create" },
        })
        .to_string()
    }

    fn openai_record(account_id: &str, payload: &[u8]) -> VaultRecord {
        use base64::Engine as _;

        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"none","typ":"JWT"}"#);
        let claims = serde_json::json!({
            "https://api.openai.com/auth": { "chatgpt_account_id": account_id },
        });
        let claims =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
        let access_token = format!("{header}.{claims}.sig");
        VaultRecord::new_oauth(
            "opencode",
            "openai",
            credentials_core::oauth::OAuthCredential {
                access_token: access_token.into(),
                refresh_token: format!("refresh-{account_id}").into(),
                expires_at_ms: Some(4_102_444_800_000),
                token_url: "https://example.invalid/token".to_string(),
                client_id: Some("identity-test-client".to_string()),
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: vec!["scope-a".to_string(), "scope-b".to_string()],
            },
            payload.to_vec(),
        )
    }

    #[tokio::test]
    async fn operator_bus_signing_returns_invalid_params_without_a_signature_or_audit() {
        use base64::Engine as _;
        let r = rig(0x63);
        r.admin.record_bind(5, Principal::Direct);
        r.store.ensure_fleet_keys(1).unwrap();
        for id in credentials_core::signing::BUS_SIGNING_KEY_IDS {
            let mut record = r.store.get(id).unwrap();
            record.operator_sign = true;
            r.store
                .overwrite_unconditional_audited(id, &record, AuditCtx::admin(AuditOp::Overwrite))
                .unwrap();
            let body = serde_json::json!({"v":1,"op":"admin.operator_sign","id":id,"payload_b64":base64::engine::general_purpose::STANDARD.encode(b"wrong purpose")}).to_string();
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            let before = r.store.read_audit(None).unwrap();
            let AdminOutcome::Refused(reason) = r.admin.execute(5, body.as_bytes(), &tag).await
            else {
                panic!("wrong purpose must not return a signature");
            };
            assert!(reason.starts_with("invalid_params/permanent:"), "{reason}");
            assert_eq!(r.store.read_audit(None).unwrap(), before);
        }
    }

    #[tokio::test]
    async fn operator_sign_uses_both_admin_gates_and_route_admin_audit() {
        use base64::Engine;
        let r = rig(0x62);
        let der = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(der.as_ref())
        );
        let mut record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "operator",
            pem.into_bytes(),
            None,
        );
        record.operator_sign = true;
        r.store
            .create_audited(
                "signing:machine:1",
                &record,
                AuditCtx::route_admin(AuditOp::Put, "test"),
            )
            .unwrap();
        let body = serde_json::json!({"v": 1, "op": "admin.operator_sign", "id": "signing:machine:1", "payload_b64": "Y2hhbGxlbmdl"}).to_string();
        r.admin.record_bind(5, Principal::Direct);
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        let refused = r.admin.execute_as(5, 0, None, body.as_bytes(), &tag).await;
        assert!(matches!(refused, AdminOutcome::Refused(_)));
        let refused = r.admin.execute(5, body.as_bytes(), &"00".repeat(32)).await;
        assert!(matches!(refused, AdminOutcome::Refused(_)));
        assert_eq!(
            r.store
                .read_audit(None)
                .unwrap()
                .iter()
                .filter(|row| row.op == "sign")
                .count(),
            0
        );
        let AdminOutcome::Ok(result) = r.admin.execute(5, body.as_bytes(), &tag).await else {
            panic!("authenticated operator signing must dispatch");
        };
        assert_eq!(result["signature_hex"].as_str().unwrap().len(), 128);
        let rows = r.store.read_audit(None).unwrap();
        let row = rows.last().unwrap();
        assert_eq!(row.op, "sign");
        assert_eq!(row.actor, "route-admin");
        // The online reply names the same row recorded in the audit log.
        assert_eq!(result["audit_seq"].as_i64(), Some(row.seq));
    }

    #[tokio::test]
    async fn direct_bind_full_round_trip_stores_a_credential() {
        let r = rig(1);
        r.admin.record_bind(5, Principal::Direct);
        let body = store_op_body("apikey:new");
        let (tag, _) = challenge_and_sign(&r, 5, &body);

        let out = r.admin.execute(5, body.as_bytes(), &tag).await;
        assert!(matches!(out, AdminOutcome::Ok(_)), "store should succeed");
        // The write is REAL: the record is in the store, audited as route-admin.
        let rec = r.store.get("apikey:new").expect("stored");
        assert_eq!(rec.payload.expose(), b"sk-1");
        let entries = r.store.read_audit(None).expect("audit");
        let last = entries.last().expect("an entry");
        assert_eq!(last.actor, "route-admin");
        assert_eq!(last.op, "put");
    }

    #[tokio::test]
    async fn permissions_operator_wrapper_requires_the_admin_mac() {
        let r = rig(94);
        r.admin.record_bind(77, Principal::Direct);
        for body in [
            r#"{"op":"permissions.list","v":1}"#,
            r#"{"op":"permissions.revoke","v":1,"id":"unknown"}"#,
            r#"{"op":"secret.list","v":1}"#,
        ] {
            let (tag, _) = challenge_and_sign(&r, 77, body);
            assert!(matches!(
                r.admin.execute(77, body.as_bytes(), &"00".repeat(32)).await,
                AdminOutcome::Refused(_)
            ));
            assert!(matches!(
                r.admin.execute(77, body.as_bytes(), &tag).await,
                AdminOutcome::Ok(_)
            ));
        }
    }

    #[tokio::test]
    async fn secret_list_operator_wrapper_only_accepts_the_unfiltered_page() {
        let r = rig(94);
        r.admin.record_bind(77, Principal::Direct);
        for body in [
            r#"{"op":"secret.list","v":2}"#,
            r#"{"op":"secret.list","v":1,"machine":"elsewhere"}"#,
            r#"{"op":"secret.list","v":1,"handle":null}"#,
        ] {
            let (tag, _) = challenge_and_sign(&r, 77, body);
            assert!(matches!(
                r.admin.execute(77, body.as_bytes(), &tag).await,
                AdminOutcome::Refused(_)
            ));
        }
        let body = r#"{"op":"secret.list","v":1}"#;
        let (tag, _) = challenge_and_sign(&r, 77, body);
        let AdminOutcome::Ok(reply) = r.admin.execute(77, body.as_bytes(), &tag).await else {
            panic!("the authenticated secret list was refused");
        };
        assert_eq!(reply, r.store.secret_desktop_list(|| 0).unwrap());
    }

    #[tokio::test]
    async fn permissions_operator_wrapper_lists_an_accepted_fleet_grant() {
        use credentials_core::store::fleet_records::StoredAction;
        use credentials_core::test_support::fleet_records::grant_input;
        use serde_json::json;

        let r = rig(94);
        let fleet_id = "aa".repeat(16);
        let machine_id = "bb".repeat(16);
        let grant_id = "cc".repeat(16);
        let digest = "dd".repeat(32);
        let row_key =
            "agent:agent_example_a|bot:github_app:20418|repository:github:example-org/demo";
        let input = grant_input(grant_id.clone(), &machine_id);
        let row = &input.rows[0];
        let action = &row.actions[0];
        let actions = [StoredAction {
            id: action.id.clone(),
            definition_digest: action.definition_digest.clone(),
            label: action.label.clone(),
            effect: action.effect.as_str().into(),
            checked: true,
        }];
        r.store
            .create(
                "github_app:demo",
                &VaultRecord::new_static(CredentialKind::SigningKey, "test", vec![8; 32], None),
            )
            .unwrap();
        let conn = rusqlite::Connection::open(r._root.join("store.db")).unwrap();
        conn.execute(
            "UPDATE credentials SET github_app_id = '20418', github_app_agent = 'agent_example_a',
             github_app_slug = 'demo', github_app_created_at_ms = 0 WHERE credential_id = 'github_app:demo'", [],
        ).unwrap();
        conn.execute(
            "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0)",
            [&fleet_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO fleet_accepted_grants (grant_id, record_digest, issuer, fleet_id, computers, issued_at_ms, deliver_until_ms, replaces, accepted_at_ms)
             VALUES (?1, ?2, 'claustrum', ?3, ?4, 10, 100, '[]', 20)",
            rusqlite::params![grant_id, digest, fleet_id, json!(input.computers).to_string()],
        ).unwrap();
        conn.execute(
            "INSERT INTO fleet_grant_rows (grant_id, row_key, holder, subject, resource, actions) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![grant_id, row_key, json!(row.holder).to_string(), json!(row.subject).to_string(), json!(row.resource).to_string(), json!(actions).to_string()],
        ).unwrap();
        r.store.fleet_records_caught_up(&fleet_id, 0).unwrap();

        r.admin.record_bind(77, Principal::Direct);
        let body = r#"{"op":"permissions.list","v":1}"#;
        let (tag, _) = challenge_and_sign(&r, 77, body);
        let AdminOutcome::Ok(reply) = r.admin.execute(77, body.as_bytes(), &tag).await else {
            panic!("authenticated permissions list was refused");
        };
        assert_eq!(
            reply,
            json!({"grants": [{
                "module": "claustrum",
                "id": format!("fleet:{row_key}"),
                "holder": {"kind": "agent", "agent_id": "agent_example_a"},
                "agent_id": "agent_example_a",
                "subject_label": "demo in example-org/demo",
                "scope": "fleet-grant",
                "service": "github",
                "scope_label": "Read an Actions job log",
                "granted_at_ms": 20,
                "fleet": {"grant_id": grant_id, "record_digest": digest, "row_key": row_key, "computers": [machine_id]},
            }]})
        );
    }

    #[tokio::test]
    async fn direct_bind_set_identity_reseals_an_oauth_record_without_replacing_its_secret() {
        let r = rig(11);
        r.admin.record_bind(5, Principal::Direct);
        let record = VaultRecord::new_oauth(
            "test",
            "anthropic",
            credentials_core::oauth::OAuthCredential {
                access_token: "opaque-access".to_string().into(),
                refresh_token: "refresh-secret".to_string().into(),
                expires_at_ms: Some(4_102_444_800_000),
                token_url: "https://example.invalid/token".to_string(),
                client_id: Some("identity-test-client".to_string()),
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: vec!["scope-a".to_string(), "scope-b".to_string()],
            },
            b"opaque-access".to_vec(),
        );
        r.store
            .create("oauth:anthropic", &record)
            .expect("seed OAuth record");
        let before = r.store.get("oauth:anthropic").expect("before");
        let op = AdminOpBody::SetIdentity {
            v: ADMIN_OP_SCHEMA_V1,
            id: "oauth:anthropic".to_string(),
            identity: RecordIdentity {
                account_id: Some("acct-routed".to_string()),
                email: Some("routed@example.com".to_string()),
                org_name: None,
                ..Default::default()
            },
        };
        let body = String::from_utf8(op.to_bytes().expect("encode op")).expect("UTF-8 JSON");
        let (tag, _) = challenge_and_sign(&r, 5, &body);

        let outcome = r.admin.execute(5, body.as_bytes(), &tag).await;
        assert!(
            matches!(outcome, AdminOutcome::Ok(_)),
            "set identity must route"
        );
        let after = r.store.get("oauth:anthropic").expect("after");
        assert_eq!(
            after.payload, before.payload,
            "route op must preserve payload bytes"
        );
        assert_eq!(
            after.oauth, before.oauth,
            "route op must preserve OAuth material"
        );
        assert_eq!(after.identity.account_id.as_deref(), Some("acct-routed"));
        assert_eq!(
            r.store
                .read_audit(None)
                .expect("audit")
                .last()
                .expect("entry")
                .op,
            "set_identity"
        );
    }

    #[tokio::test]
    async fn direct_bind_set_identity_refuses_an_empty_account_id_at_the_store_sink() {
        let r = rig(12);
        r.admin.record_bind(5, Principal::Direct);
        r.store
            .create(
                "oauth:anthropic",
                &VaultRecord::new_oauth(
                    "test",
                    "anthropic",
                    credentials_core::oauth::OAuthCredential {
                        access_token: "opaque-access".to_string().into(),
                        refresh_token: "refresh-secret".to_string().into(),
                        expires_at_ms: Some(4_102_444_800_000),
                        token_url: "https://example.invalid/token".to_string(),
                        client_id: Some("identity-test-client".to_string()),
                        client_secret: None,
                        mcp_token_auth: None,
                        service_resource: None,
                        scopes: vec!["scope-a".to_string(), "scope-b".to_string()],
                    },
                    b"opaque-access".to_vec(),
                ),
            )
            .expect("seed OAuth record");
        let op = AdminOpBody::SetIdentity {
            v: ADMIN_OP_SCHEMA_V1,
            id: "oauth:anthropic".to_string(),
            identity: RecordIdentity {
                account_id: Some(String::new()),
                email: None,
                org_name: None,
                ..Default::default()
            },
        };
        let body = String::from_utf8(op.to_bytes().expect("encode op")).expect("UTF-8 JSON");
        let (tag, _) = challenge_and_sign(&r, 5, &body);

        let outcome = r.admin.execute(5, body.as_bytes(), &tag).await;
        assert!(
            matches!(outcome, AdminOutcome::Refused(ref message) if message.contains("account_id")),
            "a MAC-authenticated op must still be refused for invalid identity"
        );
        assert!(
            r.store
                .get("oauth:anthropic")
                .expect("record remains readable")
                .identity
                .is_empty(),
            "the rejected operation must not persist any metadata"
        );
    }

    #[tokio::test]
    async fn direct_bind_store_with_categories_is_create_only() {
        let r = rig(13);
        r.admin.record_bind(5, Principal::Direct);
        let id = "opaque:categorized";
        for (category, expected_success) in [("test-category", true), ("other-category", false)] {
            let op = AdminOpBody::StoreWithCategories {
                this_computer_only: None,
                v: ADMIN_OP_SCHEMA_V1,
                id: id.into(),
                record: Box::new(VaultRecord::new_static(
                    CredentialKind::Opaque,
                    "operator",
                    b"test-canary".to_vec(),
                    None,
                )),
                categories: vec![category.into()],
            };
            let body = String::from_utf8(op.to_bytes().unwrap()).unwrap();
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            let outcome = r.admin.execute(5, body.as_bytes(), &tag).await;
            if expected_success {
                assert!(matches!(outcome, AdminOutcome::Ok(_)));
            } else {
                assert!(
                    matches!(outcome, AdminOutcome::Refused(message) if message.contains("already exists"))
                );
            }
        }
        let meta = r.store.meta(id).unwrap();
        assert_eq!(meta.categories, ["test-category"]);
        assert_eq!(meta.record_version, 1);
    }

    #[tokio::test]
    async fn media_admin_refuses_wrong_versions_and_noncreate_modes_before_writing() {
        use credentials_core::admin_ops::StoreMode;
        use credentials_core::settings::SafetySettings;
        let r = rig(13);
        r.admin.record_bind(5, Principal::Direct);
        r.store
            .record_safety_raises(SafetySettings::STRICT)
            .unwrap();
        let id = "apikey:elevenlabs";
        let before = r.store.audit_tip().unwrap();
        for (v, mode, refusal) in [
            (
                1,
                StoreMode::Create,
                Some("unsupported admin op schema version/variant pairing 1"),
            ),
            (
                4,
                StoreMode::Create,
                Some("unsupported admin op schema version/variant pairing 4"),
            ),
            (
                2,
                StoreMode::ReplaceUnconditional,
                Some("invalid_params/permanent"),
            ),
            (
                2,
                StoreMode::ReplaceCas {
                    expected_hash_hex: "00".repeat(32),
                },
                Some("invalid_params/permanent"),
            ),
            (2, StoreMode::Create, None),
        ] {
            let op = AdminOpBody::StoreWithMediaChoice {
                this_computer_only: None,
                items: None,
                v,
                id: id.into(),
                record: Box::new(VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "operator",
                    b"fixture-key".to_vec(),
                    None,
                )),
                audit_op: credentials_core::admin_ops::AdminAuditOp::Put,
                mode,
                media: false,
            };
            let body = String::from_utf8(op.to_bytes().unwrap()).unwrap();
            let encoded: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(encoded["op"], "admin.store_with_media_choice");
            assert_eq!(encoded["v"], v);
            assert_eq!(encoded["media"], false);
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            let outcome = r.admin.execute(5, body.as_bytes(), &tag).await;
            if let Some(prefix) = refusal {
                assert!(
                    matches!(outcome, AdminOutcome::Refused(message) if message.starts_with(prefix))
                );
                assert!(matches!(r.store.meta(id), Err(StoreOpError::NotFound)));
                assert_eq!(r.store.audit_tip().unwrap(), before);
            } else {
                assert!(
                    matches!(outcome, AdminOutcome::Ok(reply) if reply == serde_json::json!({"stored":true,"media_dropped":true}))
                );
                assert!(r.store.meta(id).unwrap().categories.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn direct_bind_store_refuses_an_invalid_import_identity() {
        let r = rig(13);
        r.admin.record_bind(5, Principal::Direct);
        let record = VaultRecord::new_oauth(
            "import",
            "anthropic",
            credentials_core::oauth::OAuthCredential {
                access_token: "opaque-access".to_string().into(),
                refresh_token: "refresh-secret".to_string().into(),
                expires_at_ms: Some(4_102_444_800_000),
                token_url: "https://example.invalid/token".to_string(),
                client_id: Some("identity-test-client".to_string()),
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: vec!["scope-a".to_string(), "scope-b".to_string()],
            },
            b"opaque-access".to_vec(),
        )
        .with_identity(RecordIdentity {
            account_id: Some("acct-good".to_string()),
            email: Some("invalid\u{0007}email@example.com".to_string()),
            org_name: None,
            ..Default::default()
        });
        let op = AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: "oauth:anthropic".to_string(),
            record: Box::new(record),
            audit_op: credentials_core::admin_ops::AdminAuditOp::Import,
            mode: credentials_core::admin_ops::StoreMode::Create,
        };
        let body = String::from_utf8(op.to_bytes().expect("encode op")).expect("UTF-8 JSON");
        let (tag, _) = challenge_and_sign(&r, 5, &body);

        let outcome = r.admin.execute(5, body.as_bytes(), &tag).await;
        assert!(
            matches!(outcome, AdminOutcome::Refused(ref message) if message.contains("email")),
            "authenticated imports must enforce the same store identity boundary"
        );
        assert!(r.store.get("oauth:anthropic").is_err());
    }

    #[tokio::test]
    async fn connected_import_of_another_account_is_refused_with_the_question_and_the_flag() {
        let r = rig(14);
        r.admin.record_bind(5, Principal::Direct);
        let existing = openai_record("acct-retained", b"old-token").with_identity(RecordIdentity {
            account_id: Some("acct-retained".to_string()),
            email: Some("retained@example.com".to_string()),
            org_name: None,
            ..Default::default()
        });
        r.store
            .create("oauth:openai", &existing)
            .expect("seed OAuth record");
        let op = AdminOpBody::StoreWithIdentityPolicy {
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: "oauth:openai".to_string(),
            record: Box::new(openai_record("acct-incoming", b"new-token")),
            audit_op: credentials_core::admin_ops::AdminAuditOp::Import,
            clear_identity: false,
            keep_granted_scopes: None,
            replace_account: None,
        };
        let body = String::from_utf8(op.to_bytes().expect("encode op")).expect("UTF-8 JSON");
        let (tag, _) = challenge_and_sign(&r, 5, &body);

        let AdminOutcome::Refused(message) = r.admin.execute(5, body.as_bytes(), &tag).await else {
            panic!("account mismatch must surface as admin_refused");
        };
        assert_eq!(
            message,
            "account_changed/permanent: 'oauth:openai' belongs to another workspace than the login you import. Nothing was saved. Use --replace-account to replace it, or another --id to keep both."
        );
    }

    #[tokio::test]
    async fn connected_create_identity_claim_refusal_renders_as_admin_refused() {
        let r = rig(15);
        r.admin.record_bind(5, Principal::Direct);
        let op = AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: "oauth:openai".to_string(),
            record: Box::new(openai_record("acct-derived", b"new-token").with_identity(
                RecordIdentity {
                    account_id: Some("acct-supplied".to_string()),
                    email: Some("supplied@example.com".to_string()),
                    org_name: None,
                    ..Default::default()
                },
            )),
            audit_op: credentials_core::admin_ops::AdminAuditOp::Import,
            mode: credentials_core::admin_ops::StoreMode::Create,
        };
        let body = String::from_utf8(op.to_bytes().expect("encode op")).expect("UTF-8 JSON");
        let (tag, _) = challenge_and_sign(&r, 5, &body);

        let AdminOutcome::Refused(message) = r.admin.execute(5, body.as_bytes(), &tag).await else {
            panic!("a contradictory create identity must surface as admin_refused");
        };
        assert_eq!(
            message,
            "supplied identity names account 'acct-supplied', but incoming material names account 'acct-derived'; drop `--account-id`, or fix the export; the token's own claim is authoritative"
        );
        assert!(matches!(
            r.store.get("oauth:openai"),
            Err(credentials_core::store::StoreOpError::NotFound)
        ));
    }

    #[tokio::test]
    async fn non_direct_principals_never_reach_admin() {
        let r = rig(2);
        let body = store_op_body("apikey:x");

        // Each arm asserts the refusal REASON, not merely that a refusal happened: a
        // non-direct caller has no outstanding challenge either, so a wildcard match is
        // satisfied by the missing-nonce refusal and would still pass with Gate 1
        // deleted. Naming the reason is what makes these tests about Gate 1.
        const GATE_1: &str = "require a direct bind";

        // Reserved bind: challenge refused.
        r.admin.record_bind(
            3,
            Principal::Reserved {
                module_id: "llm-runner".into(),
            },
        );
        assert!(matches!(r.admin.challenge(3), AdminOutcome::Refused(ref m) if m.contains(GATE_1)));
        // Unverified bind (absent stamp records as this): refused.
        r.admin.record_bind(4, Principal::Unverified);
        assert!(matches!(r.admin.challenge(4), AdminOutcome::Refused(ref m) if m.contains(GATE_1)));
        // Never-bound channel: refused.
        assert!(matches!(r.admin.challenge(9), AdminOutcome::Refused(ref m) if m.contains(GATE_1)));
        // Execute without a direct bind is refused even with a (meaningless) tag.
        let out = r.admin.execute(3, body.as_bytes(), "00").await;
        assert!(
            matches!(out, AdminOutcome::Refused(ref m) if m.contains(GATE_1)),
            "execute must refuse on Gate 1, not on the absent challenge behind it"
        );
        // Nothing was written.
        assert!(r.store.get("apikey:x").is_err());
    }

    #[tokio::test]
    async fn replay_of_a_valid_tag_is_refused_nonce_claimed() {
        let r = rig(3);
        r.admin.record_bind(5, Principal::Direct);
        let body = store_op_body("apikey:once");
        let (tag, _) = challenge_and_sign(&r, 5, &body);

        let first = r.admin.execute(5, body.as_bytes(), &tag).await;
        assert!(matches!(first, AdminOutcome::Ok(_)));
        // The exact same (body, tag) again: the nonce is consumed — refused.
        let replay = r.admin.execute(5, body.as_bytes(), &tag).await;
        assert!(
            matches!(replay, AdminOutcome::Refused(ref m) if m.contains("challenge")),
            "replay must be refused for lack of an outstanding challenge"
        );
    }

    #[tokio::test]
    async fn a_tag_for_op_a_cannot_authorize_op_b() {
        let r = rig(4);
        r.admin.record_bind(5, Principal::Direct);
        let body_a = store_op_body("apikey:a");
        let body_b = store_op_body("apikey:b");
        let (tag_a, _) = challenge_and_sign(&r, 5, &body_a);

        // Splice: op B with A's tag — MAC covers the exact bytes, so refused, and
        // the failed attempt does NOT burn the outstanding nonce...
        let out = r.admin.execute(5, body_b.as_bytes(), &tag_a).await;
        assert!(matches!(out, AdminOutcome::Refused(ref m) if m.contains("auth failed")));
        assert!(
            r.store.get("apikey:b").is_err(),
            "spliced op must not execute"
        );
        // ...so the legitimate op A still goes through on the same challenge.
        let ok = r.admin.execute(5, body_a.as_bytes(), &tag_a).await;
        assert!(
            matches!(ok, AdminOutcome::Ok(_)),
            "original op survives a failed splice"
        );
    }

    #[tokio::test]
    async fn wrong_master_key_tag_is_refused() {
        let r = rig(5);
        r.admin.record_bind(5, Principal::Direct);
        let body = store_op_body("apikey:wrongkey");
        // Sign with a DIFFERENT master key's derived MAC.
        let AdminOutcome::Challenge { nonce_hex, .. } = r.admin.challenge(5) else {
            panic!("challenge refused");
        };
        let nonce: [u8; ADMIN_NONCE_LEN] = decode_hex(&nonce_hex)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let wrong = AdminMacKey::derive(&MasterKey::from_bytes([99; MASTER_KEY_LEN]));
        let tag = hex(&wrong.sign(&TranscriptParts {
            vault_id: &r.vault_id,
            key_id: r.key_id,
            nonce: &nonce,
            op_body: body.as_bytes(),
        }));

        let out = r.admin.execute(5, body.as_bytes(), &tag).await;
        assert!(matches!(out, AdminOutcome::Refused(ref m) if m.contains("auth failed")));
        assert!(r.store.get("apikey:wrongkey").is_err());
    }

    #[tokio::test]
    async fn expired_nonce_is_refused() {
        let r = rig(6);
        r.admin.record_bind(5, Principal::Direct);
        let body = store_op_body("apikey:late");
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        r.admin
            .backdate_nonce_for_test(5, NONCE_TTL + Duration::from_secs(1));

        let out = r.admin.execute(5, body.as_bytes(), &tag).await;
        assert!(matches!(out, AdminOutcome::Refused(ref m) if m.contains("expired")));
        assert!(r.store.get("apikey:late").is_err());
    }

    #[tokio::test]
    async fn rebind_invalidates_an_outstanding_challenge() {
        let r = rig(7);
        r.admin.record_bind(5, Principal::Direct);
        let body = store_op_body("apikey:rebind");
        let (tag, _) = challenge_and_sign(&r, 5, &body);

        // A rebind of the same channel (lost-Goodbye self-heal): fresh generation,
        // no nonce — the old challenge cannot authorize anything.
        r.admin.record_bind(5, Principal::Direct);
        let out = r.admin.execute(5, body.as_bytes(), &tag).await;
        assert!(matches!(out, AdminOutcome::Refused(ref m) if m.contains("challenge")));
        assert!(r.store.get("apikey:rebind").is_err());
    }

    #[tokio::test]
    async fn set_plan_requires_gate_2_and_dispatches_set_clear_and_refusals() {
        let r = rig(23);
        r.admin.record_bind(5, Principal::Direct);
        seed_provider_ids(&r, "apikey:zai", &["aa"]);
        let body = |id: &str, tier: Option<&str>| {
            String::from_utf8(
                AdminOpBody::SetPlan {
                    v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
                    credential_id: id.to_owned(),
                    plan_tier: tier.map(str::to_owned),
                    since_ms: None,
                    items: None,
                }
                .to_bytes()
                .unwrap(),
            )
            .unwrap()
        };
        let set = body("apikey:zai", Some("pro_200"));
        let AdminOutcome::Challenge { nonce_hex, .. } = r.admin.challenge(5) else {
            panic!("challenge refused");
        };
        let nonce: [u8; ADMIN_NONCE_LEN] = decode_hex(&nonce_hex)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let wrong = AdminMacKey::derive(&MasterKey::from_bytes([99; MASTER_KEY_LEN]));
        let wrong_tag = hex(&wrong.sign(&TranscriptParts {
            vault_id: &r.vault_id,
            key_id: r.key_id,
            nonce: &nonce,
            op_body: set.as_bytes(),
        }));
        let before = r.store.read_audit(None).unwrap().len();
        assert!(
            matches!(r.admin.execute(5, set.as_bytes(), &wrong_tag).await, AdminOutcome::Refused(ref m) if m.contains("auth failed"))
        );
        assert_eq!(r.store.meta("apikey:zai").unwrap().plan_tier, None);
        assert_eq!(r.store.read_audit(None).unwrap().len(), before);
        for (id, tier, expected) in [
            (
                "apikey:zai",
                Some("pro_200"),
                Some(serde_json::json!({"plan_tier":"pro_200"})),
            ),
            (
                "apikey:zai",
                None,
                Some(serde_json::json!({"plan_tier":null})),
            ),
            ("apikey:zai", Some("Pro"), None),
            ("missing", Some("max_5x"), None),
        ] {
            let body = body(id, tier);
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            let outcome = r.admin.execute(5, body.as_bytes(), &tag).await;
            if let Some(expected) = expected {
                assert!(matches!(outcome, AdminOutcome::Ok(value) if value == expected));
            } else {
                assert!(
                    matches!(outcome, AdminOutcome::Refused(ref message) if message == if id == "missing" { "credential not found" } else { "invalid_plan_tier/permanent" })
                );
            }
        }
        assert_eq!(r.store.read_audit(None).unwrap().len(), before + 2);
        assert_eq!(r.store.verify_audit_chain().unwrap(), None);
    }

    fn set_providers_body(credential_id: &str, provider_ids: &[&str]) -> String {
        let op = AdminOpBody::SetProviders {
            items: None,
            v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
            credential_id: credential_id.to_string(),
            mode: credentials_core::store::SetProvidersMode::Add,
            provider_ids: provider_ids.iter().map(|id| (*id).to_string()).collect(),
        };
        String::from_utf8(op.to_bytes().expect("encode op")).expect("UTF-8 JSON")
    }

    #[tokio::test]
    async fn registered_provider_admin_ops_serve_the_service_on_scoped_lists() {
        use credentials_core::store::{GrantOperation, SelectorKind};
        let r = rig(29);
        r.admin.record_bind(5, Principal::Direct);
        for op in [
            AdminOpBody::ProviderSet {
                v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
                service: "customservice".into(),
                categories: vec!["web-search".into()],
                provider_ids: Vec::new(),
                hosts: None,
                auth_header: None,
                auth_scheme: None,
                fusiform_provider_id: None,
            },
            AdminOpBody::ProviderSet {
                v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
                service: "customservice".into(),
                categories: vec!["web-search".into()],
                provider_ids: Vec::new(),
                hosts: None,
                auth_header: None,
                auth_scheme: None,
                fusiform_provider_id: None,
            },
        ] {
            let body = String::from_utf8(op.to_bytes().unwrap()).unwrap();
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            assert!(matches!(
                r.admin.execute(5, body.as_bytes(), &tag).await,
                AdminOutcome::Ok(_)
            ));
        }
        let audit = r.store.read_audit(None).unwrap();
        assert_eq!(
            audit
                .iter()
                .filter(|row| row.op == AuditOp::ProviderSet.as_str())
                .count(),
            1
        );
        r.store
            .create(
                "apikey:customservice:work",
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            )
            .unwrap();
        r.store
            .create_read_grant_audited(
                "reserved",
                "plexus",
                SelectorKind::Category,
                "web-search",
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let snapshot = r
            .store
            .list_scoped_snapshot(
                "reserved",
                "plexus",
                &credentials_core::store::DeclaredGrantSet::empty(),
            )
            .unwrap();
        let result = crate::read_surface::project_list_scoped(snapshot);
        assert_eq!(result.credentials.len(), 1);
        assert_eq!(
            result.credentials[0].provider.as_deref(),
            Some("customservice")
        );
        assert_eq!(result.credentials[0].id, "apikey:customservice:work");
        let body = String::from_utf8(
            AdminOpBody::ProviderRemove {
                v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
                service: "customservice".into(),
            }
            .to_bytes()
            .unwrap(),
        )
        .unwrap();
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        assert!(matches!(
            r.admin.execute(5, body.as_bytes(), &tag).await,
            AdminOutcome::Ok(_)
        ));
        assert!(r.store.registered_providers().unwrap().is_empty());
        assert_eq!(
            r.store.categories("apikey:customservice:work").unwrap(),
            ["web-search"]
        );
        assert_eq!(r.store.verify_audit_chain().unwrap(), None);
    }

    fn seed_provider_ids(r: &Rig, id: &str, provider_ids: &[&str]) {
        r.store
            .create(
                id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None),
            )
            .expect("seed credential");
        let ids: Vec<String> = provider_ids.iter().map(|id| (*id).to_string()).collect();
        r.store
            .set_providers_audited(
                id,
                credentials_core::store::SetProvidersMode::Set,
                &ids,
                AuditCtx::admin(AuditOp::SetProviders),
            )
            .expect("seed provider ids");
    }

    #[tokio::test]
    async fn registered_provider_service_refusals_are_typed_and_permanent() {
        let r = rig(30);
        r.admin.record_bind(5, Principal::Direct);
        let before = r.store.audit_tip().unwrap();
        for (service, expected) in [
            ("", "invalid_service_name/permanent"),
            ("has:label", "invalid_service_name/permanent"),
            ("groq", "service_in_provider_catalog/permanent"),
        ] {
            let op = AdminOpBody::ProviderSet {
                v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
                service: service.into(),
                categories: Vec::new(),
                provider_ids: Vec::new(),
                hosts: None,
                auth_header: None,
                auth_scheme: None,
                fusiform_provider_id: None,
            };
            let body = String::from_utf8(op.to_bytes().unwrap()).unwrap();
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            assert!(
                matches!(r.admin.execute(5, body.as_bytes(), &tag).await, AdminOutcome::Refused(message) if message == expected)
            );
        }
        assert!(r.store.registered_providers().unwrap().is_empty());
        assert_eq!(r.store.audit_tip().unwrap(), before);
    }

    /// `admin.set_providers` is an admin op like any other: signed with a master key
    /// other than this vault's, it is refused by the master-key MAC check (Gate 2) and
    /// neither the provider-id table nor the audit log moves. The same body signed with
    /// this vault's key then succeeds, so the refusal is the MAC's and not a malformed
    /// op's.
    #[tokio::test]
    async fn set_providers_without_a_valid_gate_2_mac_changes_neither_the_table_nor_the_audit() {
        let r = rig(21);
        r.admin.record_bind(5, Principal::Direct);
        seed_provider_ids(&r, "apikey:zai", &["aa"]);
        let audit_before = r.store.read_audit(None).expect("audit").len();
        let body = set_providers_body("apikey:zai", &["zai-coding-plan"]);

        let AdminOutcome::Challenge { nonce_hex, .. } = r.admin.challenge(5) else {
            panic!("challenge refused");
        };
        let nonce: [u8; ADMIN_NONCE_LEN] = decode_hex(&nonce_hex)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let wrong = AdminMacKey::derive(&MasterKey::from_bytes([99; MASTER_KEY_LEN]));
        let wrong_tag = hex(&wrong.sign(&TranscriptParts {
            vault_id: &r.vault_id,
            key_id: r.key_id,
            nonce: &nonce,
            op_body: body.as_bytes(),
        }));
        let out = r.admin.execute(5, body.as_bytes(), &wrong_tag).await;
        assert!(
            matches!(out, AdminOutcome::Refused(ref m) if m.contains("auth failed")),
            "a wrong-key tag must be refused at Gate 2"
        );
        // An authentication tag that is not hex at all is refused too.
        let out = r.admin.execute(5, body.as_bytes(), "not-a-tag").await;
        assert!(matches!(out, AdminOutcome::Refused(_)));
        assert_eq!(r.store.provider_ids("apikey:zai").unwrap(), ["aa"]);
        assert_eq!(r.store.read_audit(None).expect("audit").len(), audit_before);

        // The same body signed with this vault's MAC succeeds, so the refusals above
        // were about the tag.
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        let out = r.admin.execute(5, body.as_bytes(), &tag).await;
        assert!(
            matches!(out, AdminOutcome::Ok(ref v) if *v == serde_json::json!({"provider_ids": ["aa", "zai-coding-plan"]})),
            "the correctly signed op must succeed"
        );
        assert_eq!(
            r.store.read_audit(None).expect("audit").len(),
            audit_before + 1
        );
    }

    /// A provider-id refusal reaches the caller as the labelled Display, the same string
    /// the offline path prints, rather than losing its rule to a bare code/class.
    #[tokio::test]
    async fn a_provider_id_refusal_renders_its_rule_and_value() {
        let r = rig(22);
        r.admin.record_bind(5, Principal::Direct);
        seed_provider_ids(&r, "apikey:zai", &["aa"]);
        for (provider_ids, expected) in [
            (
                vec!["1a"],
                "invalid_provider_id/permanent: rule=charset value=1a",
            ),
            (
                vec!["a"],
                "invalid_provider_id/permanent: rule=length value=a",
            ),
            (
                vec!["bb", "bb"],
                "invalid_provider_id/permanent: rule=duplicate value=bb",
            ),
        ] {
            let body = set_providers_body("apikey:zai", &provider_ids);
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            let AdminOutcome::Refused(message) = r.admin.execute(5, body.as_bytes(), &tag).await
            else {
                panic!("{provider_ids:?} must be refused");
            };
            assert_eq!(message, expected, "{provider_ids:?}");
        }
        assert_eq!(r.store.provider_ids("apikey:zai").unwrap(), ["aa"]);

        // Other coded store errors keep the bare code/class rendering.
        assert!(matches!(
            store_err(StoreOpError::InvalidCategoryName),
            AdminOutcome::Refused(ref m) if m == "invalid_category_name/permanent"
        ));
    }

    include!("../../credentials-module/tests/support/gateway_vector_pin.rs");

    fn gateway_database_snapshot(r: &Rig) -> Vec<(String, Vec<Vec<rusqlite::types::Value>>)> {
        let conn = rusqlite::Connection::open(r._root.join("store.db")).unwrap();
        let names: Vec<String> = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).unwrap().query_map([], |row| row.get(0)).unwrap().map(Result::unwrap).collect();
        names
            .into_iter()
            .map(|name| {
                let quoted = name.replace('"', "\"\"");
                let mut statement = conn
                    .prepare(&format!("SELECT * FROM \"{quoted}\""))
                    .unwrap();
                let count = statement.column_count();
                let rows = statement
                    .query_map([], |row| {
                        (0..count)
                            .map(|i| row.get(i))
                            .collect::<Result<Vec<rusqlite::types::Value>, _>>()
                    })
                    .unwrap()
                    .map(Result::unwrap)
                    .collect();
                (name, rows)
            })
            .collect()
    }

    async fn gateway_authenticated_refusal(r: &Rig, op: &serde_json::Value) -> String {
        let body = serde_json::to_string(op).unwrap();
        let (tag, _) = challenge_and_sign(r, 5, &body);
        let AdminOutcome::Refused(message) = r.admin.execute(5, body.as_bytes(), &tag).await else {
            panic!("gateway operation must refuse");
        };
        message
    }

    fn gateway_vector_create_op() -> serde_json::Value {
        serde_json::json!({
            "op":"admin.gateway_create", "v":2, "id":"apikey:anthropic-gw-new",
            "record":VaultRecord::new_static(CredentialKind::ApiKey, "vector", b"vector-test-key".to_vec(), None),
            "audit_op":"put", "base_url":"http://[::1]:4000/v1",
            "auth_header":"authorization", "auth_scheme":"bearer",
            "headers":[{"name":"x-team","value":"gateway-header-value-must-not-leak"}],
            "provider_ids":["anthropic-gw-new"],
        })
    }

    #[tokio::test]
    async fn gateway_admin_refusals_keep_rule_tokens_without_header_values() {
        let r = rig(231);
        r.admin.record_bind(5, Principal::Direct);
        let mut op = gateway_vector_create_op();
        op["headers"][0]["name"] = serde_json::json!("authorization");
        let before = gateway_database_snapshot(&r);
        let message = gateway_authenticated_refusal(&r, &op).await;
        assert_eq!(
            message,
            "invalid_gateway_settings/permanent: rule=header_name"
        );
        assert!(!message.contains("gateway-header-value-must-not-leak"));
        assert!(!message.contains("vector-test-key"));
        assert_eq!(before, gateway_database_snapshot(&r));
    }

    #[tokio::test]
    async fn gateway_refusal_vectors_are_producer_generated_and_pinned() {
        use serde_json::json;
        let r = rig(232);
        r.admin.record_bind(5, Principal::Direct);
        let mut stored = gateway_vector_create_op();
        stored["id"] = json!("apikey:anthropic-gw-acme");
        stored["provider_ids"] = json!(["anthropic-gw-acme"]);
        let body = serde_json::to_string(&stored).unwrap();
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        assert!(matches!(
            r.admin.execute(5, body.as_bytes(), &tag).await,
            AdminOutcome::Ok(_)
        ));
        r.store
            .create(
                "apikey:openai",
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "vector",
                    b"ordinary-vector-test-key".to_vec(),
                    None,
                ),
            )
            .unwrap();
        init_transfer_key(
            &r.store,
            &format!("fed-computer:{}", "a".repeat(32)),
            "vector",
            ApprovalGuard::EXEMPT,
        )
        .unwrap();
        let mut cases = Vec::new();
        let creation = gateway_vector_create_op();
        let mut inputs = Vec::new();
        for (case, field, value, rule) in [
            ("credential_id", "id", json!("oauth:anthropic-gw-new"), "credential_id"),
            ("creation_kind", "record", serde_json::to_value(VaultRecord::new_static(CredentialKind::Dsn, "vector", b"vector-test-key".to_vec(), None)).unwrap(), "kind"),
            ("base_url", "base_url", json!("http://gateway.example"), "base_url"),
            ("base_url_path", "base_url", json!("https://gateway.example/v1/messages"), "base_url_path"),
            ("base_url_length", "base_url", json!(format!("https://gateway.example/{}", "x".repeat(512))), "base_url_length"),
            ("auth", "auth_scheme", json!("basic"), "auth"),
            ("header_count", "headers", json!((0..9).map(|i| json!({"name":format!("x-{i}"),"value":"gateway-header-value-must-not-leak"})).collect::<Vec<_>>()), "header_count"),
            ("header_name", "headers", json!([{"name":"authorization","value":"gateway-header-value-must-not-leak"}]), "header_name"),
            ("header_value", "headers", json!([{"name":"x-team","value":"{\"canary\":\"gateway-header-value-must-not-leak\"}"}]), "header_value"),
            ("creation_provider_id", "provider_ids", json!(["openrouter-gw-new"]), "provider_id"),
        ] {
            let mut op = creation.clone();
            op[field] = value;
            inputs.push((case, op, "invalid_gateway_settings", Some(rule), None));
        }
        inputs.extend([
            ("replacement_kind", json!({"op":"admin.store","v":1,"id":"apikey:anthropic-gw-acme","record":VaultRecord::new_static(CredentialKind::Dsn,"vector",b"replacement-vector-test-key".to_vec(),None),"audit_op":"put","mode":{"kind":"replace_unconditional"}}), "gateway_fixed", Some("kind"), None),
            ("category", json!({"op":"admin.set_category","v":2,"credential_id":"apikey:anthropic-gw-acme","mode":"set","categories":["llm-provider"]}), "gateway_fixed", Some("category"), None),
            ("fixed_provider_id", json!({"op":"admin.set_providers","v":2,"credential_id":"apikey:anthropic-gw-acme","mode":"set","provider_ids":["openai"]}), "gateway_fixed", Some("provider_id"), None),
            ("reserved_provider_id", json!({"op":"admin.set_providers","v":2,"credential_id":"apikey:openai","mode":"add","provider_ids":["anthropic-gw-new"]}), "invalid_provider_id", Some("reserved"), None),
            ("reserved_registered_default", json!({"op":"admin.provider_set","v":2,"service":"custom","categories":[],"provider_ids":["anthropic-gw-new"]}), "invalid_provider_id", Some("reserved"), None),
            ("reserved_service", json!({"op":"admin.provider_set","v":2,"service":"anthropic-gw-new","categories":[],"provider_ids":[]}), "invalid_service_name", None, None),
            ("transfer", json!({"op":"admin.transfer_send","v":2,"credential_id":"apikey:anthropic-gw-acme","to":format!("fed-computer:{}", "b".repeat(32))}), "transfer_ineligible", None, Some("gateway")),
        ]);
        for (case, op, code, rule, reason) in inputs {
            let before = gateway_database_snapshot(&r);
            let message = gateway_authenticated_refusal(&r, &op).await;
            assert!(
                message.starts_with(&format!("{code}/permanent")),
                "{case}: {message}"
            );
            if let Some(rule) = rule {
                assert!(
                    message.contains(&format!("rule={rule}")),
                    "{case}: {message}"
                );
            }
            if let Some(reason) = reason {
                assert!(
                    message.contains(&format!("reason={reason}")),
                    "{case}: {message}"
                );
            }
            for canary in ["gateway-header-value-must-not-leak", "vector-test-key"] {
                assert!(
                    !message.contains(canary),
                    "{case} leaked a header value or key"
                );
            }
            assert_eq!(
                before,
                gateway_database_snapshot(&r),
                "{case} changed durable state"
            );
            let (writer, mut reader) = tokio::sync::mpsc::channel(1);
            crate::send_route_error(
                &writer,
                crate::PROTOCOL_VERSION,
                5,
                1,
                1,
                "admin_refused",
                &message,
            )
            .await
            .unwrap();
            let frame = reader.recv().await.unwrap();
            assert_eq!(frame.header.ty, subc_protocol::FrameType::Error);
            // Request payloads are test-only. Keep the actual transport error body intact.
            cases.push(json!({"case":case,"request":op,"reply":serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()}));
        }
        assert_eq!(cases.len(), 17);
        pin_gateway_vectors(&[(
            "gateway-refusals-v1.json",
            serde_json::to_vec_pretty(&json!({"v":"ck-gateway-refusals/v1","cases":cases}))
                .unwrap(),
        )]);
    }

    #[tokio::test]
    async fn unsupported_schema_version_is_refused_after_auth() {
        let r = rig(8);
        r.admin.record_bind(5, Principal::Direct);
        let record = VaultRecord::new_static(CredentialKind::ApiKey, "test", b"sk".to_vec(), None);
        let body = serde_json::json!({
            "v": 2,
            "op": "admin.invalidate",
            "id": "apikey:v2",
            "record": record,
        })
        .to_string();
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        let out = r.admin.execute(5, body.as_bytes(), &tag).await;
        assert!(
            matches!(out, AdminOutcome::Refused(ref m) if m.contains("schema version")),
            "v=2 must be refused, not best-effort parsed"
        );
    }

    #[tokio::test]
    async fn provider_set_keeps_its_v3_rules_and_other_ops_keep_their_versions() {
        use serde_json::{json, Value};
        let r = rig(31);
        r.admin.record_bind(5, Principal::Direct);
        let base = json!({
            "v":3, "service":"custom", "categories":[], "provider_ids":[],
            "id":"id", "credential_id":"id", "record": VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
            "audit_op":"put", "mode":{"kind":"create"}, "clear_identity":false,
            "identity":{}, "payload_b64":"", "handle":"", "handle_hash":"", "principal_id":"p",
            "credential_prefix":"apikey:", "operation":"read", "principal_kind":"reserved", "selector_kind":"exact", "selector":"id",
            "request_id":"request", "final_name":"name", "name":"name", "display_name":"label",
            "force":false, "artifact_sha256":"00", "approver":"operator", "enabled":true, "charge_basis":null, "this_computer_only":false,
            "incarnation":"00000000000000000000000000000001",
            "kind":"agent_api_key", "material_b64url":"", "grant_id":"grant", "home":"self", "member":"member",
            "self_member":"member", "to":"member", "from":"member", "transfer_id":"id", "replace":false
        });
        let ops = [
            "provider_remove",
            "operator_sign",
            "store",
            "store_with_categories",
            "store_with_identity_policy",
            "set_identity",
            "invalidate",
            "logout",
            "reactivate",
            "remove",
            "mint_handle",
            "revoke_handle",
            "revoke_handle_by_hash",
            "revoke_all_handles",
            "grant_create",
            "grant_revoke",
            "grant_create_v2",
            "grant_revoke_v2",
            "enroll_approve",
            "enroll_label",
            "enroll_deny",
            "enroll_revoke",
            "enroll_reissue",
            "set_category",
            "set_providers",
            "set_plan",
            "set_charge_basis",
            "set_this_computer_only",
            "clear_condition",
            "lost_login_drop",
            "reclassify",
            "approval",
            "status",
            "federation_gate_set",
            "secret_phone_gate_set",
            "secret_multi_host_set",
            "secret_basic_auth_set",
            "secret_put",
            "secret_set_this_computer_only",
            "secret_delete",
            "secret_revoke_grant",
            "secret_home_set",
            "federation_self_set",
            "transfer_init",
            "transfer_recover",
            "transfer_send",
            "login_move",
            "login_move_cancel",
            "transfer_resume",
            "transfer_receive",
            "transfer_accept",
            "transfer_reject",
            "remote_add",
            "remote_remove",
            "remote_list",
            "member_grant",
            "member_revoke",
            "member_list",
        ];
        let tip = r.store.audit_tip().unwrap();
        for op in ops {
            let mut body = if op == "secret_revoke_grant" {
                json!({"v": 3, "grant_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV"})
            } else {
                base.clone()
            };
            body["op"] = json!(format!("admin.{op}"));
            if op == "set_charge_basis" {
                body["v"] = json!(4);
            }
            // admin.store v3 is a marked replacement; v4 is the first unknown version.
            if op == "store" {
                body["v"] = json!(4);
            } else if op == "secret_put" {
                body["v"] = json!(5);
            }
            if matches!(op, "set_category" | "set_providers") {
                body["mode"] = json!("set");
            }
            if matches!(op, "member_grant" | "member_revoke") {
                body["operation"] = json!("transfer_deliver");
                body["selector"] = json!({"kind":"none"});
            }
            let parsed: AdminOpBody = serde_json::from_value(body.clone())
                .unwrap_or_else(|error| panic!("{op}: {error}"));
            assert!(!parsed.has_valid_schema_version(), "{op}");
            let body = body.to_string();
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            let AdminOutcome::Refused(message) = r.admin.execute(5, body.as_bytes(), &tag).await
            else {
                panic!("accepted {op}")
            };
            let expected = if op == "set_charge_basis" {
                "unsupported admin op schema version/variant pairing 4 (SetChargeBasis accepts v2 and v3)"
            } else if op == "store" {
                "unsupported admin op schema version/variant pairing 4 (admin.store accepts v1 to v3; this_computer_only requires v2 or v3)"
            } else if op == "store_with_categories" {
                "unsupported admin op schema version/variant pairing 3 (credential write accepts v1 and v2; this_computer_only requires v2)"
            } else if op == "set_this_computer_only" {
                "unsupported admin op schema version/variant pairing 3 (SetThisComputerOnly accepts v1 and v2; items require v2)"
            } else if op == "secret_put" {
                "unsupported admin op schema version/variant pairing 5 (admin.secret_put accepts v2 to v4; this_computer_only requires v3 or v4)"
            } else if op == "secret_set_this_computer_only" {
                "unsupported admin op schema version/variant pairing 3 (admin.secret_set_this_computer_only accepts v1)"
            } else {
                "unsupported admin op schema version/variant pairing 3 (module accepts v1 and v2 for their declared variants; ProviderSet accepts v2 and v3)"
            };
            assert_eq!(message, expected);
        }
        let provider = json!({"op":"admin.provider_set", "v":3, "service":"custom", "categories":[], "provider_ids":[]});
        for version in [0, 1, 4, u32::MAX] {
            let mut body = provider.clone();
            body["v"] = json!(version);
            let body = body.to_string();
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            assert!(
                matches!(r.admin.execute(5, body.as_bytes(), &tag).await, AdminOutcome::Refused(message) if message.contains("ProviderSet accepts v2 and v3"))
            );
        }
        for key in [
            "hosts",
            "auth_header",
            "auth_scheme",
            "fusiform_provider_id",
        ] {
            for value in [Value::Null, json!("new-value")] {
                let mut body = provider.clone();
                body["v"] = json!(2);
                body[key] = value;
                let body = body.to_string();
                let (tag, _) = challenge_and_sign(&r, 5, &body);
                assert!(
                    matches!(r.admin.execute(5, body.as_bytes(), &tag).await, AdminOutcome::Refused(message) if message.contains("schema version/variant pairing 2"))
                );
            }
        }
        for key in [
            "hosts",
            "auth_header",
            "auth_scheme",
            "fusiform_provider_id",
        ] {
            let mut body = provider.clone();
            body[key] = json!({"malformed":true});
            let body = body.to_string();
            let (tag, _) = challenge_and_sign(&r, 5, &body);
            assert!(
                matches!(r.admin.execute(5, body.as_bytes(), &tag).await, AdminOutcome::Refused(message) if message.contains("malformed"))
            );
        }
        assert_eq!(r.store.audit_tip().unwrap(), tip);
        assert!(r.store.registered_providers().unwrap().is_empty());
        let mut provider = provider;
        provider["fusiform_provider_id"] = json!("openai");
        let body = provider.to_string();
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        assert!(matches!(
            r.admin.execute(5, body.as_bytes(), &tag).await,
            AdminOutcome::Ok(_)
        ));
        let before = r.store.registered_providers().unwrap();
        assert_eq!(before[0].fusiform_provider_id.as_deref(), Some("openai"));
        let tip = r.store.audit_tip().unwrap();
        provider["fusiform_provider_id"] = json!("unknown-provider");
        let body = provider.to_string();
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        assert!(matches!(
            r.admin.execute(5, body.as_bytes(), &tag).await,
            AdminOutcome::Refused(message) if message.contains("unknown-provider")
        ));
        assert_eq!(r.store.registered_providers().unwrap(), before);
        assert_eq!(r.store.audit_tip().unwrap(), tip);
    }

    #[tokio::test]
    async fn oversize_body_is_refused_before_mac_work() {
        let r = rig(9);
        r.admin.record_bind(5, Principal::Direct);
        let body = "x".repeat(MAX_OP_BODY_LEN + 1);
        let out = r.admin.execute(5, body.as_bytes(), "00").await;
        assert!(matches!(out, AdminOutcome::Refused(ref m) if m.contains("too large")));
    }

    /// A correctly signed op body of exactly `MAX_OP_BODY_LEN` bytes executes, and the
    /// same op one byte longer is refused for its size alone. Both bodies are real,
    /// signed store ops (JSON padded with trailing whitespace, which the parser
    /// accepts), so the only difference between the two outcomes is the length.
    #[tokio::test]
    async fn op_body_at_the_cap_executes_and_one_byte_over_is_refused() {
        let r = rig(12);
        r.admin.record_bind(5, Principal::Direct);
        let padded = |id: &str, len: usize| {
            let mut body = store_op_body(id);
            assert!(body.len() < len, "the op must fit before padding");
            body.extend(std::iter::repeat_n(' ', len - body.len()));
            body
        };

        let at_cap = padded("apikey:at-cap", MAX_OP_BODY_LEN);
        let (tag, _) = challenge_and_sign(&r, 5, &at_cap);
        let out = r.admin.execute(5, at_cap.as_bytes(), &tag).await;
        assert!(
            matches!(out, AdminOutcome::Ok(_)),
            "a body exactly at the cap must execute"
        );
        assert!(r.store.get("apikey:at-cap").is_ok());

        let over_cap = padded("apikey:over-cap", MAX_OP_BODY_LEN + 1);
        let (tag, _) = challenge_and_sign(&r, 5, &over_cap);
        let out = r.admin.execute(5, over_cap.as_bytes(), &tag).await;
        assert!(
            matches!(out, AdminOutcome::Refused(ref m) if m.contains("too large")),
            "a body one byte over the cap must be refused for its size"
        );
        assert!(r.store.get("apikey:over-cap").is_err());
    }

    #[tokio::test]
    async fn compound_invalidate_revokes_handles_atomically() {
        let r = rig(10);
        r.admin.record_bind(5, Principal::Direct);

        // Seed a credential with two live handles.
        r.store
            .create(
                "apikey:dead",
                &VaultRecord::new_static(CredentialKind::ApiKey, "t", b"k".to_vec(), None),
            )
            .unwrap();
        let h1 = mint_handle().unwrap();
        let h2 = mint_handle().unwrap();
        let ctx = AuditCtx::admin(AuditOp::MintHandle);
        r.store
            .put_handle_hash(&h1.hash, "apikey:dead", ctx)
            .unwrap();
        r.store
            .put_handle_hash(&h2.hash, "apikey:dead", ctx)
            .unwrap();

        let body = serde_json::json!({
            "v": 1,
            "op": "admin.invalidate",
            "id": "apikey:dead",
        })
        .to_string();
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        let out = r.admin.execute(5, body.as_bytes(), &tag).await;
        let AdminOutcome::Ok(v) = out else {
            panic!("invalidate refused");
        };
        assert_eq!(v["handles_revoked"], 2);
        // The credential is needs_reauth AND both handles are dead.
        assert!(matches!(
            r.store.get("apikey:dead"),
            Err(StoreOpError::NeedsReauth)
        ));
        // resolve_handle returns NotFound for a revoked handle (uniform not-found).
        assert!(matches!(
            r.store.resolve_handle(&h1.raw),
            Err(StoreOpError::NotFound)
        ));
        assert!(matches!(
            r.store.resolve_handle(&h2.raw),
            Err(StoreOpError::NotFound)
        ));
    }

    #[tokio::test]
    async fn mint_handle_returns_a_resolvable_handle() {
        let r = rig(11);
        r.admin.record_bind(5, Principal::Direct);
        r.store
            .create(
                "apikey:h",
                &VaultRecord::new_static(CredentialKind::ApiKey, "t", b"k".to_vec(), None),
            )
            .unwrap();

        let body =
            serde_json::json!({ "v": 1, "op": "admin.mint_handle", "id": "apikey:h" }).to_string();
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        let AdminOutcome::Ok(v) = r.admin.execute(5, body.as_bytes(), &tag).await else {
            panic!("mint refused");
        };
        let raw = v["handle"].as_str().expect("handle string");
        assert!(raw.starts_with("ckh_"));
        assert_eq!(r.store.resolve_handle(raw).expect("resolve"), "apikey:h");
    }

    #[tokio::test]
    async fn admin_requests_require_the_captured_principal_and_current_epoch() {
        let r = rig(201);
        r.admin.record_bind_at(5, 1, Principal::Direct, "");
        assert!(matches!(
            r.admin.challenge_as(5, 1, None),
            AdminOutcome::Refused(_)
        ));
        assert_eq!(r.admin.outstanding_nonces.load(Ordering::SeqCst), 0);
        assert!(matches!(
            r.admin.challenge_as(5, 1, Some(&Principal::Direct)),
            AdminOutcome::Challenge { .. }
        ));
        r.admin.record_bind_at(5, 2, Principal::Direct, "");
        assert!(matches!(
            r.admin.challenge_as(5, 1, Some(&Principal::Direct)),
            AdminOutcome::Refused(_)
        ));
        assert_eq!(r.admin.outstanding_nonces.load(Ordering::SeqCst), 0);
        r.admin.record_bind(5, Principal::Direct);
        let body = store_op_body("apikey:snapshot");
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        assert!(matches!(
            r.admin
                .execute_as(5, 0, Some(&Principal::Unverified), body.as_bytes(), &tag)
                .await,
            AdminOutcome::Refused(_)
        ));
        assert_eq!(r.admin.outstanding_nonces.load(Ordering::SeqCst), 1);
        assert!(matches!(
            r.admin.execute(5, body.as_bytes(), &tag).await,
            AdminOutcome::Ok(_)
        ));
        r.admin.record_bind_at(5, 3, Principal::Unverified, "");
        assert!(matches!(
            r.admin.challenge_as(5, 3, Some(&Principal::Direct)),
            AdminOutcome::Refused(_)
        ));
        assert_eq!(r.admin.outstanding_nonces.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn non_ascii_auth_tags_refuse_without_consuming_the_nonce() {
        let r = rig(202);
        r.admin.record_bind(5, Principal::Direct);
        let body = store_op_body("apikey:ascii-tag");
        let (tag, _) = challenge_and_sign(&r, 5, &body);
        for malformed in ["aéb", "é", "💡", "gg", "a"] {
            assert!(
                matches!(r.admin.execute(5, body.as_bytes(), malformed).await, AdminOutcome::Refused(ref reason) if reason == "malformed auth tag")
            );
        }
        assert!(matches!(
            r.admin.execute(5, body.as_bytes(), &tag).await,
            AdminOutcome::Ok(_)
        ));
    }

    #[test]
    fn expired_challenges_release_capacity_without_evicting_live_nonces() {
        let r = rig(203);
        for channel in 0..MAX_OUTSTANDING_NONCES as u16 {
            r.admin.record_bind(channel, Principal::Direct);
            assert!(matches!(
                r.admin.challenge(channel),
                AdminOutcome::Challenge { .. }
            ));
        }
        let overflow = MAX_OUTSTANDING_NONCES as u16;
        r.admin.record_bind(overflow, Principal::Direct);
        assert!(matches!(
            r.admin.challenge(overflow),
            AdminOutcome::Refused(_)
        ));
        r.admin.backdate_nonce_for_test(0, NONCE_TTL * 2);
        assert!(matches!(
            r.admin.challenge(overflow),
            AdminOutcome::Challenge { .. }
        ));
        assert_eq!(
            r.admin.outstanding_nonces.load(Ordering::SeqCst),
            MAX_OUTSTANDING_NONCES as u64
        );
        let binds = r.admin.binds.lock();
        assert!(binds[&0].nonce.is_none());
        assert!(binds[&1].nonce.is_some());
    }

    #[tokio::test]
    async fn challenge_capacity_is_bounded_and_never_evicts() {
        let r = rig(12);
        // Fill the global nonce table from distinct binds.
        for ch in 0..MAX_OUTSTANDING_NONCES as u16 {
            r.admin.record_bind(ch, Principal::Direct);
            assert!(matches!(
                r.admin.challenge(ch),
                AdminOutcome::Challenge { .. }
            ));
        }
        // The next NEW bind's challenge is refused (no eviction of live nonces).
        let overflow_ch = MAX_OUTSTANDING_NONCES as u16;
        r.admin.record_bind(overflow_ch, Principal::Direct);
        assert!(matches!(
            r.admin.challenge(overflow_ch),
            AdminOutcome::Refused(ref m) if m.contains("capacity")
        ));
        // But an EXISTING bind reissuing its own challenge still works (replace, not add).
        assert!(matches!(
            r.admin.challenge(0),
            AdminOutcome::Challenge { .. }
        ));
        // And dropping a bind frees capacity for the newcomer.
        r.admin.drop_bind(0);
        assert!(matches!(
            r.admin.challenge(overflow_ch),
            AdminOutcome::Challenge { .. }
        ));
    }
}
