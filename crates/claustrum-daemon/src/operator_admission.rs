//! Admission shared by the desktop's operator and login methods.
//!
//! Call `AdminSurface::capture_operator_bind(channel: u16, epoch: u32) -> Option<OperatorBind>`
//! when accepting the frame, before starting its task. Call
//! `OperatorBind::admits(channel, epoch, params, is_live)` on that same token before
//! decoding typed params. The caller supplies the live route-epoch check.
//! A login commit that already holds the id lock uses
//! `admin_surface::apply_unlocked`;
//! the function validates and applies one op without acquiring another lock.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use credentials_core::admin_ops::AdminOpBody;
use credentials_core::shared_copy::SharedCopy;
use credentials_core::store::secret_program_places::AdminSecretProgramOp;
use credentials_core::store::StoreOpError;
use serde_json::{json, Value};
use subc_protocol::{
    session::{OperatorConfirmKind, OperatorConfirmRequest},
    EnvelopeHeader, Principal,
};

use crate::admin_surface::{
    encoded_refusal, validate_op, AdminAdmission, AdminApplyError, AdminDispatch,
    AdminPreparationFailure, AdminSurface, ProgramPlaceRoute, ProgramPlaceRouteError,
    MAX_OP_BODY_LEN,
};
use crate::desktop_confirm::{require_confirmation, AdminConfirmRefusal};
use crate::read_surface::confirmed_account_token::Pending;

pub(crate) const DESKTOP_APP: &str = "alfonso-desktop";
pub type RouteEpochMap = Mutex<HashMap<u16, u32>>;

/// Keep close or rebind from interleaving between the live check and `action`.
/// Use only for synchronous hand-offs, never for the work being handed off.
pub(crate) fn while_live<T>(
    epochs: &RouteEpochMap,
    channel: u16,
    epoch: u32,
    action: impl FnOnce() -> T,
) -> Option<T> {
    let _guard = live_epoch(epochs, channel, epoch)?;
    Some(action())
}

/// Hold only over a synchronous hand-off or an already-started write transaction.
pub(crate) fn live_epoch(
    epochs: &RouteEpochMap,
    channel: u16,
    epoch: u32,
) -> Option<std::sync::MutexGuard<'_, HashMap<u16, u32>>> {
    let epochs = epochs.lock().unwrap_or_else(|p| p.into_inner());
    (epochs.get(&channel) == Some(&epoch)).then_some(epochs)
}

/// Authority captured from the daemon-stamped bind, never from request params.
pub struct OperatorBind {
    channel: u16,
    epoch: u32,
}

impl OperatorBind {
    pub(crate) fn capture(
        channel: u16,
        epoch: u32,
        principal: &Principal,
        operator_app: Option<&str>,
        scope_present: bool,
        federated_scope: bool,
    ) -> Option<Self> {
        (operator_app == Some(DESKTOP_APP)
            && matches!(principal, Principal::Direct)
            && !crate::federation::ingress::is_callosum(principal)
            && !scope_present
            && !federated_scope)
            .then_some(Self { channel, epoch })
    }

    pub fn admits(
        &self,
        channel: u16,
        epoch: u32,
        params: &Value,
        is_live: impl FnOnce(u16, u32) -> bool,
    ) -> bool {
        channel == self.channel
            && epoch == self.epoch
            && params.get("enrollment_token").is_none()
            && is_live(self.channel, self.epoch)
    }

    pub fn actor(&self) -> &'static str {
        "operator_app:alfonso-desktop"
    }

    pub(crate) fn operation_question(&self, summary: String) -> OperatorConfirmRequest {
        let mut request = OperatorConfirmRequest::new(summary, self.channel, self.epoch)
            .with_kind(Some(OperatorConfirmKind::Operation));
        request.operation = Some(crate::OP_OPERATOR_OP.into());
        request
    }

    pub(crate) fn while_live<T>(
        &self,
        epochs: &RouteEpochMap,
        action: impl FnOnce() -> T,
    ) -> Option<T> {
        while_live(epochs, self.channel, self.epoch, action)
    }
}

pub(crate) fn admitted_bind<'a>(
    bind: Option<&'a OperatorBind>,
    epochs: &RouteEpochMap,
    header: EnvelopeHeader,
    params: &Value,
) -> Option<&'a OperatorBind> {
    bind.filter(|bind| {
        bind.admits(header.channel, header.epoch, params, |channel, epoch| {
            while_live(epochs, channel, epoch, || ()).is_some()
        })
    })
}

/// Check the captured bind before interpreting params as an op. `None` means
/// the caller was not admitted or the epoch was retired before hand-off.
pub(crate) async fn execute_operator_op(
    admin: &AdminSurface,
    bind: Option<&OperatorBind>,
    epochs: &Arc<RouteEpochMap>,
    header: EnvelopeHeader,
    params: Value,
    pending: Option<Pending>,
) -> Option<Value> {
    let bind = admitted_bind(bind, epochs, header, &params)?;
    if is_program_place_op(&params) {
        let op = decode_bounded(params).filter(AdminSecretProgramOp::is_v1);
        let Some(op) = op else {
            return Some(refusal("invalid_params", "permanent"));
        };
        let result = admin
            .execute_secret_program(ProgramPlaceRoute::Desktop(bind, epochs), op, None)
            .await;
        bind.while_live(epochs, || ())?;
        return Some(match result {
            Ok(value) => value,
            Err(ProgramPlaceRouteError::Place(error)) => error.body(),
            Err(ProgramPlaceRouteError::Confirmation(error)) => confirmation_refusal(&error, false),
        });
    }
    let op = match decode_op(params) {
        Some(op) => op,
        None => return Some(refusal("invalid_params", "permanent")),
    };
    if !allowed_op(&op) {
        return Some(refusal("operator_op_not_allowed", "permanent"));
    }
    if matches!(op, AdminOpBody::SecretEdit(_)) {
        if let Err(error) = validate_op(&op) {
            return Some(apply_refusal(&error));
        }
        let AdminOpBody::SecretEdit(edit) = op else {
            unreachable!()
        };
        return admin
            .edit_secret_from_desktop(edit, bind.actor(), header, epochs, pending)
            .await;
    }
    if op.validate_sync_items().is_err() {
        return Some(refusal("invalid_params", "permanent"));
    }
    if let AdminOpBody::Remove { id, items, .. } = &op {
        if let Err(error) = validate_op(&op) {
            return Some(apply_refusal(&error));
        }
        if let Err(error) = admin.preflight_operator_remove(id, items.clone()).await {
            return Some(store_refusal(&error));
        }
        bind.while_live(epochs, || ())?;
        let operation = op.op_name();
        let mut request = OperatorConfirmRequest::new(
            remove_summary_for_scope(id, items.is_some()),
            header.channel,
            header.epoch,
        )
        .with_kind(Some(OperatorConfirmKind::Operation));
        request.operation = Some(operation.into());
        if let Err(reply) =
            require_confirmation(admin.desktop_confirmation(), request, operation).await
        {
            return Some(reply);
        }
    }
    if matches!(
        op,
        AdminOpBody::SetChargeBasis { .. }
            | AdminOpBody::SetThisComputerOnly { .. }
            | AdminOpBody::SecretSetThisComputerOnly { .. }
            | AdminOpBody::SetCategory { .. }
            | AdminOpBody::LoginMove { .. }
            | AdminOpBody::LoginMoveCancel { .. }
    ) {
        if let Err(error) = validate_op(&op) {
            return Some(apply_refusal(&error));
        }
        let charge_basis = matches!(op, AdminOpBody::SetChargeBasis { .. });
        let (op, approval) = match admin.prepare_admin(op, header.channel, header.epoch).await {
            Ok(value) => value,
            Err(AdminPreparationFailure::Store(error)) => return Some(store_refusal(&error)),
            Err(AdminPreparationFailure::LoginMove(error)) => {
                return Some(crate::admin_surface::login_move::operator_refusal(&error))
            }
            Err(AdminPreparationFailure::Confirmation(error)) => {
                bind.while_live(epochs, || ())?;
                return Some(confirmation_refusal(&error, charge_basis));
            }
        };
        return dispatch_admitted(
            admin,
            bind,
            op,
            AdminAdmission::OperatorConfirmed(approval, bind, epochs),
        )
        .await;
    }
    dispatch_exempt(admin, bind, epochs, op).await
}

/// Dispatch an already-admitted desktop operation on the captured route epoch.
pub(crate) async fn dispatch_exempt(
    admin: &AdminSurface,
    bind: &OperatorBind,
    epochs: &RouteEpochMap,
    op: AdminOpBody,
) -> Option<Value> {
    dispatch_admitted(
        admin,
        bind,
        op,
        AdminAdmission::Exempt(Some((bind, epochs))),
    )
    .await
}

async fn dispatch_admitted(
    admin: &AdminSurface,
    bind: &OperatorBind,
    op: AdminOpBody,
    admission: AdminAdmission<'_>,
) -> Option<Value> {
    match admin.dispatch(op, bind.actor(), admission).await {
        AdminDispatch::Local(Ok(result)) => Some(result),
        AdminDispatch::Local(Err(error)) => Some(apply_refusal(&error)),
        AdminDispatch::LoginMove(Ok(report)) => Some(report),
        AdminDispatch::LoginMove(Err(error)) => {
            Some(crate::admin_surface::login_move::operator_refusal(&error))
        }
        AdminDispatch::BindChanged => None,
        AdminDispatch::Daemon(_) => Some(refusal("operator_op_not_allowed", "permanent")),
    }
}

pub(crate) fn apply_refusal(error: &AdminApplyError) -> Value {
    match error {
        AdminApplyError::UnsupportedSchemaVersion { .. } => {
            refusal("op_version_unsupported", "permanent")
        }
        AdminApplyError::ShownRevokeUnavailable => refusal("callosum_unavailable", "transient"),
        AdminApplyError::Store(error) => store_refusal(error),
    }
}

#[cfg(test)]
#[test]
fn secret_edit_refusal_samples() {
    use crate::desktop_confirm::DesktopConfirmRefusal as Confirm;
    use credentials_core::agent_secret::{SecretError as Phone, UnusableKeyReason as BadKey};
    use credentials_core::test_support::secret_page::record_secret_edit_sample;
    use StoreOpError as E;

    let waiting = E::SyncReplacementPending {
        computer: "fed-computer:22222222222222222222222222222222".into(),
        name: Some("Travel vault".into()),
    };
    let cases = [
        ("invalid_edit", refusal("invalid_params", "permanent")),
        (
            "cannot_show_every_added_rule",
            crate::admin_surface::secret_edit_admin::question_too_long(),
        ),
        ("last_website", refusal("last_website", "permanent")),
        ("unknown_or_corrupt_row", store_refusal(&E::NotFound)),
        (
            "unsupported_op_version",
            refusal("op_version_unsupported", "permanent"),
        ),
        ("waiting_edit", store_refusal(&waiting)),
        (
            "waiting_admin_set_this_computer_only",
            store_refusal(&waiting),
        ),
        (
            "waiting_manage_set_this_computer_only",
            store_refusal(&waiting),
        ),
        (
            "missing_reviewed_items",
            store_refusal(&E::SyncChangeOutdated),
        ),
        ("unreadable_sync_item", store_refusal(&E::SyncUpdateNeeded)),
        (
            "conflicting_live_values",
            store_refusal(&E::SyncConflictUnresolved { count: 1 }),
        ),
        (
            "home_elsewhere",
            store_refusal(&E::SecretHomeElsewhere {
                home_member: "fed-computer:33333333333333333333333333333333".into(),
            }),
        ),
        (
            "home_setup_incomplete",
            store_refusal(&E::SecretRemoteSetupIncomplete {
                remedy_member: None,
            }),
        ),
        ("multi_host_off", store_refusal(&E::SecretMultiHostDisabled)),
        (
            "basic_sign_in_off",
            store_refusal(&E::SecretBasicAuthDisabled),
        ),
        (
            "port_or_address_unsupported",
            store_refusal(&E::SecretPortUnsupported),
        ),
        (
            "key_too_short",
            store_refusal(&E::SecretKeyUnusable(BadKey::TooShort)),
        ),
        (
            "key_is_placeholder",
            store_refusal(&E::SecretKeyUnusable(BadKey::PlaceholderText)),
        ),
        (
            "unsendable_key",
            store_refusal(&E::SecretKeyUnusable(BadKey::UnsendableCharacter)),
        ),
        ("stale_admission", store_refusal(&E::ApprovalStale)),
        (
            "store_failure",
            store_refusal(&E::Store("synthetic store failure".into())),
        ),
        ("phone_not_paired", Phone::PhoneNotRegistered.body()),
        (
            "pairing_lookup_unavailable",
            Phone::PairingUnavailable.body(),
        ),
        ("phone_not_production", Phone::PhoneNotAttested.body()),
        ("deposit_id_in_use", Phone::DepositConflict.body()),
        (
            "declined",
            Confirm::Declined {
                reason: "person".into(),
                retry_after_ms: None,
                wrong_password: false,
            }
            .body(),
        ),
        (
            "confirmation_unavailable",
            Confirm::Unavailable("timeout".into()).body(),
        ),
        ("route_lost", Value::Null),
    ];
    let result: std::collections::BTreeMap<_, _> = cases.into_iter().collect();
    record_secret_edit_sample("refusals.json", json!(result));
}

/// The person declined, or could not be asked about, a change that needs confirmation.
/// The charge basis wording predates the other operations and is kept as published.
fn confirmation_refusal(error: &AdminConfirmRefusal, charge_basis: bool) -> Value {
    let (code, class) = match error {
        AdminConfirmRefusal::Declined(_) => ("approval_declined", "permanent"),
        AdminConfirmRefusal::Unavailable(_) => ("approval_unavailable", "transient"),
    };
    if charge_basis {
        return refusal(code, class);
    }
    let message = match error {
        AdminConfirmRefusal::Declined(_) => "The operator declined this change.",
        AdminConfirmRefusal::Unavailable(_) => "The vault could not confirm this change.",
    };
    json!({"error": {"code": code, "class": class, "message": message}})
}

#[cfg(test)]
fn remove_summary(id: &str) -> String {
    remove_summary_for_scope(id, false)
}

fn remove_summary_for_scope(id: &str, synced: bool) -> String {
    let scope = if synced {
        " from all your computers"
    } else {
        ""
    };
    let summary = format!("Delete the sign-in {id}{scope}. This can't be undone.");
    // Keep an unsafe label out of the system prompt rather than changing the id it shows.
    let summary = if !id.is_empty() && id.trim() == id && valid_remove_summary(&summary) {
        summary
    } else {
        format!("Delete a stored sign-in{scope}. This can't be undone.")
    };
    debug_assert!(valid_remove_summary(&summary));
    summary
}

pub(crate) fn valid_remove_summary(summary: &str) -> bool {
    (1..=200).contains(&summary.chars().count())
        && !summary.chars().any(|c| {
            c.is_control()
                || matches!(c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180b}'..='\u{180f}' |
                    '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' |
                    '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{e0000}'..='\u{e0fff}')
        })
}

#[cfg(test)]
#[track_caller]
pub(crate) fn assert_portable_summary(summary: &str) {
    assert!(
        valid_remove_summary(summary),
        "not a display-safe line: {summary:?}"
    );
    let lower = summary.to_ascii_lowercase();
    for phrase in ["this computer", "this vault", "this mac", "on this card"] {
        assert!(
            !lower.contains(phrase),
            "location-dependent wording ({phrase}): {summary:?}"
        );
    }
    assert!(
        !lower
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|word| word == "here"),
        "location-dependent wording (here): {summary:?}"
    );
}

pub(crate) fn decode_op(params: Value) -> Option<AdminOpBody> {
    decode_bounded(params)
}

pub(crate) fn is_program_place_op(params: &Value) -> bool {
    params["op"]
        .as_str()
        .is_some_and(AdminSecretProgramOp::recognizes)
}

pub(crate) fn decode_bounded<T: serde::de::DeserializeOwned>(params: Value) -> Option<T> {
    // The route envelope has decoded params as JSON, but not as an operation.
    // Limit the body before interpreting any of its fields as typed data.
    if serde_json::to_vec(&params).ok()?.len() > MAX_OP_BODY_LEN {
        return None;
    }
    serde_json::from_value(params).ok()
}

fn allowed_op(op: &AdminOpBody) -> bool {
    use credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2;
    // Only v2 of the key setter is offered: v1 cannot keep a synced key here, and a
    // later version must be reviewed for this route before it is admitted.
    if let AdminOpBody::SetThisComputerOnly { v, .. } = op {
        return *v == ADMIN_OP_SCHEMA_V2;
    }
    // The admin CLI revokes exact/category grants with V2. The legacy prefix-grant
    // revoke is not an allowed desktop operation.
    matches!(
        op,
        AdminOpBody::Status { .. }
            | AdminOpBody::Remove { .. }
            | AdminOpBody::Logout { .. }
            | AdminOpBody::Reactivate { .. }
            | AdminOpBody::SetPlan { .. }
            | AdminOpBody::SetChargeBasis { .. }
            | AdminOpBody::SetProviders { .. }
            | AdminOpBody::SetCategory { .. }
            | AdminOpBody::ClearCondition { .. }
            | AdminOpBody::LostLoginDrop { .. }
            | AdminOpBody::GrantRevokeV2 { .. }
            | AdminOpBody::EnrollDeny { .. }
            | AdminOpBody::EnrollRevoke { .. }
            | AdminOpBody::SecretPut(_)
            | AdminOpBody::SecretEdit(_)
            | AdminOpBody::SecretSetThisComputerOnly { .. }
            | AdminOpBody::SecretRevokeGrant { .. }
            | AdminOpBody::LoginMove { .. }
            | AdminOpBody::LoginMoveCancel { .. }
    )
}

pub(crate) fn store_refusal(error: &StoreOpError) -> Value {
    use StoreOpError as E;

    if let E::ReplacementLoginBlocked(block) = error {
        return replacement_login_refusal(*block);
    }
    if let E::SecretKeyUnusable(reason) = error {
        return credentials_core::agent_secret::SecretError::UnusableKey(*reason).body();
    }
    if let E::CredentialIdIsRemote(Some(copy)) = error {
        return shared_copy_refusal(copy);
    }
    if let E::ThisComputerOnlyElsewhere { computer } = error {
        return json!({"error": {
            "code": "this_computer_only_not_applicable",
            "class": "permanent",
            "message": credentials_core::store::mark_there(computer),
        }});
    }
    if let E::SyncReplacementPending { computer, name } = error {
        let mut reply = refusal("sync_replacement_pending", "transient");
        let mut waiting_for = json!({"computer": computer});
        if let Some(name) = name {
            waiting_for["name"] = json!(name);
        }
        reply["error"]["computer"] = waiting_for;
        return reply;
    }
    if let Some((code, class)) = error.wire_code().zip(error.wire_class()) {
        return refusal(code, class);
    }
    let (code, class) = match error {
        E::Encode(message) if message == credentials_core::admin_ops::INVALID_CHARGE_ALLOWANCE => {
            let (_, detail) = encoded_refusal(message).expect("typed allowance refusal");
            return json!({"error": {"code": "invalid_params", "class": "permanent", "message": detail.trim()}});
        }
        E::Encode(message) => match encoded_refusal(message) {
            Some((code, _)) => (code, "permanent"),
            None => ("store_error", "transient"),
        },
        E::Store(_) | E::DatabaseDamaged(_) | E::CorruptVault(_) => ("store_error", "transient"),
        E::NotFound => ("not_found", "permanent"),
        E::GrantRevocationsPending => ("grant_revocations_pending", "transient"),
        E::SyncChangeStale
        | E::SyncChangeOutdated
        | E::SyncUpdateNeeded
        | E::SyncConflictUnresolved { .. }
        | E::SyncReplacementPending { .. }
        | E::ThisComputerOnlySynced
        | E::ThisComputerOnlyBusy
        | E::ThisComputerOnlyNotApplicable
        | E::ThisComputerOnlyElsewhere { .. } => {
            unreachable!("typed sync refusal")
        }
        E::AlreadyExists => ("exists", "permanent"),
        E::ConnectRefBound => ("connect_ref_bound", "permanent"),
        E::McpIdInUse | E::OwnClientIdInUse => ("id_in_use", "permanent"),
        E::OwnClientClientMismatch => ("client_mismatch", "permanent"),
        E::AccountChanged(_) => ("account_changed", "permanent"),
        E::OwnClientScopeNotGranted(_) | E::McpScopeNotGranted(_) => {
            ("scope_not_granted", "permanent")
        }
        E::OwnClientRefreshTokenMissing => ("refresh_token_missing", "permanent"),
        E::OwnClientIdentityMissing => ("identity_missing", "permanent"),
        E::CasMismatch => ("conflict", "transient"),
        E::Fenced { .. } => ("fenced", "transient"),
        E::Quarantined | E::Decrypt(_) | E::Corrupt(_) => ("corrupt", "permanent"),
        E::NeedsReauth => ("needs_reauth", "auth_required"),
        E::ConditionNotAdmitted => ("condition_not_admitted", "permanent"),
        E::ConditionStatusRefused => ("condition_status_refused", "permanent"),
        E::ConditionLinkRefused => ("condition_link_refused", "permanent"),
        E::InvalidDepositGrant => ("invalid_deposit_grant", "permanent"),
        E::DepositCookieNotPermitted => ("deposit_cookie_not_permitted", "permanent"),
        E::AccountIdentityMismatch { .. } => ("account_identity_mismatch", "permanent"),
        E::SuppliedIdentityContradictsClaim { .. } => {
            ("supplied_identity_contradicts_claim", "permanent")
        }
        E::ShortTermBedrockKey { .. } => ("short_term_bedrock_key", "permanent"),
        E::SecretHomeElsewhere { .. } => ("secret_home_elsewhere", "permanent"),
        E::SecretRemoteSetupIncomplete { .. } => ("secret_remote_setup_incomplete", "permanent"),
        E::SecretHomeNotEmpty { .. } => ("secret_home_not_empty", "permanent"),
        // These variants all define a wire code and class and normally return above.
        // Refuse safely if that mapping is missing; listing the variants here makes
        // a new variant require an explicit mapping decision.
        E::ModuleSecret(_)
        | E::ReplacementLoginBlocked(_)
        | E::ApprovalStale
        | E::ApprovalRequiresVault
        | E::InvalidAgentSsh
        | E::GrantIdAmbiguous
        | E::SigningKeyNotFound
        | E::NotSigningKey
        | E::ConditionHomeOwned
        | E::KindMismatch { .. }
        | E::TokenKeyWriteReserved
        | E::InvalidCredentialId
        | E::InvalidCategoryName
        | E::InvalidServiceName { .. }
        | E::ServiceInProviderCatalog { .. }
        | E::InvalidPlanTier
        | E::ChargeBasisOverrideNotAllowed
        | E::InvalidDisplayName
        | E::InvalidProviderId { .. }
        | E::InvalidGatewaySettings { .. }
        | E::GatewayFixed { .. }
        | E::InvalidPrincipal
        | E::DeclaredGrant { .. }
        | E::SettingsGrant { .. }
        | E::EnrollmentNameHasGrants { .. }
        | E::CredentialIdIsRemote(_)
        | E::CredentialIdIsLocal
        | E::InvalidMemberId
        | E::MemberGrantSharingSwitch { .. }
        | E::RemoteRecordHomeWatch { .. }
        | E::TransferKeyReserved
        | E::FleetKeyReserved
        | E::BusKeyReserved
        | E::HubAudienceReserved
        | E::BackupAudienceReserved
        | E::ComputerLinkAudienceReserved
        | E::TransferKeyProtected
        | E::PolicyRootProtected
        | E::GitHubAppCompanionProtected
        | E::RelayOwnKeyProtected(_)
        | E::PolicyRootAbsent
        | E::SecretSetupIncomplete
        | E::SecretMultiHostDisabled
        | E::SecretPortUnsupported
        | E::SecretBasicAuthDisabled
        | E::SecretLocalProgramsDisabled
        | E::SecretKeyUnusable(_)
        | E::SecretNameExists
        | E::RowChanged
        | E::ManageHomeElsewhere { .. }
        | E::CredentialMoving
        | E::LoginMove(_) => ("store_error", "transient"),
    };
    refusal(code, class)
}

pub(crate) fn replacement_login_refusal(
    block: credentials_core::store::ReplacementLoginBlock,
) -> Value {
    json!({"error": {
        "code": "needs_reauth",
        "class": "auth_required",
        "message": block.message(),
    }})
}

/// The refusal to save something under the id of a login that lives on another computer.
pub(crate) fn shared_copy_refusal(copy: &SharedCopy) -> Value {
    json!({"error": {
        "code": "credential_id_is_remote",
        "class": "permanent",
        "message": copy.refusal(),
        "detail": shared_copy_detail(copy),
    }})
}

/// Which computer holds the login: its member id, and its name if this vault knows it.
pub(crate) fn shared_copy_detail(copy: &SharedCopy) -> Value {
    let mut detail = json!({"home_computer": copy.home_member});
    if let Some(name) = &copy.computer {
        detail["home_computer_name"] = json!(name);
    }
    detail
}

pub(crate) fn refusal(code: &str, class: &str) -> Value {
    let message = match code {
        "operator_op_not_allowed" => "This operation is not available from the desktop app.",
        "op_version_unsupported" => "This vault does not support that operation version.",
        "invalid_params" => "The operation parameters are invalid.",
        "not_found" => "The requested item was not found.",
        "exists" => "The requested item already exists.",
        "connect_ref_bound" => "This connection already has a key.",
        "conflict" => "The item changed before the operation could complete.",
        "sync_update_needed" => credentials_core::agent_secret::SYNC_UPDATE_NEEDED_MESSAGE,
        "sync_conflict_unresolved" => {
            "Resolve the different synced values before making this change."
        }
        "sync_replacement_pending" => {
            "This secret is waiting for its replacement from another computer."
        }
        "statement_outdated" => credentials_core::agent_secret::STATEMENT_OUTDATED_MESSAGE,
        "fenced" => "Another process took over the vault.",
        "corrupt" => "The vault could not read the credential.",
        "needs_reauth" => "Sign in again to use this credential.",
        "credential_moving" => "This sign-in is on its way to another computer.",
        "store_error" => "The vault could not complete the operation.",
        "invalid_plan_tier" => "The plan tier is invalid.",
        "charge_basis_override_not_allowed" => {
            "Only saved API keys and gateways can have a charge basis override."
        }
        "approval_declined" => "The operator declined this charge basis change.",
        "approval_unavailable" => "The vault could not confirm this charge basis change.",
        "invalid_provider_id" => "A provider ID is invalid.",
        "declared_grant" => "This grant is managed by its module.",
        "member_grant_sharing_switch" => "This grant is managed by the sharing switch.",
        "policy_root_protected" => "The policy root cannot be changed by this operation.",
        "github_app_companion_protected" => {
            "The GitHub App companion cannot be changed by this operation."
        }
        "gateway_fixed" => "This gateway setting cannot be changed after creation.",
        "invalid_category_name" => "The category name is invalid.",
        "invalid_principal" => "The grant principal is invalid.",
        "transfer_key_reserved" | "transfer_key_protected" => {
            "This operation is not permitted on the transfer key."
        }
        "condition_home_owned" | "remote_record_home_watch" => {
            "This item is managed by its home vault."
        }
        "credential_id_is_remote" => "This credential belongs to another vault.",
        "row_changed" => "The item changed since it was shown. Refresh and try again.",
        "manage_home_elsewhere" => "Make this change on the computer that holds the sign-in.",
        _ => "The vault refused the operation.",
    };
    json!({"error": {"code": code, "class": class, "message": message}})
}

#[cfg(test)]
mod tests {
    use super::*;
    use credentials_core::gateway::{GatewayFixedRule, GatewaySettingsRule};
    use credentials_core::provider_ids::ProviderIdRule;
    use credentials_core::record::CredentialKind;
    use credentials_core::store::module_secrets::ModuleSecretError as M;
    use credentials_core::EnvelopeError;

    #[test]
    fn operator_reports_the_replacement_computer_with_an_optional_display_name() {
        let computer = "fed-computer:00000000000000000000000000000001";
        for (name, expected) in [
            (None, json!({"computer": computer})),
            (
                Some("Test laptop"),
                json!({"computer": computer, "name": "Test laptop"}),
            ),
        ] {
            let result = store_refusal(&StoreOpError::SyncReplacementPending {
                computer: computer.into(),
                name: name.map(str::to_owned),
            });
            assert_eq!(result["error"]["code"], "sync_replacement_pending");
            assert_eq!(result["error"]["class"], "transient");
            assert_eq!(result["error"]["computer"], expected);
        }
    }

    #[test]
    fn operator_remove_summary_keeps_visible_unicode_within_the_daemon_limit() {
        let expected = "Delete a stored sign-in. This can't be undone.";
        assert_eq!(remove_summary(&"é".repeat(158)).chars().count(), 200);
        assert_eq!(remove_summary(&"é".repeat(159)), expected);
        for unsafe_id in [
            "key\nx",
            "key\u{2028}x",
            "key\u{0000}x",
            "key\u{202e}x",
            "key\u{200b}x",
            " key",
            "key ",
        ] {
            assert_eq!(remove_summary(unsafe_id), expected);
        }
    }

    #[test]
    fn operator_remove_summaries_do_not_depend_on_where_they_are_read() {
        for synced in [false, true] {
            for id in ["apikey:work", ""] {
                assert_portable_summary(&remove_summary_for_scope(id, synced));
            }
        }
    }

    #[test]
    fn operator_op_store_error_mapping_is_typed_and_drops_diagnostics() {
        use StoreOpError as E;
        const P: &str = "permanent";
        const T: &str = "transient";
        const GENERIC: &str = "The vault refused the operation.";
        const STORE: &str = "The vault could not complete the operation.";
        const NOT_FOUND: &str = "The requested item was not found.";
        const INVALID: &str = "The operation parameters are invalid.";
        const CORRUPT: &str = "The vault could not read the credential.";
        const DECLARED: &str = "This grant is managed by its module.";
        const HOME: &str = "This item is managed by its home vault.";
        const TRANSFER: &str = "This operation is not permitted on the transfer key.";
        let detail = || "fixture-diagnostic".to_owned();
        let cases = [
            (
                E::ModuleSecret(M::Protected),
                "module_secret_protected",
                P,
                GENERIC,
            ),
            (
                E::ModuleSecret(M::VersionConflict),
                "module_secret_version_conflict",
                P,
                GENERIC,
            ),
            (E::ModuleSecret(M::Limit), "module_secret_limit", P, GENERIC),
            (
                E::ModuleSecret(M::InvalidParams),
                "invalid_params",
                P,
                INVALID,
            ),
            (E::ModuleSecret(M::NotFound), "not_found", P, NOT_FOUND),
            (E::ModuleSecret(M::Corrupt), "corrupt", P, CORRUPT),
            (E::ModuleSecret(M::VaultLocked), "vault_locked", T, GENERIC),
            (E::ModuleSecret(M::Store), "store_error", T, STORE),
            (E::InvalidAgentSsh, "invalid_params", P, INVALID),
            (E::GrantIdAmbiguous, "invalid_params", P, INVALID),
            (E::NotFound, "not_found", P, NOT_FOUND),
            (E::SigningKeyNotFound, "signing_key_not_found", P, GENERIC),
            (E::NotSigningKey, "not_signing_key", P, GENERIC),
            (
                E::ConditionNotAdmitted,
                "condition_not_admitted",
                P,
                GENERIC,
            ),
            (
                E::ConditionStatusRefused,
                "condition_status_refused",
                P,
                GENERIC,
            ),
            (
                E::ConditionLinkRefused,
                "condition_link_refused",
                P,
                GENERIC,
            ),
            (E::ConditionHomeOwned, "condition_home_owned", P, HOME),
            (
                E::AlreadyExists,
                "exists",
                P,
                "The requested item already exists.",
            ),
            (
                E::CasMismatch,
                "conflict",
                T,
                "The item changed before the operation could complete.",
            ),
            (
                E::KindMismatch {
                    credential_id: detail(),
                    stored_kind: CredentialKind::ApiKey,
                },
                "kind_mismatch",
                P,
                GENERIC,
            ),
            (E::InvalidCredentialId, "invalid_credential_id", P, GENERIC),
            (
                E::InvalidCategoryName,
                "invalid_category_name",
                P,
                "The category name is invalid.",
            ),
            (
                E::InvalidServiceName { service: detail() },
                "invalid_service_name",
                P,
                GENERIC,
            ),
            (
                E::ServiceInProviderCatalog { service: detail() },
                "service_in_provider_catalog",
                P,
                GENERIC,
            ),
            (
                E::InvalidPlanTier,
                "invalid_plan_tier",
                P,
                "The plan tier is invalid.",
            ),
            (
                E::ChargeBasisOverrideNotAllowed,
                "charge_basis_override_not_allowed",
                P,
                "Only saved API keys and gateways can have a charge basis override.",
            ),
            (E::InvalidDisplayName, "invalid_params", P, INVALID),
            (
                E::InvalidProviderId {
                    rule: ProviderIdRule::Charset,
                    value: detail(),
                },
                "invalid_provider_id",
                P,
                "A provider ID is invalid.",
            ),
            (
                E::InvalidGatewaySettings {
                    rule: GatewaySettingsRule::Kind,
                },
                "invalid_gateway_settings",
                P,
                GENERIC,
            ),
            (
                E::GatewayFixed {
                    rule: GatewayFixedRule::Kind,
                },
                "gateway_fixed",
                P,
                "This gateway setting cannot be changed after creation.",
            ),
            (
                E::InvalidPrincipal,
                "invalid_principal",
                P,
                "The grant principal is invalid.",
            ),
            (
                E::DeclaredGrant {
                    module_id: detail(),
                },
                "declared_grant",
                P,
                DECLARED,
            ),
            (
                E::SettingsGrant {
                    module_id: detail(),
                },
                "declared_grant",
                P,
                DECLARED,
            ),
            (
                E::EnrollmentNameHasGrants { name: detail() },
                "enrollment_name_has_grants",
                P,
                GENERIC,
            ),
            (E::InvalidDepositGrant, "invalid_deposit_grant", P, GENERIC),
            (
                E::DepositCookieNotPermitted,
                "deposit_cookie_not_permitted",
                P,
                GENERIC,
            ),
            (
                E::AccountIdentityMismatch {
                    credential_id: detail(),
                    retained_account_id: detail(),
                    incoming_account_id: detail(),
                },
                "account_identity_mismatch",
                P,
                GENERIC,
            ),
            (
                E::SuppliedIdentityContradictsClaim {
                    credential_id: detail(),
                    supplied_account_id: detail(),
                    derived_account_id: detail(),
                },
                "supplied_identity_contradicts_claim",
                P,
                GENERIC,
            ),
            (
                E::ShortTermBedrockKey {
                    expires_at_ms: None,
                },
                "short_term_bedrock_key",
                P,
                GENERIC,
            ),
            (E::Quarantined, "corrupt", P, CORRUPT),
            (
                E::NeedsReauth,
                "needs_reauth",
                "auth_required",
                "Sign in again to use this credential.",
            ),
            (
                E::CredentialIdIsRemote(None),
                "credential_id_is_remote",
                P,
                "This credential belongs to another vault.",
            ),
            (E::CredentialIdIsLocal, "credential_id_is_local", P, GENERIC),
            (E::InvalidMemberId, "invalid_member_id", P, GENERIC),
            (
                E::MemberGrantSharingSwitch {
                    member_id: detail(),
                },
                "member_grant_sharing_switch",
                P,
                "This grant is managed by the sharing switch.",
            ),
            (
                E::RemoteRecordHomeWatch {
                    credential_id: detail(),
                    home_member: detail(),
                },
                "remote_record_home_watch",
                P,
                HOME,
            ),
            (E::TransferKeyReserved, "transfer_key_reserved", P, TRANSFER),
            (E::FleetKeyReserved, "fleet_key_reserved", P, GENERIC),
            (E::BusKeyReserved, "bus_key_reserved", P, GENERIC),
            (E::HubAudienceReserved, "hub_audience_reserved", P, GENERIC),
            (
                E::BackupAudienceReserved,
                "backup_audience_reserved",
                P,
                GENERIC,
            ),
            (
                E::ComputerLinkAudienceReserved,
                "computer_link_audience_reserved",
                P,
                GENERIC,
            ),
            (
                E::TransferKeyProtected,
                "transfer_key_protected",
                P,
                TRANSFER,
            ),
            (
                E::PolicyRootProtected,
                "policy_root_protected",
                P,
                "The policy root cannot be changed by this operation.",
            ),
            (
                E::GitHubAppCompanionProtected,
                "github_app_companion_protected",
                P,
                "The GitHub App companion cannot be changed by this operation.",
            ),
            (E::PolicyRootAbsent, "policy_root_absent", P, GENERIC),
            (
                E::SecretSetupIncomplete,
                "secret_setup_incomplete",
                P,
                GENERIC,
            ),
            (
                E::SecretPortUnsupported,
                "secret_port_unsupported",
                P,
                GENERIC,
            ),
            (
                E::SecretMultiHostDisabled,
                "secret_multi_host_disabled",
                P,
                GENERIC,
            ),
            (
                E::SecretBasicAuthDisabled,
                "secret_basic_auth_disabled",
                P,
                GENERIC,
            ),
            (
                E::SecretLocalProgramsDisabled,
                "secret_local_programs_disabled",
                P,
                GENERIC,
            ),
            (E::SecretNameExists, "name_exists", P, GENERIC),
            (
                E::RowChanged,
                "row_changed",
                P,
                "The item changed since it was shown. Refresh and try again.",
            ),
            (
                E::ManageHomeElsewhere {
                    home_member: detail(),
                },
                "manage_home_elsewhere",
                P,
                "Make this change on the computer that holds the sign-in.",
            ),
            (
                E::SecretHomeElsewhere {
                    home_member: detail(),
                },
                "secret_home_elsewhere",
                P,
                GENERIC,
            ),
            (
                E::SecretRemoteSetupIncomplete {
                    remedy_member: Some(detail()),
                },
                "secret_remote_setup_incomplete",
                P,
                GENERIC,
            ),
            (
                E::SecretHomeNotEmpty {
                    agent_secrets: 1,
                    grants: 2,
                    flow_grants: 3,
                    pending_requests: 4,
                },
                "secret_home_not_empty",
                P,
                GENERIC,
            ),
            (E::Decrypt(EnvelopeError::Decrypt), "corrupt", P, CORRUPT),
            (E::Corrupt(detail()), "corrupt", P, CORRUPT),
            (
                E::Fenced {
                    holder_epoch: 1,
                    db_epoch: 2,
                },
                "fenced",
                T,
                "Another process took over the vault.",
            ),
            (E::Encode(detail()), "store_error", T, STORE),
            (E::CorruptVault(detail()), "store_error", T, STORE),
            (E::Store(detail()), "store_error", T, STORE),
        ];
        for (error, code, class, message) in cases {
            assert_eq!(
                store_refusal(&error),
                json!({"error":{"code":code,"class":class,"message":message}}),
                "{code}"
            );
        }
        for (code, message) in [
            ("federation_requires_daemon", GENERIC),
            ("remote_record", GENERIC),
            ("invalid_params", INVALID),
            ("agent_invalid", GENERIC),
            ("github_app_agent_exists", GENERIC),
            ("policy_identity_agent_mismatch", GENERIC),
            ("policy_identity_not_active_github_app", GENERIC),
            ("policy_binding_conflict", GENERIC),
            ("rules_release_unknown", GENERIC),
            ("not_found", NOT_FOUND),
            ("stale_base", GENERIC),
            ("policy_unavailable", GENERIC),
        ] {
            let error = E::Encode(format!("{code}: {}", detail()));
            assert_eq!(
                store_refusal(&error),
                json!({"error":{"code":code,"class":P,"message":message}}),
                "{code}"
            );
        }
    }
}
