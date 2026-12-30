//! `manage.*`: changes to this vault's own sign-ins and keys from a paired phone, or from
//! the desktop app on another computer that is itself paired with this one.
//!
//! Each operation uses its Desktop counterpart's core checks and writes. This layer adds
//! admission on the device that asked and, when needed, one confirmation on its route.
//! Website edits are phone-only and use the secret edit checks after route admission.
//! For the other operations, checks run in this order and the first failure answers:
//!
//! 1. the method is a `manage.*` name (the route dispatcher sends it here);
//! 2. the caller is a paired phone or desktop app. The route dispatcher sends only their
//!    routes here and answers every other one with the uniform `not_found`;
//! 3. the device is in Callosum's pairing roster, read within `PHONE_OP_DEADLINE`;
//! 4. a phone's route carries the `production` build mark;
//! 5. this computer's sync can exchange items, for an operation that is only about them;
//! 6. the body parses and carries no bearer;
//! 7. the target exists here, sync can exchange items if the change to it travels by
//!    sync, and `items` is present exactly for a synced name;
//! 8. a sign-in copy is refused with the computer that holds it;
//! 9. the row incarnation and reviewed set still match;
//! 10. the safety level's widening plan is computed (no level refuses these ops);
//! 11. the person confirms on the device that asked. A phone isn't asked about a plan or
//!     charge label, a desktop is. A row that already has the wanted this-computer-only mark,
//!     or on a desktop the wanted label, was answered with success before this step;
//! 12. the change applies in one transaction that checks the guards again.
//!
//! There is no forward to another vault: a copy's change is made on its home.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use credentials_core::admin_ops::{AdminOpBody, SecretEditArgs};
use credentials_core::admin_widening::WideningEffects;
use credentials_core::agent_secret::SecretError;
use credentials_core::charge_basis::ChargeBasis;
use credentials_core::federation::{ApproverClass, MEMBER_ID_PREFIX};
use credentials_core::store::secret_program_places::{
    AdminSecretProgramOp, ProgramPlaceOperationError, ProgramPlaceSelection,
    ProgramPlaceUpdatePlan, ProgramPlaceUpdateTarget,
};
use credentials_core::store::{
    EncryptedStore, GrantOperation, KeepHereReach, ManageTarget, ReadGrant, SelectorKind,
    StoreOpError, SyncOff, SyncResolve, SyncResolveCandidate,
};
use credentials_core::PermissionHolder;
use serde_json::{json, Map, Value};
use subc_protocol::manifest::{is_display_safe_char, ManagementOperation, ManagementOperationKind};
use subc_protocol::session::{OperatorConfirmKind, OperatorConfirmRequest};
use subc_protocol::EnvelopeHeader;

use crate::admin_surface::{AdminAdmission, AdminApplyError, AdminDispatch, AdminSurface};
use crate::connectors::RowWords;
use crate::federation::{self, ingress::PhoneCaller, Lookup};
use crate::operator_admission::{
    apply_refusal, decode_bounded, decode_op, live_epoch, refusal, store_refusal, while_live,
    RouteEpochMap,
};

pub(crate) const LOGOUT: &str = "manage.logout";
pub(crate) const REMOVE: &str = "manage.remove";
pub(crate) const REACTIVATE: &str = "manage.reactivate";
pub(crate) const SET_PLAN: &str = "manage.set_plan";
pub(crate) const SET_CHARGE_BASIS: &str = "manage.set_charge_basis";
pub(crate) const CLEAR_CONDITION: &str = "manage.clear_condition";
pub(crate) const REVOKE_GRANT: &str = "manage.revoke_grant";
pub(crate) const SYNC_RESOLVE: &str = "manage.sync_resolve";
pub(crate) const SET_THIS_COMPUTER_ONLY: &str = "manage.set_this_computer_only";
pub(crate) const SECRET_SET_THIS_COMPUTER_ONLY: &str = "manage.secret_set_this_computer_only";
pub(crate) const SECRET_EDIT: &str = "manage.secret_edit";
pub(crate) const SECRET_PROGRAM_CONFIRM: &str = "manage.secret_program_confirm";
pub(crate) const SECRET_PROGRAM_REMOVE: &str = "manage.secret_program_remove";

/// Declared by a vault that serves [`SET_THIS_COMPUTER_ONLY`] and
/// [`SECRET_SET_THIS_COMPUTER_ONLY`].
pub(crate) const THIS_COMPUTER_ONLY_CAPABILITY: &str = "manage-this-computer-only/v1";

/// Declared by a vault that serves paired desktop changes and names the permission holders
/// on that app's `connectors.list` rows. Program place changes are phone-only.
pub(crate) const DESKTOP_CAPABILITY: &str = "manage-desktop/v1";

/// Operations currently advertised in the manifest.
pub(crate) const OPS: [&str; 12] = [
    LOGOUT,
    REMOVE,
    REACTIVATE,
    SET_PLAN,
    SET_CHARGE_BASIS,
    CLEAR_CONDITION,
    REVOKE_GRANT,
    SYNC_RESOLVE,
    SET_THIS_COMPUTER_ONLY,
    SECRET_SET_THIS_COMPUTER_ONLY,
    SECRET_PROGRAM_CONFIRM,
    SECRET_PROGRAM_REMOVE,
];

/// Whether `method` needs paired-device admission, including phone-only operations.
pub(crate) fn is_op(method: &str) -> bool {
    method == SECRET_EDIT || OPS.contains(&method)
}

fn is_program_change(method: &str) -> bool {
    matches!(method, SECRET_PROGRAM_CONFIRM | SECRET_PROGRAM_REMOVE)
}

/// The titles the phone and desktop show when a person chooses a device's operations.
pub(crate) const TITLES: [(&str, &str); 12] = [
    (LOGOUT, "Sign out of a service"),
    (REMOVE, "Remove a sign-in or key"),
    (REACTIVATE, "Turn a sign-in back on"),
    (SET_PLAN, "Set a plan"),
    (SET_CHARGE_BASIS, "Set how a key is charged"),
    (CLEAR_CONDITION, "Clear a sign-in problem"),
    (REVOKE_GRANT, "Revoke access to a sign-in or key"),
    (SYNC_RESOLVE, "Keep one synced key copy"),
    (SET_THIS_COMPUTER_ONLY, "Keep a key on one computer"),
    (
        SECRET_SET_THIS_COMPUTER_ONLY,
        "Keep a secret on one computer",
    ),
    (SECRET_PROGRAM_CONFIRM, "Allow a changed program"),
    (
        SECRET_PROGRAM_REMOVE,
        "Stop a program from using a saved key",
    ),
];

/// Add the `manage.*` mutations to the module's declared operations.
pub(crate) fn with_operations(
    mut operations: Vec<ManagementOperation>,
) -> Vec<ManagementOperation> {
    let described = [
        (
            LOGOUT,
            "Sign out of a service on this computer after you confirm on the paired device.",
        ),
        (
            REMOVE,
            "Delete a sign-in or key from this vault, after the device confirms.",
        ),
        (
            REACTIVATE,
            "Turn a signed-out sign-in back on, after the device confirms.",
        ),
        (
            SET_PLAN,
            "Set or clear the plan label of a sign-in or key from a paired device.",
        ),
        (
            SET_CHARGE_BASIS,
            "Set how a saved key is charged from a paired device.",
        ),
        (
            CLEAR_CONDITION,
            "Clear a sign-in problem, after the device confirms.",
        ),
        (
            REVOKE_GRANT,
            "Revoke a permission to use a sign-in or key, after the device confirms.",
        ),
        (
            SYNC_RESOLVE,
            "Keep one version of a synced key, after the device confirms.",
        ),
        (
            SET_THIS_COMPUTER_ONLY,
            "Keep a saved key on this computer only or share it again, after the device confirms.",
        ),
        (
            SECRET_SET_THIS_COMPUTER_ONLY,
            "Keep a Fonso's secret on this computer only or share it again, after the device confirms.",
        ),
        (
            SECRET_PROGRAM_CONFIRM,
            "Let a changed program on this computer use a saved key again, after you confirm on the paired phone.",
        ),
        (
            SECRET_PROGRAM_REMOVE,
            "Stop a program on this computer from using a saved key, after you confirm on the paired phone.",
        ),
    ];
    operations.extend(described.map(|(name, description)| ManagementOperation {
        name: name.to_owned(),
        description: Some(description.to_owned()),
        kind: ManagementOperationKind::Mutate,
    }));
    operations
}

// THRESHOLD: the daemon refuses an `operator.confirm` summary longer than this many
// characters (Unicode scalar values), so the person would never see the prompt.
pub(crate) const MAX_MANAGE_SUMMARY_CHARS: usize = 200;

/// Serve one `manage.*` request on a paired phone's or desktop app's route. `None` means
/// the route was rebound while the change waited, so nothing was applied and nothing is
/// sent.
///
/// The change's future is tens of kilobytes (it holds the admin dispatch and the
/// confirmation), so it is built and boxed here, in a plain function, and the
/// caller awaits only a pointer. Built inline, it would sit in the route dispatcher's
/// future and stack frame, which every request on every route goes through, and the
/// deepest of those paths would overflow a test thread's stack on Windows.
pub(crate) fn serve<'a>(
    admin: &'a AdminSurface,
    phone: &'a PhoneCaller,
    header: EnvelopeHeader,
    request: &'a crate::ReadRequest,
    epochs: &'a Arc<RouteEpochMap>,
) -> Pin<Box<dyn Future<Output = Option<Value>> + Send + 'a>> {
    Box::pin(async move {
        let route = Route {
            channel: header.channel,
            epoch: header.epoch,
            epochs,
            class: phone.class,
        };
        serve_on(admin, phone, &route, &request.method, &request.params).await
    })
}

pub(crate) struct Route<'a> {
    pub(crate) channel: u16,
    pub(crate) epoch: u32,
    pub(crate) epochs: &'a Arc<RouteEpochMap>,
    /// Whether a phone or a desktop app opened the route.
    pub(crate) class: ApproverClass,
}

impl Route<'_> {
    pub(crate) fn live(&self) -> bool {
        while_live(self.epochs, self.channel, self.epoch, || ()).is_some()
    }
}

pub(crate) async fn serve_on(
    admin: &AdminSurface,
    phone: &PhoneCaller,
    route: &Route<'_>,
    method: &str,
    params: &Value,
) -> Option<Value> {
    let deadline = tokio::time::Instant::now() + crate::secret_phone::PHONE_OP_DEADLINE;
    let outbound = admin.home().outbound();
    let roster = federation::callosum_lookup(outbound, "callosum.paired_devices_read", deadline);
    // Neither is sent until a summary needs it, so a change that never prompts asks
    // nothing.
    let names = read_computer_names(outbound, deadline);
    let modules = read_module_names(outbound, deadline);
    serve_with_roster(
        admin,
        phone,
        route,
        (method, params),
        (roster, deadline),
        (names, modules),
    )
    .await
}

/// [`serve_on`] with the pairing roster read, the computer names and the module names
/// supplied by the caller, so tests can script Callosum's, Connected Devices' and the
/// daemon's answers.
pub(crate) async fn serve_with_roster(
    admin: &AdminSurface,
    phone: &PhoneCaller,
    route: &Route<'_>,
    (method, params): (&str, &Value),
    roster: (impl Future<Output = RosterReply>, tokio::time::Instant),
    names: (
        impl Future<Output = ComputerNames>,
        impl Future<Output = ModuleNames>,
    ),
) -> Option<Value> {
    match admit(admin, phone, method, params, roster).await {
        Ok((change, roster)) => change.run(admin, phone, route, &roster, names).await,
        Err(refused) => Some(refused),
    }
}

type RosterReply = Result<Value, federation::OutboundError>;

fn not_found() -> Value {
    SecretError::NotFound.body()
}

fn invalid_params() -> Value {
    SecretError::InvalidParams.body()
}

/// Steps 2 to 6: who is asking, from where, and what they asked for.
async fn admit(
    admin: &AdminSurface,
    phone: &PhoneCaller,
    method: &str,
    params: &Value,
    (lookup, deadline): (impl Future<Output = RosterReply>, tokio::time::Instant),
) -> Result<(Change, Roster), Value> {
    if !is_op(method)
        || ((is_program_change(method) || method == SECRET_EDIT)
            && phone.class != ApproverClass::Phone)
    {
        return Err(not_found());
    }
    let reply = tokio::time::timeout_at(deadline, lookup)
        .await
        .map_err(|_| SecretError::PairingUnavailable.body())?;
    match federation::ingress::lookup_approver_pairing(&reply, phone.device()) {
        Lookup::Found(_) => {}
        Lookup::Absent => return Err(SecretError::PhoneNotRegistered.body()),
        Lookup::Unavailable => return Err(SecretError::PairingUnavailable.body()),
    }
    // Only phones have a build mark. For a desktop, Connected Devices checks the signed
    // confirmation instead. Every desktop change needs one; see `Change::prompts`.
    if phone.class == ApproverClass::Phone && phone.peer_build.as_deref() != Some("production") {
        return Err(SecretError::PhoneNotAttested.body());
    }
    if NeedsSync::of(method).applies_to(params) {
        let store = std::sync::Arc::clone(admin.manage_store());
        match tokio::task::spawn_blocking(move || store.sync_off()).await {
            Ok(Ok(None)) => {}
            Ok(Ok(Some(off))) => return Err(sync_not_ready(off)),
            _ => return Err(SecretError::StoreError.body()),
        }
    }
    let change = Change::parse(method, params).ok_or_else(invalid_params)?;
    Ok((change, Roster(reply.ok())))
}

/// One parsed change, before any store read.
pub(crate) struct Change {
    method: &'static str,
    kind: ChangeKind,
}

enum ChangeKind {
    /// One of the six row operations, with the counterpart's body.
    Row {
        op: AdminOpBody,
        id: String,
        incarnation: String,
        items: Option<Vec<SyncResolveCandidate>>,
    },
    Mark(MarkChange),
    SecretEdit(SecretEditArgs),
    Program(AdminSecretProgramOp),
    Grant(String),
    Resolve {
        op: AdminOpBody,
        domain: String,
        name: String,
        keep: String,
        candidates: Vec<SyncResolveCandidate>,
    },
}

/// Setting or clearing the this-computer-only mark of a saved key or an agent secret.
struct MarkChange {
    op: AdminOpBody,
    /// The sync domain of `name`: `credential` or `secret`.
    domain: &'static str,
    /// The credential id, or the secret's name.
    name: String,
    incarnation: String,
    /// True to keep the row on this computer only, false to share it again.
    keep: bool,
    items: Option<Vec<SyncResolveCandidate>>,
}

/// When a change is refused while this computer's sync can't exchange items.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NeedsSync {
    /// The change concerns only this computer, also on a synced key: signing out, turning
    /// on again, clearing a problem or removing a permission.
    Never,
    /// The change travels with a synced key and stays here for every other row. Step 7
    /// checks it, once it knows the row.
    ForSynced,
    Always,
    /// Only a change that shares the row needs sync. Setting the mark takes the row out
    /// of sync, so it works while sync is off, and the delete notes for the other
    /// computers wait until sync is on again.
    ToShare,
}

impl NeedsSync {
    fn of(method: &str) -> Self {
        match method {
            LOGOUT
            | REACTIVATE
            | CLEAR_CONDITION
            | REVOKE_GRANT
            | SECRET_PROGRAM_CONFIRM
            | SECRET_PROGRAM_REMOVE
            | SECRET_EDIT => Self::Never,
            REMOVE | SET_PLAN | SET_CHARGE_BASIS => Self::ForSynced,
            SET_THIS_COMPUTER_ONLY | SECRET_SET_THIS_COMPUTER_ONLY => Self::ToShare,
            // The choice between versions of a synced key.
            _ => Self::Always,
        }
    }

    /// Whether step 5 checks it, before the body is read.
    fn applies_to(self, params: &Value) -> bool {
        match self {
            Self::Never | Self::ForSynced => false,
            Self::Always => true,
            Self::ToShare => params.get("this_computer_only") != Some(&Value::Bool(true)),
        }
    }
}

/// The counterpart's name and version, the field naming the row, whether `items` is
/// accepted, and the other fields the body may carry.
struct Shape {
    counterpart: &'static str,
    v: u32,
    id_field: &'static str,
    takes_items: bool,
    required: &'static [&'static str],
    optional: &'static [&'static str],
}

fn shape(method: &str) -> Option<Shape> {
    let row = |counterpart, v, id_field, takes_items, required, optional| Shape {
        counterpart,
        v,
        id_field,
        takes_items,
        required,
        optional,
    };
    let mark = |counterpart, v, id_field| {
        row(counterpart, v, id_field, true, &["this_computer_only"], &[])
    };
    Some(match method {
        LOGOUT => row("admin.logout", 1, "id", false, &[], &[]),
        REMOVE => row("admin.remove", 1, "id", true, &[], &[]),
        REACTIVATE => row("admin.reactivate", 1, "id", false, &[], &[]),
        SET_PLAN => row(
            "admin.set_plan",
            2,
            "credential_id",
            true,
            &["plan_tier"],
            &["since_ms"],
        ),
        SET_CHARGE_BASIS => row(
            "admin.set_charge_basis",
            3,
            "credential_id",
            true,
            &["charge_basis"],
            &["allowance"],
        ),
        CLEAR_CONDITION => row("admin.clear_condition", 1, "credential_id", false, &[], &[]),
        SET_THIS_COMPUTER_ONLY => mark("admin.set_this_computer_only", 2, "credential_id"),
        SECRET_SET_THIS_COMPUTER_ONLY => mark("admin.secret_set_this_computer_only", 1, "name"),
        _ => return None,
    })
}

/// The versions a person reviewed, sorted by id as the operations want them. A device may
/// send them in the order its row shows; only the set matters.
fn reviewed_set(sent: &Value) -> Option<Vec<SyncResolveCandidate>> {
    let mut items: Vec<SyncResolveCandidate> = serde_json::from_value(sent.clone()).ok()?;
    items.sort_unstable_by(|a, b| a.item_id.cmp(&b.item_id));
    Some(items)
}

impl Change {
    fn parse(method: &str, params: &Value) -> Option<Self> {
        let method = if method == SECRET_EDIT {
            SECRET_EDIT
        } else {
            *OPS.iter().find(|op| **op == method)?
        };
        let object = params.as_object()?;
        if federation::carries_bearer(params)
            || object.contains_key("v")
            || object.contains_key("op")
        {
            return None;
        }
        let only = |keys: &[&str]| object.keys().all(|key| keys.contains(&key.as_str()));
        let text = |key: &str| object.get(key)?.as_str().map(str::to_owned);
        let kind = match method {
            SECRET_EDIT => {
                if !only(&[
                    "edit_id",
                    "name",
                    "incarnation",
                    "revision",
                    "scope",
                    "items",
                ]) {
                    return None;
                }
                let mut body = object.clone();
                body.insert("v".into(), json!(1));
                let mut edit: SecretEditArgs = decode_bounded(Value::Object(body))?;
                edit.scope.as_ref()?;
                // Like the mark operation, accept the set in the order the list shows it.
                if let Some(items) = &mut edit.items {
                    items.sort_unstable_by(|a, b| a.item_id.cmp(&b.item_id));
                }
                ChangeKind::SecretEdit(edit)
            }
            SECRET_PROGRAM_CONFIRM | SECRET_PROGRAM_REMOVE => {
                let mut body = object.clone();
                let counterpart = if method == SECRET_PROGRAM_CONFIRM {
                    "admin.secret_program_confirm"
                } else {
                    "admin.secret_program_remove"
                };
                body.insert("op".into(), json!(counterpart));
                body.insert("v".into(), json!(1));
                ChangeKind::Program(decode_bounded(Value::Object(body))?)
            }
            REVOKE_GRANT => {
                if !only(&["grant_id"]) {
                    return None;
                }
                ChangeKind::Grant(text("grant_id")?)
            }
            SYNC_RESOLVE => {
                if !only(&["id", "keep", "candidates"]) {
                    return None;
                }
                let candidates = reviewed_set(object.get("candidates")?)?;
                let pick = SyncResolve {
                    id: text("id")?,
                    keep: text("keep")?,
                    candidates: Some(candidates.clone()),
                };
                if !pick.is_valid() {
                    return None;
                }
                let (domain, name) = pick.id.split_once(':')?;
                let mut body = object.clone();
                body.insert("candidates".into(), json!(candidates));
                body.insert("op".into(), json!("admin.sync_resolve"));
                body.insert("v".into(), json!(1));
                ChangeKind::Resolve {
                    op: decode_op(Value::Object(body))?,
                    domain: domain.to_owned(),
                    name: name.to_owned(),
                    keep: pick.keep,
                    candidates,
                }
            }
            _ => Self::row(&shape(method)?, object)?,
        };
        Some(Self { method, kind })
    }

    fn row(shape: &Shape, object: &Map<String, Value>) -> Option<ChangeKind> {
        let mut keys = vec![shape.id_field, "incarnation"];
        keys.extend(shape.required);
        if !keys.iter().all(|key| object.contains_key(*key)) {
            return None;
        }
        keys.extend(shape.optional);
        if shape.takes_items {
            keys.push("items");
        }
        if !object.keys().all(|key| keys.contains(&key.as_str())) {
            return None;
        }
        let id = object.get(shape.id_field)?.as_str()?.to_owned();
        let incarnation = object.get("incarnation")?.as_str()?.to_owned();
        let items = match object.get("items") {
            Some(items) => Some(reviewed_set(items)?),
            None => None,
        };
        let mut body = object.clone();
        // Only the charge-basis body keeps the incarnation; the other counterparts' bodies
        // either have no such field or answer another incarnation with `not_found`. The
        // fence the change applies under compares it for every row.
        if shape.counterpart != "admin.set_charge_basis" {
            body.remove("incarnation");
        }
        if let Some(items) = &items {
            body.insert("items".into(), json!(items));
        }
        body.insert("op".into(), json!(shape.counterpart));
        body.insert("v".into(), json!(shape.v));
        let op = decode_op(Value::Object(body))?;
        op.validate_sync_items().ok()?;
        let mark = match &op {
            AdminOpBody::SetThisComputerOnly {
                this_computer_only, ..
            } => Some(("credential", *this_computer_only)),
            AdminOpBody::SecretSetThisComputerOnly {
                this_computer_only, ..
            } => Some(("secret", *this_computer_only)),
            _ => None,
        };
        if let Some((domain, keep)) = mark {
            return Some(ChangeKind::Mark(MarkChange {
                op,
                domain,
                name: id,
                incarnation,
                keep,
                items,
            }));
        }
        Some(ChangeKind::Row {
            op,
            id,
            incarnation,
            items,
        })
    }

    /// Whether this change asks the person before applying, the same at every safety level.
    /// A phone isn't asked about the two labels, also where `ck auth` would ask: the person
    /// only says how a key they already have is paid for, and the route's build mark proves
    /// the released app. A desktop's route has no such mark, so there the person's confirmed
    /// answer is what authorizes a change, and every change asks.
    fn prompts(&self, class: ApproverClass) -> bool {
        class == ApproverClass::App || !matches!(self.method, SET_PLAN | SET_CHARGE_BASIS)
    }

    /// Steps 7 to 12.
    async fn run(
        self,
        admin: &AdminSurface,
        phone: &PhoneCaller,
        route: &Route<'_>,
        roster: &Roster,
        (names, modules): (
            impl Future<Output = ComputerNames>,
            impl Future<Output = ModuleNames>,
        ),
    ) -> Option<Value> {
        let store = std::sync::Arc::clone(admin.manage_store());
        let actor = format!("operator_device:{}", phone.device().route_id());
        match self.kind {
            ChangeKind::SecretEdit(edit) => {
                Box::pin(admin.edit_secret_from_phone(edit, actor, route)).await
            }
            ChangeKind::Program(op) => {
                Box::pin(run_program_change(
                    admin,
                    route,
                    (self.method, &actor),
                    op,
                    names,
                    roster,
                ))
                .await
            }
            ChangeKind::Grant(ref id) => {
                let check = {
                    let (store, id) = (std::sync::Arc::clone(&store), id.clone());
                    tokio::task::spawn_blocking(move || {
                        let Some((grant, holder)) = store.credential_permission(&id)? else {
                            return Ok(None);
                        };
                        let subject = match grant.selector_kind {
                            SelectorKind::Exact => {
                                crate::connectors::row_words(&store, &grant.selector, None)?
                            }
                            _ => None,
                        };
                        Ok::<_, StoreOpError>(Some((grant, holder, subject)))
                    })
                    .await
                };
                let (grant, holder, subject) = match check {
                    Ok(Ok(Some(found))) => found,
                    Ok(Ok(None)) => return Some(not_found()),
                    _ => return Some(SecretError::StoreError.body()),
                };
                // A module holder has no stored label; the daemon's catalog may name it.
                let modules = if holder.is_none() && grant.principal_kind == "reserved" {
                    modules.await
                } else {
                    ModuleNames::default()
                };
                let holder = holder_name(
                    &grant.principal_kind,
                    &grant.principal_id,
                    holder.as_deref(),
                    &modules,
                );
                let names = names.await;
                let summary = grant_summary(
                    &grant,
                    holder.as_deref(),
                    subject.as_ref(),
                    names.this_computer(roster),
                );
                if let Err(refused) = confirm(admin, route, self.method, summary).await {
                    return refused;
                }
                let id = id.clone();
                let now = crate::secret_phone::wall_now_ms();
                let worker = while_live(route.epochs, route.channel, route.epoch, || {
                    tokio::task::spawn_blocking(move || {
                        store.secret_permissions_revoke(&id, &actor, now)
                    })
                })?;
                Some(match worker.await {
                    Ok(Ok(reply)) if reply["outcome"] == "revoked" => reply,
                    Ok(Ok(_)) => not_found(),
                    _ => SecretError::StoreError.body(),
                })
            }
            ChangeKind::Resolve {
                ref domain,
                ref name,
                ref keep,
                ref candidates,
                ..
            } => {
                let lookup = {
                    let (store, domain, name) =
                        (std::sync::Arc::clone(&store), domain.clone(), name.clone());
                    tokio::task::spawn_blocking(move || {
                        store.check_sync_update_needed(&domain, &name)?;
                        Ok::<_, StoreOpError>((
                            store.sync_conflict_for(&domain, &name)?,
                            store.sync_box_owners()?,
                            crate::connectors::row_words(&store, &name, None)?,
                        ))
                    })
                    .await
                };
                let (conflict, owners, words) = match lookup {
                    Ok(Ok(found)) => found,
                    Ok(Err(error)) => return Some(store_refusal(&error)),
                    Err(_) => return Some(SecretError::StoreError.body()),
                };
                let Some(conflict) = conflict else {
                    return Some(not_found());
                };
                let mut live: Vec<_> = conflict
                    .candidates
                    .iter()
                    .map(|c| (c.item_id.as_str(), c.version))
                    .collect();
                live.sort_unstable();
                if !live
                    .into_iter()
                    .eq(candidates.iter().map(|c| (c.item_id.as_str(), c.version)))
                {
                    // The counterpart's code for a stale set of candidates.
                    let stale = StoreOpError::Encode("not_found: no live sync candidate".into());
                    return Some(store_refusal(&stale));
                }
                let names = names.await;
                let versions: Vec<Version> = conflict
                    .candidates
                    .iter()
                    .map(|c| Version {
                        computer: match owners.get(&c.owner) {
                            Some(None) => names
                                .this_computer(roster)
                                .map_or_else(|| SENT_TO.to_owned(), str::to_owned),
                            Some(Some(fingerprint)) => names
                                .name(&format!("{MEMBER_ID_PREFIX}{fingerprint}"))
                                .unwrap_or(ANOTHER_COMPUTER)
                                .to_owned(),
                            None => ANOTHER_COMPUTER.to_owned(),
                        },
                        saved_at_ms: c.created_at_ms,
                        kept: c.item_id == *keep,
                    })
                    .collect();
                let summary = resolve_summary(&row_text(words.as_ref(), name), &versions);
                if let Err(refused) = confirm(admin, route, self.method, summary).await {
                    return refused;
                }
                let ChangeKind::Resolve { op, .. } = self.kind else {
                    unreachable!("matched a resolve")
                };
                apply(admin, route, op, &actor, WideningEffects::new(), None).await
            }
            ChangeKind::Row { .. } => self.run_row(admin, route, roster, &actor, names).await,
            ChangeKind::Mark(change) => {
                change
                    .run(admin, route, roster, (self.method, &actor), names)
                    .await
            }
        }
    }

    async fn run_row(
        self,
        admin: &AdminSurface,
        route: &Route<'_>,
        roster: &Roster,
        actor: &str,
        names: impl Future<Output = ComputerNames>,
    ) -> Option<Value> {
        let prompts = self.prompts(route.class);
        let method = self.method;
        let ChangeKind::Row {
            op,
            id,
            incarnation,
            items,
        } = self.kind
        else {
            unreachable!("only row changes reach here")
        };
        let takes_items = shape(method).is_some_and(|shape| shape.takes_items);
        let store = std::sync::Arc::clone(admin.manage_store());
        let checked = {
            let (id, items, incarnation) = (id.clone(), items.clone(), incarnation.clone());
            tokio::task::spawn_blocking(move || -> Result<Result<bool, Value>, StoreOpError> {
                // Step 7: the row is held here, as a row or a copy.
                let target = store.manage_target(&id)?;
                if target == ManageTarget::Absent {
                    return Ok(Err(not_found()));
                }
                if takes_items {
                    store.check_sync_update_needed("credential", &id)?;
                }
                let synced = takes_items && store.credential_is_synced(&id)?;
                if synced && NeedsSync::of(method) == NeedsSync::ForSynced {
                    if let Some(off) = store.sync_off()? {
                        return Ok(Err(sync_not_ready(off)));
                    }
                }
                if takes_items && synced != items.is_some() {
                    return Ok(Err(invalid_params()));
                }
                // Step 8: a copy is changed on the computer that holds the sign-in.
                let local = match target {
                    ManageTarget::Copy { home_member, .. } => {
                        return Ok(Err(home_elsewhere(&home_member)))
                    }
                    ManageTarget::Local { incarnation } => incarnation,
                    ManageTarget::Absent => unreachable!("refused above"),
                };
                // Step 9: the row and its reviewed set are the ones the person saw.
                if local != incarnation {
                    return Ok(Err(store_refusal(&StoreOpError::RowChanged)));
                }
                if takes_items {
                    store.check_credential_sync_change(&id, items.as_deref())?;
                }
                if method == REMOVE {
                    store.preflight_remove(&id)?;
                }
                if method == SET_CHARGE_BASIS {
                    store.validate_charge_basis_target(&id, Some(&incarnation))?;
                }
                Ok(Ok(synced))
            })
            .await
        };
        let synced = match checked {
            Ok(Ok(Ok(synced))) => synced,
            Ok(Ok(Err(refused))) => return Some(refused),
            Ok(Err(error)) => return Some(store_refusal(&error)),
            Err(_) => return Some(SecretError::StoreError.body()),
        };
        if let Err(error) = crate::admin_surface::validate_op(&op) {
            return Some(apply_refusal(&error));
        }
        if prompts && matches!(method, SET_PLAN | SET_CHARGE_BASIS) {
            let (store, op) = (std::sync::Arc::clone(admin.manage_store()), op.clone());
            let unchanged = tokio::task::spawn_blocking(move || {
                credentials_core::admin_ops::unchanged_label_reply(&store, &op)
            });
            match unchanged.await {
                Ok(Ok(None)) => {}
                // The counterpart's reply to a label that is already there.
                Ok(Ok(Some(reply))) => return Some(reply),
                Ok(Err(error)) => return Some(store_refusal(&error)),
                Err(_) => return Some(SecretError::StoreError.body()),
            }
        }
        // Step 10: the access the counterpart would widen at this safety level.
        let plan = match admin.plan_phone_widening(&op).await {
            Ok(plan) => plan,
            Err(error) => return Some(store_refusal(&error)),
        };
        let effects = plan.map(|plan| plan.effects).unwrap_or_default();
        // Step 11: one prompt, which also covers the widening effects.
        if prompts {
            let described = {
                let store = std::sync::Arc::clone(admin.manage_store());
                let (id, tier) = (id.clone(), plan_tier(&op).map(str::to_owned));
                tokio::task::spawn_blocking(move || {
                    Ok::<_, StoreOpError>((
                        store.credential_is_shared_login(&id)?,
                        crate::connectors::row_words(&store, &id, tier.as_deref())?,
                    ))
                })
                .await
            };
            let (shared_login, words) = match described {
                Ok(Ok(described)) => described,
                Ok(Err(error)) => return Some(store_refusal(&error)),
                Err(_) => return Some(SecretError::StoreError.body()),
            };
            let reach = match reach(method, synced, shared_login) {
                Some(reach) => reach,
                None => Reach::Here(names.await.this_computer(roster).map(str::to_owned)),
            };
            let summary = row_summary(&op, &row_text(words.as_ref(), &id), words.as_ref(), &reach);
            if let Err(refused) = confirm(admin, route, method, summary).await {
                return refused;
            }
        }
        apply(admin, route, op, actor, effects, Some(incarnation)).await
    }
}

async fn run_program_change(
    admin: &AdminSurface,
    route: &Route<'_>,
    (method, actor): (&'static str, &str),
    op: AdminSecretProgramOp,
    names: impl Future<Output = ComputerNames>,
    roster: &Roster,
) -> Option<Value> {
    route.live().then_some(())?;
    let store = admin.manage_store();
    let enter_route = || live_epoch(route.epochs, route.channel, route.epoch);
    let result = match op {
        AdminSecretProgramOp::Confirm {
            name,
            incarnation,
            place_id,
            file,
            sha256,
            ..
        } => {
            let owner = admin.secret_program_owner(&name, &incarnation);
            match store
                .prepare_secret_program_update(
                    owner,
                    ProgramPlaceUpdateTarget::Confirm {
                        place_id: &place_id,
                    },
                    ProgramPlaceSelection {
                        file: &file,
                        sha256: &sha256,
                    },
                )
                .await
            {
                Ok(ProgramPlaceUpdatePlan::Unchanged(place)) => Ok(json!({"program":place.body()})),
                Ok(ProgramPlaceUpdatePlan::Change(change)) => {
                    let names = names.await;
                    let summary = program_change_summary(
                        change.name(),
                        change.path(),
                        Some(change.file()),
                        names.this_computer(roster),
                    );
                    if let Err(refused) =
                        confirm_program_change(admin, route, method, summary).await
                    {
                        return refused;
                    }
                    store
                        .finish_secret_program_update_guarded(
                            change,
                            actor,
                            crate::secret_phone::approval_clock(),
                            enter_route,
                        )
                        .await
                        .map(|place| json!({"program":place.body()}))
                }
                Err(error) => Err(error),
            }
        }
        AdminSecretProgramOp::Remove {
            name,
            incarnation,
            place_id,
            ..
        } => {
            let owner = admin.secret_program_owner(&name, &incarnation);
            match store.prepare_secret_program_removal(owner, &place_id) {
                Ok(None) => Ok(json!({"removed":false})),
                Ok(Some(place)) => {
                    let names = names.await;
                    let summary = program_change_summary(
                        &name,
                        &place.path,
                        None,
                        names.this_computer(roster),
                    );
                    if let Err(refused) =
                        confirm_program_change(admin, route, method, summary).await
                    {
                        return refused;
                    }
                    store
                        .remove_secret_program_guarded(owner, &place_id, actor, false, enter_route)
                        .map(|removed| json!({"removed":removed}))
                }
                Err(error) => Err(error),
            }
        }
        _ => return Some(not_found()),
    };
    route.live().then_some(())?;
    Some(result.unwrap_or_else(|error| error.body()))
}

async fn confirm_program_change(
    admin: &AdminSurface,
    route: &Route<'_>,
    method: &'static str,
    summary: Result<String, ProgramPlaceOperationError>,
) -> Result<(), Option<Value>> {
    if !route.live() {
        return Err(None);
    }
    let summary = summary.map_err(|error| Some(error.body()))?;
    confirm(admin, route, method, summary).await
}

/// A program's chosen path and the key's name must remain recognizable in the question.
/// Unlike the other manage summaries, only the computer name can be shortened.
fn program_change_summary(
    name: &str,
    path: &str,
    file: Option<&str>,
    computer: Option<&str>,
) -> Result<String, ProgramPlaceOperationError> {
    let sentence = match file {
        Some(file) => {
            let sentence = Sentence::default().words("Let the changed ").words(path);
            if file == path {
                sentence
            } else {
                sentence.words(" (").words(file).words(")")
            }
        }
        None => Sentence::default().words("Stop letting ").words(path),
    };
    let mut sentence = sentence
        .words(" use ")
        .words(name)
        .words(" ")
        .on(computer)
        .words("?");
    if sentence.chars() > MAX_MANAGE_SUMMARY_CHARS {
        sentence.cut(Fill::Computer, COMPUTER_SHORT_CHARS);
    }
    if sentence.chars() > MAX_MANAGE_SUMMARY_CHARS {
        return Err(ProgramPlaceOperationError::QuestionTooLong);
    }
    Ok(sentence.fit())
}

impl MarkChange {
    /// Steps 7 to 12. The person is asked in both directions at every safety level:
    /// setting the mark can delete the copies on other computers, and clearing it hands
    /// the value to all of them.
    async fn run(
        self,
        admin: &AdminSurface,
        route: &Route<'_>,
        roster: &Roster,
        (method, actor): (&'static str, &str),
        names: impl Future<Output = ComputerNames>,
    ) -> Option<Value> {
        let Self {
            op,
            domain,
            name,
            incarnation,
            keep,
            items,
        } = self;
        let store = std::sync::Arc::clone(admin.manage_store());
        let checked = {
            let incarnation = incarnation.clone();
            tokio::task::spawn_blocking(move || {
                check_mark(
                    &store,
                    (domain, &name),
                    &incarnation,
                    keep,
                    items.as_deref(),
                )
            })
            .await
        };
        let (reach, row) = match checked {
            Ok(Ok(Ok(Some(checked)))) => checked,
            // The counterpart's reply to a value that is already there.
            Ok(Ok(Ok(None))) => return Some(json!({"this_computer_only": keep})),
            Ok(Ok(Err(refused))) => return Some(refused),
            Ok(Err(error)) => return Some(store_refusal(&error)),
            Err(_) => return Some(SecretError::StoreError.body()),
        };
        if let Err(error) = crate::admin_surface::validate_op(&op) {
            return Some(apply_refusal(&error));
        }
        let effects = match admin.plan_phone_widening(&op).await {
            Ok(plan) => plan.map(|plan| plan.effects).unwrap_or_default(),
            Err(error) => return Some(store_refusal(&error)),
        };
        let summary = match reach {
            Some(reach) => keep_summary(&row, names.await.this_computer(roster), reach),
            None => share_summary(&row),
        };
        if let Err(refused) = confirm(admin, route, method, summary).await {
            return refused;
        }
        apply(admin, route, op, actor, effects, Some(incarnation)).await
    }
}

/// What a checked mark change would do on the person's other computers (`None` when it
/// clears the mark), and how a summary names the row.
type CheckedMark = (Option<KeepHereReach>, String);

/// Steps 7 to 9 for a this-computer-only change. `Ok(Ok(None))` means the row already has
/// the requested value: nothing to ask, change or audit, and `items` isn't compared, so
/// a request sent again after a lost reply answers success.
fn check_mark(
    store: &EncryptedStore,
    (domain, name): (&'static str, &str),
    incarnation: &str,
    keep: bool,
    items: Option<&[SyncResolveCandidate]>,
) -> Result<Result<Option<CheckedMark>, Value>, StoreOpError> {
    let secret = domain == "secret";
    // Step 7: the row is held here, as a row or a copy.
    let target = if secret {
        store.manage_secret_target(name)?
    } else {
        store.manage_target(name)?
    };
    if target == ManageTarget::Absent {
        return Ok(Err(not_found()));
    }
    let marked = if secret {
        store.check_secret_this_computer_only_target(name, None, keep)
    } else {
        store.check_this_computer_only_target(name, None)
    };
    if let Err(error @ StoreOpError::SyncReplacementPending { .. }) = &marked {
        return Ok(Err(store_refusal(error)));
    }
    let unchanged = matches!(marked, Ok(marked) if marked == keep);
    if keep && !unchanged {
        store.check_sync_update_needed(domain, name)?;
        if store.sync_items_for(domain, name)?.is_some() != items.is_some() {
            return Ok(Err(invalid_params()));
        }
    }
    // Step 8: only a sign-in has copies, and it is changed where it was made.
    let local = match target {
        ManageTarget::Copy { home_member, .. } => return Ok(Err(home_elsewhere(&home_member))),
        ManageTarget::Local { incarnation } => incarnation,
        ManageTarget::Absent => unreachable!("refused above"),
    };
    // Step 9: the row and its reviewed set are the ones the person saw, and it is a row
    // that sync shares.
    if local != incarnation {
        return Ok(Err(store_refusal(&StoreOpError::RowChanged)));
    }
    marked?;
    if unchanged {
        return Ok(Ok(None));
    }
    let reach = if keep {
        Some(store.review_keep_here_sync_change(domain, name, items)?)
    } else {
        None
    };
    let row = if secret {
        row_text(None, name)
    } else {
        row_text(
            crate::connectors::row_words(store, name, None)?.as_ref(),
            name,
        )
    };
    Ok(Ok(Some((reach, row))))
}

/// Step 12: the counterpart's own code, with the guards checked again inside its
/// transaction.
async fn apply(
    admin: &AdminSurface,
    route: &Route<'_>,
    op: AdminOpBody,
    actor: &str,
    effects: WideningEffects,
    incarnation: Option<String>,
) -> Option<Value> {
    let admission = AdminAdmission::Phone(crate::admin_surface::PhoneApproval {
        channel: route.channel,
        epoch: route.epoch,
        epochs: route.epochs,
        effects,
        incarnation,
    });
    match admin.dispatch(op, actor, admission).await {
        AdminDispatch::Local(Ok(reply)) => Some(reply),
        AdminDispatch::Local(Err(AdminApplyError::Store(StoreOpError::ManageHomeElsewhere {
            home_member,
        }))) => Some(home_elsewhere(&home_member)),
        AdminDispatch::Local(Err(error)) => Some(apply_refusal(&error)),
        AdminDispatch::BindChanged => None,
        AdminDispatch::Daemon(_) | AdminDispatch::LoginMove(_) => {
            Some(refusal("operator_op_not_allowed", "permanent"))
        }
    }
}

/// The refusal of a change that would have to reach the other computers. Asking again
/// helps only if nobody turned the sync off.
fn sync_not_ready(off: SyncOff) -> Value {
    let mut error = json!({"code":"sync_not_ready","class":"transient"});
    if let Some((reason, message)) = off.setting() {
        error["class"] = json!("permanent");
        error["reason"] = json!(reason);
        error["message"] = json!(message);
    }
    json!({ "error": error })
}

/// The refusal for a login copy. It names the `fed-computer:` member that holds the
/// login, so the device can send the change there.
fn home_elsewhere(home_member: &str) -> Value {
    json!({"error":{
        "code":"manage_home_elsewhere",
        "class":"permanent",
        "detail":{"home_computer":home_member},
    }})
}

/// Ask the person once, on the device that opened the route. `Err(None)` means the route was
/// rebound while it waited.
pub(crate) async fn confirm(
    admin: &AdminSurface,
    route: &Route<'_>,
    method: &'static str,
    summary: String,
) -> Result<(), Option<Value>> {
    if !route.live() {
        return Err(None);
    }
    let mut request = OperatorConfirmRequest::new(summary, route.channel, route.epoch)
        .with_kind(Some(OperatorConfirmKind::Operation));
    request.operation = Some(method.into());
    let answer =
        crate::desktop_confirm::confirm_desktop(admin.desktop_confirmation(), request, method)
            .await;
    if !route.live() {
        return Err(None);
    }
    answer.map_err(|refused| {
        let message = refused
            .parts()
            .2
            .filter(|_| route.class == ApproverClass::App)
            .and_then(not_asked_text);
        let mut body = refused.body();
        if let Some(message) = message {
            body["error"]["message"] = json!(message);
        }
        Some(body)
    })
}

/// What a person at a paired desktop reads when nobody could be asked there, for the two
/// reasons that ordinary use brings up. Another reason has no text.
fn not_asked_text(reason: &str) -> Option<&'static str> {
    match reason {
        "no_key" => Some("The other computer doesn't have this app's approval key yet."),
        "not_connected" => {
            Some("Alfonso is disconnected on this computer. Try again when it reconnects.")
        }
        _ => None,
    }
}

/// The pairing roster read at admission, kept to find this computer's member id.
pub(crate) struct Roster(pub(crate) Option<Value>);

impl Roster {
    /// This computer's `fed-computer:` id from the roster's `self` member.
    fn this_member(&self) -> Option<String> {
        match self.0.as_ref().map(federation::ingress::decode_self_member) {
            Some(Lookup::Found(member)) => Some(member),
            _ => None,
        }
    }
}

const COMPUTERS_READ: &str = "callosum.computers_read";
/// How a summary names this computer when Connected Devices has no name for it.
const SENT_TO: &str = "the computer it was sent to";
/// How a summary names another computer that has no name.
const ANOTHER_COMPUTER: &str = "another computer";

/// Computers' display names by member id, as Connected Devices knows them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ComputerNames {
    /// The name in the reply's `self` entry, which is this computer.
    own: Option<String>,
    by_member: BTreeMap<String, String>,
}

impl ComputerNames {
    pub(crate) fn own_name(&self) -> Option<&str> {
        self.own.as_deref()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.by_member.is_empty()
    }

    /// The names by `fed-computer:` member id.
    pub(crate) fn by_member(&self) -> &BTreeMap<String, String> {
        &self.by_member
    }

    /// The computers a person means by `name`, written in any case.
    pub(crate) fn members_named(&self, name: &str) -> Vec<&str> {
        let name = name.trim().to_lowercase();
        self.by_member
            .iter()
            .filter(|(_, known)| known.to_lowercase() == name)
            .map(|(member, _)| member.as_str())
            .collect()
    }

    /// The name of the computer whose member id is `member`.
    pub(crate) fn name(&self, member: &str) -> Option<&str> {
        self.by_member.get(member).map(String::as_str)
    }

    /// This computer's name: found by the member id the pairing roster gives it,
    /// else the reply's `self` entry.
    fn this_computer(&self, roster: &Roster) -> Option<&str> {
        roster
            .this_member()
            .and_then(|member| self.name(&member))
            .or(self.own_name())
    }
}

/// Every computer's name from Connected Devices' `callosum.computers_read`, read
/// before `deadline`. A refusal (`fed_not_ready` before Connected Devices has its
/// identity) or no answer leaves every computer unnamed.
pub(crate) async fn read_computer_names(
    outbound: Option<&federation::OutboundClient>,
    deadline: tokio::time::Instant,
) -> ComputerNames {
    match read_computers(outbound, deadline).await {
        Ok(reply) => decode_computer_names(&reply),
        Err(_) => ComputerNames::default(),
    }
}

pub(crate) async fn read_computers(
    outbound: Option<&federation::OutboundClient>,
    deadline: tokio::time::Instant,
) -> Result<Value, federation::OutboundError> {
    federation::callosum_lookup(outbound, COMPUTERS_READ, deadline).await
}

/// Decode a `callosum.computers_read` reply,
/// `{"self":{"machine_id","fingerprint","name"?},"computers":[{"machine_id","fingerprint","name"?}]}`.
/// `fingerprint` is the 32 lowercase hex of the computer's `fed-computer:` member
/// id. A `name` is cleaned by [`sanitized`]; an entry whose `name` is missing, not a
/// string or empty once cleaned names nothing, as does an entry without a usable
/// fingerprint (except that the `self` entry still names this computer). A refusal
/// names nothing.
pub(crate) fn decode_computer_names(reply: &Value) -> ComputerNames {
    let mut names = ComputerNames::default();
    if reply.get("error").is_some() {
        return names;
    }
    let own = reply.get("self").into_iter().map(|entry| (entry, true));
    let others = reply
        .get("computers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|entry| (entry, false));
    for (entry, is_self) in own.chain(others) {
        let Some(name) = entry
            .get("name")
            .and_then(Value::as_str)
            .and_then(sanitized)
        else {
            continue;
        };
        if is_self {
            names.own = Some(name.clone());
        }
        let fingerprint = entry
            .get("fingerprint")
            .and_then(Value::as_str)
            .filter(|hex| {
                hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            });
        if let Some(fingerprint) = fingerprint {
            names
                .by_member
                .insert(format!("{MEMBER_ID_PREFIX}{fingerprint}"), name);
        }
    }
    names
}

/// Modules' display names by module id, as the daemon's `catalog.list` gives them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ModuleNames(BTreeMap<String, String>);

impl ModuleNames {
    /// The display name of the module whose id is `module_id`.
    pub(crate) fn name(&self, module_id: &str) -> Option<&str> {
        self.0.get(module_id).map(String::as_str)
    }
}

/// Every module's display name from the daemon's `catalog.list`, read before
/// `deadline`. A refusal or no answer leaves every module unnamed.
pub(crate) async fn read_module_names(
    outbound: Option<&federation::OutboundClient>,
    deadline: tokio::time::Instant,
) -> ModuleNames {
    let left = deadline
        .checked_duration_since(tokio::time::Instant::now())
        .filter(|left| !left.is_zero());
    let (Some(outbound), Some(left)) = (outbound, left) else {
        return ModuleNames::default();
    };
    match outbound
        .control_request(&json!({"op":"catalog.list"}), left)
        .await
    {
        Ok(reply) => decode_module_names(&reply),
        Err(_) => ModuleNames::default(),
    }
}

/// Decode a `catalog.list` reply, `{"modules":[{"module_id","display_name"?,…}]}`.
/// A `display_name` is cleaned by [`sanitized`]; an entry without a string
/// `module_id`, or whose name is missing or empty once cleaned, names nothing.
pub(crate) fn decode_module_names(reply: &Value) -> ModuleNames {
    let modules = reply.get("modules").and_then(Value::as_array);
    ModuleNames(
        modules
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let id = entry.get("module_id")?.as_str()?;
                let name = sanitized(entry.get("display_name")?.as_str()?)?;
                Some((id.to_owned(), name))
            })
            .collect(),
    )
}

/// `text` when the system prompt can show it: not empty, not padded, at
/// most 200 characters and free of invisible or control characters. Used for short
/// values with a fixed grammar (a plan tier, an allowance); names go through
/// [`sanitized`] instead.
fn shown(text: &str) -> Option<&str> {
    (!text.is_empty()
        && text.trim() == text
        && crate::operator_admission::valid_remove_summary(text))
    .then_some(text)
}

/// A name as one printable line: each character the daemon refuses in a summary
/// becomes a space, each run of whitespace becomes one space, and the ends are
/// trimmed. `None` when nothing is left.
pub(crate) fn sanitized(text: &str) -> Option<String> {
    let safe: String = text
        .chars()
        .map(|c| if is_display_safe_char(c) { c } else { ' ' })
        .collect();
    let line = safe.split_whitespace().collect::<Vec<_>>().join(" ");
    (!line.is_empty()).then_some(line)
}

/// What a name in a summary stands for, which decides how it is shortened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fill {
    /// A row, or what a permission covers.
    Row,
    Computer,
    /// Who holds a permission or whose account a change affects.
    Holder,
}

/// How many characters a row, computer or holder name is cut to when a summary is
/// too long, counting the closing "…".
const ROW_SHORT_CHARS: usize = 48;
const COMPUTER_SHORT_CHARS: usize = 32;
const HOLDER_SHORT_CHARS: usize = 32;

/// A summary sentence as its fixed words and the names between them. Only names are
/// ever shortened, so the fixed words always read whole.
#[derive(Default)]
pub(crate) struct Sentence(Vec<(Option<Fill>, String)>);

impl Sentence {
    pub(crate) fn words(mut self, text: &str) -> Self {
        self.0.push((None, text.to_owned()));
        self
    }

    pub(crate) fn name(mut self, fill: Fill, text: &str) -> Self {
        self.0.push((Some(fill), text.to_owned()));
        self
    }

    /// "on <computer>", or "on the computer it was sent to" without a name.
    fn on(self, computer: Option<&str>) -> Self {
        match computer {
            Some(name) => self.words("on ").name(Fill::Computer, name),
            None => self.words("on ").words(SENT_TO),
        }
    }

    /// Where a row change applies.
    fn place(self, reach: &Reach) -> Self {
        match reach {
            Reach::Sync | Reach::Copies => self.words("on all your computers"),
            Reach::Here(computer) => self.on(computer.as_deref()),
        }
    }

    fn chars(&self) -> usize {
        self.0.iter().map(|(_, text)| text.chars().count()).sum()
    }

    /// Cut every `fill` name longer than `width` characters to `width`.
    fn cut(&mut self, fill: Fill, width: usize) {
        for (part, text) in &mut self.0 {
            if *part == Some(fill) && text.chars().count() > width {
                *text = shortened(text, width);
            }
        }
    }

    /// The sentence within [`MAX_MANAGE_SUMMARY_CHARS`]. Past it, the row is cut to
    /// [`ROW_SHORT_CHARS`] and each computer to [`COMPUTER_SHORT_CHARS`], then the
    /// holder to [`HOLDER_SHORT_CHARS`], each step only while the sentence is still
    /// too long; last, the row is cut as far as it takes to fit.
    pub(crate) fn fit(mut self) -> String {
        let steps: [&[(Fill, usize)]; 2] = [
            &[
                (Fill::Row, ROW_SHORT_CHARS),
                (Fill::Computer, COMPUTER_SHORT_CHARS),
            ],
            &[(Fill::Holder, HOLDER_SHORT_CHARS)],
        ];
        for step in steps {
            if self.chars() <= MAX_MANAGE_SUMMARY_CHARS {
                break;
            }
            for &(fill, width) in step {
                self.cut(fill, width);
            }
        }
        let over = self.chars().saturating_sub(MAX_MANAGE_SUMMARY_CHARS);
        if over > 0 {
            let row = self
                .0
                .iter()
                .filter(|(part, _)| *part == Some(Fill::Row))
                .map(|(_, text)| text.chars().count())
                .max()
                .unwrap_or(0);
            self.cut(Fill::Row, row.saturating_sub(over).max(1));
        }
        let summary: String = self.0.into_iter().map(|(_, text)| text).collect();
        debug_assert!(summary.chars().count() <= MAX_MANAGE_SUMMARY_CHARS);
        summary
    }
}

/// `text` cut to `width` characters at a character boundary, ending in "…".
fn shortened(text: &str, width: usize) -> String {
    let kept: String = text.chars().take(width.saturating_sub(1)).collect();
    format!("{}…", kept.trim_end())
}

/// A row the way `connectors.list` names it, `name (label)`, or its id when nothing
/// else names it. Each part is cleaned by [`sanitized`].
pub(crate) fn row_text(words: Option<&RowWords>, id: &str) -> String {
    let named = words.filter(|words| words.named(id)).and_then(|words| {
        let name = sanitized(&words.name)?;
        Some(match words.label.as_deref().and_then(sanitized) {
            Some(label) => format!("{name} ({label})"),
            None => name,
        })
    });
    named
        .or_else(|| sanitized(id))
        .unwrap_or_else(|| "a saved sign-in or key".to_owned())
}

/// Where a row change applies.
#[derive(Debug, PartialEq, Eq)]
enum Reach {
    /// Every computer, through sync.
    Sync,
    /// Every computer that holds a copy of the login, which follows this row.
    Copies,
    /// This computer only, by its name when Connected Devices has one.
    Here(Option<String>),
}

/// Whether a row change reaches the row on every computer that holds it. `None`
/// means this computer only. A login never syncs, so at most one of `synced` (the
/// key is a synced name) and `shared_login` (paired computers hold copies of the
/// login through the home watch) is true.
fn reach(method: &str, synced: bool, shared_login: bool) -> Option<Reach> {
    match method {
        // The home watch publishes only active or needs-reauth logins, so a signed-out
        // login's copies are removed; a synced key's item carries no state.
        LOGOUT => shared_login.then_some(Reach::Copies),
        // An active login is back in the home watch, which gives each copy its state.
        REACTIVATE => shared_login.then_some(Reach::Copies),
        // The home watch carries the login's condition, which each copy stores.
        CLEAR_CONDITION => shared_login.then_some(Reach::Copies),
        // Sync deletes a synced key everywhere; a removed login leaves the home watch,
        // which removes its copies.
        REMOVE if synced => Some(Reach::Sync),
        REMOVE => shared_login.then_some(Reach::Copies),
        // A synced key's item carries its plan; a login copy keeps its own plan row.
        SET_PLAN => synced.then_some(Reach::Sync),
        // A synced key's item carries its cost setting and allowance.
        SET_CHARGE_BASIS => synced.then_some(Reach::Sync),
        _ => None,
    }
}

fn plan_tier(op: &AdminOpBody) -> Option<&str> {
    match op {
        AdminOpBody::SetPlan { plan_tier, .. } => plan_tier.as_deref(),
        _ => None,
    }
}

fn row_summary(op: &AdminOpBody, row: &str, words: Option<&RowWords>, reach: &Reach) -> String {
    let lead = |words: &str| Sentence::default().words(words).name(Fill::Row, row);
    let sentence = match op {
        AdminOpBody::Logout { .. } => lead("Sign out of ").words(" ").place(reach),
        AdminOpBody::Reactivate { .. } => lead("Turn on ").words(" again ").place(reach),
        AdminOpBody::ClearCondition { .. } => lead("Clear the problem reported for ")
            .words(" ")
            .place(reach),
        AdminOpBody::Remove { .. } if *reach == Reach::Sync => {
            lead("Delete ").words(" from all your computers. This can't be undone")
        }
        AdminOpBody::Remove { .. } => lead("Delete ")
            .words(" ")
            .place(reach)
            .words(". This can't be undone"),
        AdminOpBody::SetPlan {
            plan_tier: Some(tier),
            ..
        } => {
            let plan = words
                .and_then(|words| words.plan_name)
                .or_else(|| shown(tier))
                .unwrap_or("the chosen plan");
            lead("Set the plan for ")
                .words(&format!(" to {plan} "))
                .place(reach)
        }
        AdminOpBody::SetPlan { .. } => lead("Clear the plan for ").words(" ").place(reach),
        AdminOpBody::SetChargeBasis {
            charge_basis: Some(basis),
            allowance,
            ..
        } => {
            let basis = match basis {
                ChargeBasis::SubscriptionIncluded => "covered by your plan",
                ChargeBasis::MeteredApi => "paid per use",
            };
            let allowance = allowance
                .as_ref()
                .and_then(|allowance| {
                    Some(format!(
                        " with {} {} free each month",
                        shown(allowance.get("amount")?.as_str()?)?,
                        shown(allowance.get("unit")?.as_str()?)?
                    ))
                })
                .unwrap_or_default();
            lead("Count ")
                .words(&format!(" as {basis}{allowance} "))
                .place(reach)
        }
        AdminOpBody::SetChargeBasis { .. } => {
            lead("Clear the cost setting for ").words(" ").place(reach)
        }
        _ => lead("Change ").words(" ").place(reach),
    };
    sentence.words(".").fit()
}

/// "Keep <row> on <computer> only", and what that does on the person's other computers.
fn keep_summary(row: &str, this_computer: Option<&str>, reach: KeepHereReach) -> String {
    Sentence::default()
        .words("Keep ")
        .name(Fill::Row, row)
        .words(" ")
        .on(this_computer)
        .words(match reach {
            KeepHereReach::NothingSynced => " only.",
            KeepHereReach::DeletesCopies => " only, and delete it from your other computers.",
            KeepHereReach::OthersKeepTheirs => {
                " only. Your other computers keep their own keys of that name."
            }
        })
        .fit()
}

fn share_summary(row: &str) -> String {
    Sentence::default()
        .words("Share ")
        .name(Fill::Row, row)
        .words(" with all your computers.")
        .fit()
}

/// A permission holder's name, the same in a confirmation and beside the permission's
/// id on a paired device's `connectors.list` rows: an enrolled consumer's display name
/// (`stored`), else a module's display name from the daemon's `catalog.list`, cleaned
/// by [`sanitized`]. `None` when neither is known.
pub(crate) fn holder_name(
    principal_kind: &str,
    principal_id: &str,
    stored: Option<&str>,
    modules: &ModuleNames,
) -> Option<String> {
    stored.and_then(sanitized).or_else(|| {
        (principal_kind == "reserved")
            .then(|| modules.name(principal_id))
            .flatten()
            .and_then(sanitized)
    })
}

/// A holder without a name, shown by its principal id.
fn principal_text(principal_id: &str) -> String {
    sanitized(principal_id).unwrap_or_else(|| "an app".to_owned())
}

/// The label beside a permission's id on a paired device's `connectors.list` rows: the
/// holder's name from [`holder_name`], else its principal id, which is how a
/// confirmation names the holder too.
pub(crate) fn permission_label(holder: &PermissionHolder, modules: &ModuleNames) -> String {
    holder_name(
        &holder.principal_kind,
        &holder.principal_id,
        holder.label.as_deref(),
        modules,
    )
    .unwrap_or_else(|| principal_text(&holder.principal_id))
}

/// "Revoke a permission on <computer>: <label>.", where the label is the holder's
/// name as the permission list shows it: an enrolled consumer's display name, or a
/// module's display name from the daemon's catalog. Without one it reads "<principal
/// id> access to <subject>".
fn grant_summary(
    grant: &ReadGrant,
    holder: Option<&str>,
    subject: Option<&RowWords>,
    this_computer: Option<&str>,
) -> String {
    // A permission is a row of this vault's own grants, which sync never carries.
    let sentence = Sentence::default()
        .words("Revoke a permission ")
        .on(this_computer)
        .words(": ");
    let sentence = match holder.and_then(sanitized) {
        Some(label) => sentence.name(Fill::Holder, &label),
        None => {
            let principal = principal_text(&grant.principal_id);
            let sentence = sentence.name(Fill::Holder, &principal).words(" access to ");
            let named =
                |fallback: &str| sanitized(&grant.selector).unwrap_or_else(|| fallback.to_owned());
            match (&grant.operation, &grant.selector_kind) {
                (GrantOperation::AccountIdentity, _) => {
                    sentence.words("this computer's CortexKit account")
                }
                (_, SelectorKind::Exact) => {
                    sentence.name(Fill::Row, &row_text(subject, &grant.selector))
                }
                (_, SelectorKind::Category) => sentence
                    .words("every key in ")
                    .name(Fill::Row, &named("a group")),
                (_, SelectorKind::Audience) => sentence.name(Fill::Row, &named("an audience")),
            }
        }
    };
    sentence.words(".").fit()
}

/// One version of a synced name, as the same-name choice shows it: the computer
/// that saved it and when, never its value.
pub(crate) struct Version {
    /// The computer's name, or how the summary describes a computer with none.
    pub(crate) computer: String,
    pub(crate) saved_at_ms: i64,
    pub(crate) kept: bool,
}

/// A date as a person reads it, for example `14 Nov 2023`. The vault doesn't know
/// the person's time zone, so this is the UTC date with no time of day.
fn shown_date(at_ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(at_ms).map_or_else(
        || "an unknown date".to_owned(),
        |at| at.format("%-d %b %Y").to_string(),
    )
}

/// "Keep the copy of <row> saved on <computer> on <date> and replace the copy saved
/// on <computer>.", or "… and replace <N> other copies." when more than one is
/// replaced. The device lists every version on its own screen.
pub(crate) fn resolve_summary(row: &str, versions: &[Version]) -> String {
    let sentence = Sentence::default()
        .words("Keep the copy of ")
        .name(Fill::Row, row);
    let sentence = match versions.iter().find(|version| version.kept) {
        Some(kept) => sentence
            .words(" saved on ")
            .name(Fill::Computer, &kept.computer)
            .words(&format!(" on {}", shown_date(kept.saved_at_ms))),
        None => sentence,
    };
    let replaced: Vec<&Version> = versions.iter().filter(|version| !version.kept).collect();
    let sentence = match replaced.as_slice() {
        [one] => sentence
            .words(" and replace the copy saved on ")
            .name(Fill::Computer, &one.computer),
        more => sentence.words(&format!(" and replace {} other copies", more.len())),
    };
    sentence.words(".").fit()
}

#[cfg(test)]
#[path = "manage_phone_tests.rs"]
mod tests;
