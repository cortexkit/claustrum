//! `manage.*`: a paired phone's changes to this vault's own sign-ins and keys.
//!
//! Each operation takes its Desktop counterpart's body without `v`, plus the row's
//! `incarnation` the person acted on. The effect is the counterpart's own code through
//! `AdminSurface::dispatch`; this layer adds the admission, the guards and one phone
//! confirmation. Checks run in this order and the first failure answers:
//!
//! 1. the method is a `manage.*` name (the route dispatcher sends it here);
//! 2. the caller is a phone (`ApproverClass::Phone`), else uniform `not_found`;
//! 3. the phone is in Callosum's pairing roster, read within `PHONE_OP_DEADLINE`;
//! 4. the route carries the `production` build mark;
//! 5. this computer's sync can exchange items;
//! 6. the body parses and carries no bearer;
//! 7. the target exists here, and `items` is present exactly for a synced name;
//! 8. a sign-in copy is refused with the computer that holds it;
//! 9. the row incarnation and reviewed set still match;
//! 10. the safety level's widening plan is computed (no level refuses these ops);
//! 11. the phone confirms, for the ops that prompt;
//! 12. the change applies in one transaction that checks the guards again.
//!
//! There is no forward to another vault: a copy's change is made on its home.

use std::future::Future;

use credentials_core::admin_ops::AdminOpBody;
use credentials_core::admin_widening::WideningEffects;
use credentials_core::agent_secret::SecretError;
use credentials_core::federation::ApproverClass;
use credentials_core::store::{ManageTarget, StoreOpError, SyncResolve, SyncResolveCandidate};
use serde_json::{json, Map, Value};
use subc_protocol::manifest::{ManagementOperation, ManagementOperationKind};
use subc_protocol::session::{OperatorConfirmKind, OperatorConfirmRequest};
use subc_protocol::EnvelopeHeader;

use crate::admin_surface::{AdminAdmission, AdminApplyError, AdminDispatch, AdminSurface};
use crate::federation::{self, ingress::PhoneCaller, Lookup};
use crate::operator_admission::{
    apply_refusal, decode_op, refusal, store_refusal, while_live, RouteEpochMap,
};

pub(crate) const LOGOUT: &str = "manage.logout";
pub(crate) const REMOVE: &str = "manage.remove";
pub(crate) const REACTIVATE: &str = "manage.reactivate";
pub(crate) const SET_PLAN: &str = "manage.set_plan";
pub(crate) const SET_CHARGE_BASIS: &str = "manage.set_charge_basis";
pub(crate) const CLEAR_CONDITION: &str = "manage.clear_condition";
pub(crate) const REVOKE_GRANT: &str = "manage.revoke_grant";
pub(crate) const SYNC_RESOLVE: &str = "manage.sync_resolve";

pub(crate) const OPS: [&str; 8] = [
    LOGOUT,
    REMOVE,
    REACTIVATE,
    SET_PLAN,
    SET_CHARGE_BASIS,
    CLEAR_CONDITION,
    REVOKE_GRANT,
    SYNC_RESOLVE,
];

/// Whether `method` is one of the phone's change operations. Every route that is
/// not a phone answers these with the uniform `not_found`.
pub(crate) fn is_op(method: &str) -> bool {
    OPS.contains(&method)
}

/// The titles the phone and desktop show when a person chooses a device's operations.
pub(crate) const TITLES: [(&str, &str); 8] = [
    (LOGOUT, "Sign out from the phone"),
    (REMOVE, "Remove a sign-in or key from the phone"),
    (REACTIVATE, "Turn a sign-in back on from the phone"),
    (SET_PLAN, "Set a plan from the phone"),
    (SET_CHARGE_BASIS, "Set how a key is charged from the phone"),
    (CLEAR_CONDITION, "Clear a sign-in problem from the phone"),
    (REVOKE_GRANT, "Remove access from the phone"),
    (SYNC_RESOLVE, "Keep one synced key copy from the phone"),
];

/// Add the eight `manage.*` mutations to the module's declared operations.
pub(crate) fn with_operations(
    mut operations: Vec<ManagementOperation>,
) -> Vec<ManagementOperation> {
    let described = [
        (
            LOGOUT,
            "Sign out of a sign-in held on this computer, after the phone confirms.",
        ),
        (
            REMOVE,
            "Delete a sign-in or key from this vault, after the phone confirms.",
        ),
        (
            REACTIVATE,
            "Turn a signed-out sign-in back on, after the phone confirms.",
        ),
        (
            SET_PLAN,
            "Set or clear the plan label of a sign-in or key from the phone.",
        ),
        (
            SET_CHARGE_BASIS,
            "Set how a saved key is charged from the phone.",
        ),
        (
            CLEAR_CONDITION,
            "Clear a sign-in problem, after the phone confirms.",
        ),
        (
            REVOKE_GRANT,
            "Remove a permission to use a sign-in or key, after the phone confirms.",
        ),
        (
            SYNC_RESOLVE,
            "Keep one version of a synced key, after the phone confirms.",
        ),
    ];
    operations.extend(described.map(|(name, description)| ManagementOperation {
        name: name.to_owned(),
        description: Some(description.to_owned()),
        kind: ManagementOperationKind::Mutate,
    }));
    operations
}

// THRESHOLD: bound the UTF-8 bytes of one phone confirmation summary.
pub(crate) const MAX_MANAGE_SUMMARY_BYTES: usize = 2048;

/// Serve one `manage.*` request on a phone route. `None` means the route was rebound
/// while the change waited, so nothing was applied and nothing is sent.
pub(crate) async fn serve(
    admin: &AdminSurface,
    phone: &PhoneCaller,
    header: EnvelopeHeader,
    request: &crate::ReadRequest,
    epochs: &RouteEpochMap,
) -> Option<Value> {
    let route = Route {
        channel: header.channel,
        epoch: header.epoch,
        epochs,
    };
    serve_on(admin, phone, &route, &request.method, &request.params).await
}

pub(crate) struct Route<'a> {
    pub(crate) channel: u16,
    pub(crate) epoch: u32,
    pub(crate) epochs: &'a RouteEpochMap,
}

impl Route<'_> {
    fn live(&self) -> bool {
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
    serve_with_roster(admin, phone, route, (method, params), (roster, deadline)).await
}

/// [`serve_on`] with the pairing roster read supplied by the caller, so tests can
/// script Callosum's answer.
pub(crate) async fn serve_with_roster(
    admin: &AdminSurface,
    phone: &PhoneCaller,
    route: &Route<'_>,
    (method, params): (&str, &Value),
    roster: (impl Future<Output = RosterReply>, tokio::time::Instant),
) -> Option<Value> {
    match admit(admin, phone, method, params, roster).await {
        Ok((change, roster)) => change.run(admin, phone, route, &roster).await,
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
    if !is_op(method) || phone.class != ApproverClass::Phone {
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
    if phone.peer_build.as_deref() != Some("production") {
        return Err(SecretError::PhoneNotAttested.body());
    }
    let store = std::sync::Arc::clone(admin.manage_store());
    let ready = tokio::task::spawn_blocking(move || store.sync_exchange_ready()).await;
    match ready {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            return Err(json!({"error":{"code":"sync_not_ready","class":"transient"}}))
        }
        _ => return Err(SecretError::StoreError.body()),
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
    Grant(String),
    Resolve {
        op: AdminOpBody,
        domain: String,
        name: String,
        keep: String,
        candidates: Vec<SyncResolveCandidate>,
    },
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
        _ => return None,
    })
}

impl Change {
    fn parse(method: &str, params: &Value) -> Option<Self> {
        let method = *OPS.iter().find(|op| **op == method)?;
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
                let candidates: Vec<SyncResolveCandidate> =
                    serde_json::from_value(object.get("candidates")?.clone()).ok()?;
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
            Some(items) => Some(serde_json::from_value(items.clone()).ok()?),
            None => None,
        };
        let mut body = object.clone();
        // Only the charge-basis counterpart names the incarnation in its own body.
        if shape.counterpart != "admin.set_charge_basis" {
            body.remove("incarnation");
        }
        body.insert("op".into(), json!(shape.counterpart));
        body.insert("v".into(), json!(shape.v));
        let op = decode_op(Value::Object(body))?;
        op.validate_sync_items().ok()?;
        Some(ChangeKind::Row {
            op,
            id,
            incarnation,
            items,
        })
    }

    /// Whether this change asks the phone before applying at every safety level.
    fn always_prompts(&self) -> bool {
        !matches!(self.method, SET_PLAN | SET_CHARGE_BASIS)
    }

    /// Steps 7 to 12.
    async fn run(
        self,
        admin: &AdminSurface,
        phone: &PhoneCaller,
        route: &Route<'_>,
        roster: &Roster,
    ) -> Option<Value> {
        let store = std::sync::Arc::clone(admin.manage_store());
        let actor = format!("operator_device:{}", phone.device().route_id());
        match self.kind {
            ChangeKind::Grant(ref id) => {
                let check = {
                    let (store, id) = (std::sync::Arc::clone(&store), id.clone());
                    tokio::task::spawn_blocking(move || store.credential_permission_visible(&id))
                        .await
                };
                match check {
                    Ok(Ok(true)) => {}
                    Ok(Ok(false)) => return Some(not_found()),
                    _ => return Some(SecretError::StoreError.body()),
                }
                let summary = grant_summary(id, roster);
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
                        Ok::<_, StoreOpError>((
                            store.sync_conflict_for(&domain, &name)?,
                            store.sync_box_owners()?,
                        ))
                    })
                    .await
                };
                let (conflict, owners) = match lookup {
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
                let versions: Vec<Version> = conflict
                    .candidates
                    .iter()
                    .map(|c| Version {
                        computer: match owners.get(&c.owner) {
                            Some(None) => roster.this_computer(),
                            Some(Some(fingerprint)) => format!("fed-computer:{fingerprint}"),
                            None => "another computer".to_owned(),
                        },
                        saved_at_ms: c.created_at_ms,
                        kept: c.item_id == *keep,
                    })
                    .collect();
                let summary = resolve_summary(name, &versions);
                if let Err(refused) = confirm(admin, route, self.method, summary).await {
                    return refused;
                }
                let ChangeKind::Resolve { op, .. } = self.kind else {
                    unreachable!("matched a resolve")
                };
                apply(admin, route, op, &actor, WideningEffects::new(), None).await
            }
            ChangeKind::Row { .. } => self.run_row(admin, route, roster, &actor).await,
        }
    }

    async fn run_row(
        self,
        admin: &AdminSurface,
        route: &Route<'_>,
        roster: &Roster,
        actor: &str,
    ) -> Option<Value> {
        let always_prompts = self.always_prompts();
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
                let synced = takes_items && store.credential_is_synced(&id)?;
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
        // Step 10: the access the counterpart would widen at this safety level.
        let plan = match admin.plan_phone_widening(&op).await {
            Ok(plan) => plan,
            Err(error) => return Some(store_refusal(&error)),
        };
        let effects = plan.map(|plan| plan.effects).unwrap_or_default();
        // Step 11: one prompt, which also covers the widening effects.
        if always_prompts || !effects.is_empty() {
            let scope = if synced {
                Scope::Everywhere
            } else {
                Scope::Here(roster.this_computer())
            };
            let summary = row_summary(&op, &id, &scope);
            if let Err(refused) = confirm(admin, route, method, summary).await {
                return refused;
            }
        }
        apply(admin, route, op, actor, effects, Some(incarnation)).await
    }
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
        AdminDispatch::Daemon(_) => Some(refusal("operator_op_not_allowed", "permanent")),
    }
}

/// The refusal for a login copy. It names the `fed-computer:` member that holds the
/// login, so the phone can send the change there.
fn home_elsewhere(home_member: &str) -> Value {
    json!({"error":{
        "code":"manage_home_elsewhere",
        "class":"permanent",
        "detail":{"home_computer":home_member},
    }})
}

/// Ask the phone once. `Err(None)` means the route was rebound while it waited.
async fn confirm(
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
    answer.map_err(|refused| Some(refused.body()))
}

/// The pairing roster read at admission, kept to name this computer in summaries.
pub(crate) struct Roster(pub(crate) Option<Value>);

impl Roster {
    /// This computer's `fed-computer:` id from the roster's `self` member, the way
    /// the phone knows it, or a plain description when the roster has none.
    fn this_computer(&self) -> String {
        match self.0.as_ref().map(federation::ingress::decode_self_member) {
            Some(Lookup::Found(member)) => member,
            _ => "this computer".to_owned(),
        }
    }
}

enum Scope {
    Everywhere,
    Here(String),
}

/// A label the system prompt can show: the id when it is short and free of
/// invisible or control characters, otherwise a description.
fn label(id: &str) -> String {
    if !id.is_empty() && id.trim() == id && crate::operator_admission::valid_remove_summary(id) {
        id.to_owned()
    } else {
        "a saved sign-in or key".to_owned()
    }
}

fn row_summary(op: &AdminOpBody, id: &str, scope: &Scope) -> String {
    let label = label(id);
    let place = match scope {
        Scope::Everywhere => "on all your computers".to_owned(),
        Scope::Here(computer) => format!("on {computer} only"),
    };
    match op {
        AdminOpBody::Logout { .. } => format!("Sign out of {label} {place}."),
        AdminOpBody::Reactivate { .. } => format!("Turn {label} back on {place}."),
        AdminOpBody::ClearCondition { .. } => {
            format!("Clear the problem reported for {label} {place}.")
        }
        AdminOpBody::Remove { .. } => match scope {
            Scope::Everywhere => format!(
                "Delete {label}. This removes the value from every computer and can't be undone."
            ),
            Scope::Here(computer) => {
                format!("Delete {label} from {computer} only. This can't be undone.")
            }
        },
        AdminOpBody::SetChargeBasis {
            charge_basis,
            allowance,
            ..
        } => {
            let basis = charge_basis
                .as_ref()
                .map_or("the catalog's charge basis", |basis| basis.as_str());
            let allowance = allowance
                .as_ref()
                .and_then(|allowance| {
                    Some(format!(
                        " with an allowance of {} {}",
                        allowance.get("amount")?.as_str()?,
                        allowance.get("unit")?.as_str()?
                    ))
                })
                .unwrap_or_default();
            format!("Charge {label} as {basis}{allowance} {place}.")
        }
        _ => format!("Change {label} {place}."),
    }
}

fn grant_summary(id: &str, roster: &Roster) -> String {
    format!(
        "Remove access permission {} on {}.",
        label(id),
        roster.this_computer()
    )
}

/// One version of a synced name, as the same-name choice shows it: who saved it
/// and when, never its value.
pub(crate) struct Version {
    pub(crate) computer: String,
    pub(crate) saved_at_ms: i64,
    pub(crate) kept: bool,
}

/// Name each version until the summary would pass [`MAX_MANAGE_SUMMARY_BYTES`], then drop
/// whole entries from the end until it ends with "and N more" and fits.
pub(crate) fn resolve_summary(name: &str, versions: &[Version]) -> String {
    let head = format!(
        "Keep one version of {} on all your computers and replace the others. Versions:",
        label(name)
    );
    let entries: Vec<String> = versions
        .iter()
        .map(|version| {
            let when = chrono::DateTime::from_timestamp_millis(version.saved_at_ms).map_or_else(
                || "an unknown time".to_owned(),
                |at| at.format("%Y-%m-%d %H:%M UTC").to_string(),
            );
            let kept = if version.kept { " (keep)" } else { "" };
            format!(" {} saved {when}{kept};", label(&version.computer))
        })
        .collect();
    let whole = format!("{head}{}", entries.concat());
    if whole.len() <= MAX_MANAGE_SUMMARY_BYTES {
        return whole;
    }
    for listed in (0..entries.len()).rev() {
        let summary = format!(
            "{head}{} and {} more.",
            entries[..listed].concat(),
            entries.len() - listed
        );
        if summary.len() <= MAX_MANAGE_SUMMARY_BYTES {
            return summary;
        }
    }
    format!("{head} {} versions.", entries.len())
}

#[cfg(test)]
#[path = "manage_phone_tests.rs"]
mod tests;
