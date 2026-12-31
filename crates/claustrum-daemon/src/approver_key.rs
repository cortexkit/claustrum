//! `approver.*`: the approval keys the vault keeps for this computer.
//!
//! The first key is for a computer that can't keep one itself. Nothing is signed with it
//! before a person has answered "Verify it's you" at this computer. The second one, the tap
//! key, is for everyday permissions, which need only a press. Only this computer's Alfonso
//! may call these operations. See the wire contract, "This computer's approval key in the
//! vault" and "The key for everyday permissions".

use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    agent_secret::MAX_ENVELOPE_ITEMS,
    federation::is_lower_hex_sha256,
    recovery_transfer::{decode_card_statement, Statement},
    store::{
        approver_key::{
            ApprovalText, CardEnvelope, FaultyPart, HeldApproverKey, HeldTapKey, LiftedDocuments,
            NewApproverKey, Reader, SignableText, TapRefusal, TapText, MAX_CARD_DIGESTS,
        },
        fleet_records::DesktopKeyChange,
    },
    StoreOpError,
};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::{session::OperatorConfirmRequest, EnvelopeHeader, Frame};
use tokio::sync::{mpsc, Notify};

use crate::{
    admin_surface::AdminSurface,
    blocking_task,
    callosum_fleet::{self, Callosum},
    desktop_confirm::{confirm_here, HereRefusal},
    federation::{OutboundClient, OutboundError},
    fonso_names::fonso_names,
    invalid_params,
    operator_admission::{admitted_bind, valid_remove_summary, OperatorBind},
    recovery_transfer::desktop_sign,
    route_result_frame,
    secret_delete_names::{is_display_safe_char, Cutoff},
    secret_phone::approval_clock,
    send_live_operator_frame, uniform_not_found, wrap_result, ModuleError, ReadSurface,
    RouteEpochs, RouteRequest,
};

#[cfg(test)]
#[path = "approver_key_tests.rs"]
pub(crate) mod tests;

pub(crate) const STATUS: &str = "approver.key_status";
pub(crate) const CREATE: &str = "approver.key_create";
pub(crate) const SIGN: &str = "approver.sign";
pub(crate) const TRANSFER_ALLOW: &str = "approver.transfer_allow";
pub(crate) const TRANSFER_ALLOW_CAPABILITY: &str = "vault-recovery-transfer-local/v1";
pub(crate) const DELETE: &str = "approver.key_delete";
pub(crate) const TAP_STATUS: &str = "approver.tap_key_status";
pub(crate) const TAP_CREATE: &str = "approver.tap_key_create";
pub(crate) const TAP_SIGN: &str = "approver.tap_sign";
pub(crate) const TAP_DELETE: &str = "approver.tap_key_delete";
/// `approver.sign` also signs a `fleet-deny-lift/v1` record, with `denies` beside it.
pub(crate) const LIFT_CAPABILITY: &str = "approver-sign-lift/v1";
/// The vault holds the second key, which signs everyday permissions without a question.
pub(crate) const TAP_CAPABILITY: &str = "approver-tap-key/v1";

const REGISTER: &str = "callosum.vault_approval_key_register";
const REMOVE: &str = "callosum.vault_approval_key_remove";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Status,
    Create,
    Sign,
    TransferAllow,
    Delete,
    TapStatus,
    TapCreate,
    TapSign,
    TapDelete,
}

impl Op {
    pub(crate) fn parse(method: &str) -> Option<Self> {
        match method {
            STATUS => Some(Self::Status),
            CREATE => Some(Self::Create),
            SIGN => Some(Self::Sign),
            TRANSFER_ALLOW => Some(Self::TransferAllow),
            DELETE => Some(Self::Delete),
            TAP_STATUS => Some(Self::TapStatus),
            TAP_CREATE => Some(Self::TapCreate),
            TAP_SIGN => Some(Self::TapSign),
            TAP_DELETE => Some(Self::TapDelete),
            _ => None,
        }
    }
}

/// Shared state of the operations and of the task that repeats a withdrawal.
#[derive(Default)]
pub(crate) struct Keeper {
    /// Making, registering and deleting the key happen one after the other. A question to
    /// the person never holds this.
    serial: tokio::sync::Mutex<()>,
    wake: Notify,
    #[cfg(test)]
    fixed_scalar: std::sync::OnceLock<[u8; 32]>,
    #[cfg(test)]
    fixed_tap_scalar: std::sync::OnceLock<[u8; 32]>,
    #[cfg(test)]
    pass_completed: Notify,
}

impl Keeper {
    /// Connected Devices may be reachable again.
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }

    fn new_key(&self) -> Result<NewApproverKey, StoreOpError> {
        #[cfg(test)]
        if let Some(scalar) = self.fixed_scalar.get() {
            return Ok(NewApproverKey::from_scalar_for_test(scalar));
        }
        NewApproverKey::generate()
    }

    fn new_tap_key(&self) -> Result<NewApproverKey, StoreOpError> {
        #[cfg(test)]
        if let Some(scalar) = self.fixed_tap_scalar.get() {
            return Ok(NewApproverKey::from_scalar_for_test(scalar));
        }
        NewApproverKey::generate()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignWire<'a> {
    input_b64url: &'a str,
    #[serde(borrow)]
    statements_b64url: Vec<&'a str>,
    #[serde(default, borrow, deserialize_with = "present")]
    payloads_b64url: Option<Vec<&'a str>>,
    #[serde(default, borrow, deserialize_with = "present")]
    envelope: Option<EnvelopeWire<'a>>,
    #[serde(default, borrow, deserialize_with = "present")]
    tap_statement_b64url: Option<&'a str>,
    #[serde(default, borrow, deserialize_with = "present")]
    denies: Option<Vec<DenyWire<'a>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyWire<'a> {
    record_b64url: &'a str,
    payload_b64url: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeWire<'a> {
    envelope_b64url: &'a str,
    #[serde(borrow)]
    statements_b64url: Vec<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TapSignWire<'a> {
    input_b64url: &'a str,
    statement_b64url: &'a str,
    payload_b64url: &'a str,
}

#[derive(Deserialize)]
struct TransferAllowCall {
    params: TransferAllowWire,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferAllowWire {
    statement_b64url: String,
}

fn tap_sign_params(params: &Value) -> Option<TapText> {
    if !params.is_object() {
        return None;
    }
    let wire = TapSignWire::deserialize(params).ok()?;
    let decode = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
    Some(TapText {
        input: decode(wire.input_b64url)?,
        statement: decode(wire.statement_b64url)?,
        payload: decode(wire.payload_b64url)?,
    })
}

/// An explicit null is not an absent member.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn sign_params(params: &Value) -> Option<ApprovalText> {
    if !params.is_object() {
        return None;
    }
    let wire = SignWire::deserialize(params).ok()?;
    let parts = wire.statements_b64url.len() + usize::from(wire.envelope.is_some());
    if wire.statements_b64url.is_empty() || parts > MAX_CARD_DIGESTS {
        return None;
    }
    let decode = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
    let decode_all = |texts: Vec<&str>| texts.into_iter().map(decode).collect::<Option<Vec<_>>>();
    Some(ApprovalText {
        input: decode(wire.input_b64url)?,
        statements: decode_all(wire.statements_b64url)?,
        payloads: match wire.payloads_b64url {
            Some(payloads) => Some(decode_all(payloads)?),
            None => None,
        },
        envelope: match wire.envelope {
            Some(part) => {
                if !(1..=MAX_ENVELOPE_ITEMS).contains(&part.statements_b64url.len()) {
                    return None;
                }
                Some(CardEnvelope {
                    envelope: decode(part.envelope_b64url)?,
                    statements: decode_all(part.statements_b64url)?,
                })
            }
            None => None,
        },
        tap_statement: match wire.tap_statement_b64url {
            Some(statement) => Some(decode(statement)?),
            None => None,
        },
        denies: match wire.denies {
            Some(denies) => {
                let documents = denies.into_iter().map(|deny| {
                    Some(LiftedDocuments {
                        record: decode(deny.record_b64url)?,
                        payload: decode(deny.payload_b64url)?,
                    })
                });
                Some(documents.collect::<Option<Vec<_>>>()?)
            }
            None => None,
        },
    })
}

fn is_transfer_sign(params: &Value) -> bool {
    params["statements_b64url"]
        .as_array()
        .is_some_and(|statements| {
            statements
                .iter()
                .filter_map(Value::as_str)
                .any(|encoded| decode_card_statement(encoded).is_ok())
        })
}

#[derive(Debug)]
enum Refusal {
    KeyMissing,
    NotSignable(Option<FaultyPart>),
    NotEveryday,
    Declined,
    PasswordMissing,
    PresenceUnavailable,
    RegistrationUnavailable,
    TransferApprovalsUnavailable,
    /// The fingerprint of the key that is registered instead, when Connected Devices names it.
    RegistrationRefused(Option<String>),
    Store,
}

impl From<StoreOpError> for Refusal {
    fn from(_: StoreOpError) -> Self {
        Self::Store
    }
}

impl Refusal {
    fn body(&self) -> Value {
        let (code, class) = match self {
            Self::KeyMissing => ("approver_key_missing", "permanent"),
            Self::NotSignable(_) => ("text_not_signable", "permanent"),
            Self::NotEveryday => ("not_everyday", "permanent"),
            Self::Declined => ("operator_declined", "permanent"),
            Self::PasswordMissing => ("account_password_missing", "permanent"),
            Self::PresenceUnavailable => ("operator_presence_unavailable", "transient"),
            Self::RegistrationUnavailable => ("approver_registration_unavailable", "transient"),
            Self::TransferApprovalsUnavailable => ("transfer_approvals_unavailable", "transient"),
            Self::RegistrationRefused(_) => ("approver_registration_refused", "permanent"),
            Self::Store => ("store_error", "transient"),
        };
        let mut body = json!({"error": {"code": code, "class": class}});
        let detail = match self {
            Self::RegistrationRefused(Some(fingerprint)) => json!({ "fingerprint": fingerprint }),
            Self::NotSignable(Some(FaultyPart::Record(index))) => json!({ "index": index }),
            Self::NotSignable(Some(FaultyPart::Envelope)) => json!({ "part": "envelope" }),
            _ => return body,
        };
        body["error"]["detail"] = detail;
        body
    }
}

/// Serve one call that arrived on the bind the CortexKit service marked as this computer's
/// Alfonso. The caller has already refused every other route.
pub(crate) async fn serve(
    op: Op,
    request: RouteRequest,
    writer: &mpsc::Sender<Frame>,
    surface: &Arc<ReadSurface>,
    admin: &AdminSurface,
    bind: &OperatorBind,
    routes: &Arc<RouteEpochs>,
) -> Result<(), ModuleError> {
    let header = request.header;
    let pending = request.pending_confirmation;
    let params = request.body.map_err(ModuleError::Json)?.params;
    let client = admin.home().outbound();
    let empty = params.as_object().is_some_and(serde_json::Map::is_empty);
    let reply = match op {
        Op::Status if empty => status(surface).await?,
        Op::Create if empty => create(surface, client).await?,
        Op::Delete if empty => delete(surface, client).await?,
        Op::TapStatus if empty => tap_status(surface).await?,
        Op::TapCreate if empty => tap_create(surface).await?,
        Op::TapDelete if empty => tap_delete(surface).await?,
        Op::TapSign => match tap_sign_params(&params) {
            Some(text) => tap_sign(surface, text).await?,
            None => return bad_params(writer, header).await,
        },
        Op::Sign | Op::TransferAllow => {
            let live = || admitted_bind(Some(bind), &routes.0, header, &params).is_some();
            if op == Op::TransferAllow
                && admitted_bind(Some(bind), &routes.0, header, &Value::Null).is_none()
            {
                return send_live_operator_frame(
                    writer,
                    header,
                    routes,
                    route_result_frame(header, uniform_not_found())?,
                )
                .await;
            }
            let ordinary = if op == Op::Sign && !is_transfer_sign(&params) {
                let Some(text) = sign_params(&params) else {
                    return bad_params(writer, header).await;
                };
                Some(text)
            } else {
                None
            };
            let transfer = if op == Op::TransferAllow {
                let Some(call) = request
                    .strict_body
                    .as_deref()
                    .and_then(|body| serde_json::from_slice::<TransferAllowCall>(body).ok())
                else {
                    return bad_params(writer, header).await;
                };
                decode_card_statement(&call.params.statement_b64url).ok()
            } else {
                None
            };
            let cancellation = pending.as_ref().map(|pending| pending.cancellation());
            let signing = async {
                match (transfer, ordinary, cancellation) {
                    (Some(statement), _, Some(cancellation)) => {
                        let routes = Arc::clone(routes);
                        let route_live = move || {
                            routes.matches(header.channel, header.epoch)
                                && cancellation.has_changed().is_ok()
                                && !*cancellation.borrow()
                        };
                        transfer_allow(surface, admin, header, statement, route_live, live).await
                    }
                    (None, Some(text), _) => sign(surface, admin, header, text, live).await,
                    _ => Ok(Err(Refusal::NotSignable(None))),
                }
            };
            let signed = match pending {
                Some(mut pending) => {
                    let signed = tokio::select! {
                        biased;
                        // Dropping the question withdraws it from the person's screen.
                        _ = pending.cancelled() => None,
                        signed = signing => Some(signed?),
                    };
                    // The caller may use the correlation again after the last frame.
                    drop(pending);
                    signed
                }
                None => Some(signing.await?),
            };
            match signed {
                Some(reply) => reply,
                None => {
                    let last = crate::cancelled_watch_frame(header)?;
                    return send_live_operator_frame(writer, header, routes, last).await;
                }
            }
        }
        _ => return bad_params(writer, header).await,
    };
    let reply = match reply {
        Ok(Some(reply)) => wrap_result(reply),
        Ok(None) => uniform_not_found(),
        Err(refusal) => wrap_result(refusal.body()),
    };
    let frame = route_result_frame(header, reply)?;
    send_live_operator_frame(writer, header, routes, frame).await
}

async fn bad_params(
    writer: &mpsc::Sender<Frame>,
    header: EnvelopeHeader,
) -> Result<(), ModuleError> {
    invalid_params(
        writer,
        header.ver,
        header.channel,
        header.epoch,
        header.corr,
        "invalid approval key parameters",
    )
    .await
}

/// A reply, a refusal, or `None` when the route may no longer be answered.
type Answer = Result<Option<Value>, Refusal>;

fn machine(surface: &ReadSurface) -> Option<String> {
    surface
        .fleet_record_guard()
        .map(|guard| guard.machine_id().to_owned())
}

async fn registered_key(
    surface: &Arc<ReadSurface>,
) -> Result<Result<Option<HeldApproverKey>, Refusal>, ModuleError> {
    let Some(machine) = machine(surface) else {
        return Ok(Ok(None));
    };
    let store = Arc::clone(surface.store());
    let key = blocking_task(move || store.approver_key(&machine)).await?;
    Ok(key
        .map(|key| key.filter(|key| key.registered))
        .map_err(Refusal::from))
}

fn held(public_key: &[u8]) -> Value {
    json!({"state": "held", "public_key_b64url": URL_SAFE_NO_PAD.encode(public_key)})
}

async fn status(surface: &Arc<ReadSurface>) -> Result<Answer, ModuleError> {
    Ok(registered_key(surface).await?.map(|key| {
        Some(match key {
            Some(key) => held(&key.public_key),
            None => json!({"state": "none"}),
        })
    }))
}

async fn create(
    surface: &Arc<ReadSurface>,
    client: Option<&OutboundClient>,
) -> Result<Answer, ModuleError> {
    // The key is bound to this computer, so one without an identity can't have it.
    let Some(machine) = machine(surface) else {
        return Ok(Err(Refusal::RegistrationUnavailable));
    };
    let _serial = surface.approver_key.serial.lock().await;
    let kept = Arc::clone(surface);
    let key = blocking_task(move || {
        let new = kept.approver_key.new_key()?;
        kept.store().keep_approver_key(&machine, new)
    })
    .await?;
    let key = match key {
        Ok(key) => key,
        Err(error) => return Ok(Err(error.into())),
    };
    let callosum = surface.fleet_carrier.callosum(client);
    // A destroyed key that is still listed would stand in the way of this one.
    let waiting = match withdraw(surface, &callosum).await? {
        Ok(waiting) => waiting,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // Also when the vault already has the key: that repairs a try that broke off.
    if let Err(refusal) = register(&callosum, &key, &waiting).await {
        // Another key has taken this one's place. The vault must stop offering its own as
        // this computer's approval key, also when its list hasn't caught up yet.
        if key.registered && matches!(refusal, Refusal::RegistrationRefused(Some(_))) {
            let unlisted = surface
                .fleet_carrier
                .change_desktop_key(surface, client, DesktopKeyChange::Remove)
                .await;
            if unlisted.get("error").is_some() {
                return Ok(Err(Refusal::RegistrationUnavailable));
            }
        }
        return Ok(Err(refusal));
    }
    let listed = surface
        .fleet_carrier
        .change_desktop_key(surface, client, DesktopKeyChange::Register(&key.public_key))
        .await;
    if listed.get("error").is_some() {
        let store = listed["error"]["code"] == "store_error";
        return Ok(Err(if store {
            Refusal::Store
        } else {
            Refusal::RegistrationUnavailable
        }));
    }
    Ok(Ok(Some(held(&key.public_key))))
}

async fn delete(
    surface: &Arc<ReadSurface>,
    client: Option<&OutboundClient>,
) -> Result<Answer, ModuleError> {
    let _serial = surface.approver_key.serial.lock().await;
    let store = Arc::clone(surface.store());
    let deleted =
        blocking_task(move || store.delete_approver_key(callosum_fleet::now_ms())).await?;
    if let Err(error) = deleted {
        return Ok(Err(error.into()));
    }
    // The key is gone whatever Connected Devices says. The task repeats what's left.
    let left = withdraw(surface, &surface.fleet_carrier.callosum(client)).await?;
    if !left.is_ok_and(|left| left.is_empty()) {
        surface.approver_key.wake();
    }
    Ok(Ok(Some(json!({"state": "none"}))))
}

async fn tap_status(surface: &Arc<ReadSurface>) -> Result<Answer, ModuleError> {
    let Some(machine) = machine(surface) else {
        return Ok(Ok(Some(json!({"state": "none"}))));
    };
    let store = Arc::clone(surface.store());
    let key = blocking_task(move || store.approver_tap_key(&machine)).await?;
    Ok(key
        .map(|key| Some(tap_held(key.as_ref())))
        .map_err(Refusal::from))
}

/// The key with the two parts of its registration that only the vault can make.
fn tap_held(key: Option<&HeldTapKey>) -> Value {
    let Some(key) = key else {
        return json!({"state": "none"});
    };
    let mut reply = held(&key.public_key);
    if let Some(registration) = &key.registration {
        reply["statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(&registration.statement));
        reply["tap_key_signature_b64url"] = json!(URL_SAFE_NO_PAD.encode(&registration.signature));
    }
    reply
}

/// Asks nobody and registers nothing: the key counts nowhere until the first approval key
/// has signed for it, and that signature takes the person's answer.
async fn tap_create(surface: &Arc<ReadSurface>) -> Result<Answer, ModuleError> {
    // The key is bound to this computer, so one without an identity can't have it.
    let Some(machine) = machine(surface) else {
        return Ok(Err(Refusal::RegistrationUnavailable));
    };
    let kept = Arc::clone(surface);
    let key = blocking_task(move || {
        let new = kept.approver_key.new_tap_key()?;
        kept.store().keep_approver_tap_key(&machine, new)?;
        kept.store().approver_tap_key(&machine)
    })
    .await?;
    Ok(key
        .map(|key| Some(tap_held(key.as_ref())))
        .map_err(Refusal::from))
}

/// Asks nobody: the person's press in Alfonso is the answer, and only for a permission that
/// needs no more than that.
async fn tap_sign(surface: &Arc<ReadSurface>, text: TapText) -> Result<Answer, ModuleError> {
    let Some(machine) = machine(surface) else {
        return Ok(Err(Refusal::KeyMissing));
    };
    let store = Arc::clone(surface.store());
    let now_ms = callosum_fleet::now_ms();
    let signed =
        blocking_task(move || store.sign_approver_tap_text(&machine, now_ms, &text)).await?;
    Ok(match signed {
        Ok(Ok(signature)) => Ok(Some(
            json!({"signature_b64url": URL_SAFE_NO_PAD.encode(signature)}),
        )),
        Ok(Err(refusal)) => Err(match refusal {
            TapRefusal::KeyMissing => Refusal::KeyMissing,
            TapRefusal::NotSignable => Refusal::NotSignable(None),
            TapRefusal::NotEveryday => Refusal::NotEveryday,
        }),
        Err(error) => Err(error.into()),
    })
}

async fn tap_delete(surface: &Arc<ReadSurface>) -> Result<Answer, ModuleError> {
    let store = Arc::clone(surface.store());
    let deleted = blocking_task(move || store.delete_approver_tap_key()).await?;
    Ok(deleted
        .map(|()| Some(json!({"state": "none"})))
        .map_err(Refusal::from))
}

async fn transfer_allow(
    surface: &Arc<ReadSurface>,
    admin: &AdminSurface,
    header: EnvelopeHeader,
    statement: Statement,
    route_live: impl Fn() -> bool + Send + Sync + 'static,
    live: impl Fn() -> bool,
) -> Result<Answer, ModuleError> {
    let refuse = |reason| match reason {
        desktop_sign::Refusal::NotSignable => Err(Refusal::NotSignable(None)),
        desktop_sign::Refusal::ApprovalsUnavailable => Err(Refusal::TransferApprovalsUnavailable),
        desktop_sign::Refusal::Store => Err(Refusal::Store),
        desktop_sign::Refusal::RouteClosed => Ok(None),
    };
    let Some(machine) = machine(surface) else {
        return Ok(Err(Refusal::NotSignable(None)));
    };
    let check = match desktop_sign::Check::begin(
        Arc::clone(&surface.recovery_transfer_peers),
        admin.home().outbound().cloned(),
        Arc::clone(surface.store()),
        machine,
        statement,
    )
    .await
    {
        Ok(check) => check,
        Err(reason) => return Ok(refuse(reason)),
    };
    if !live() {
        return Ok(Ok(None));
    }
    let question = OperatorConfirmRequest::new(check.question(), header.channel, header.epoch);
    if let Err(refusal) = confirm_here(admin.desktop_confirmation(), question, TRANSFER_ALLOW).await
    {
        return Ok(Err(match refusal {
            HereRefusal::Declined(_) => Refusal::Declined,
            HereRefusal::PasswordMissing => Refusal::PasswordMissing,
            HereRefusal::Unavailable => Refusal::PresenceUnavailable,
        }));
    }
    if !live() {
        return Ok(Ok(None));
    }
    let signed = check.sign(route_live).await;
    Ok(if live() {
        match signed {
            Ok(signed) => Ok(Some(json!({
                "envelope_b64url": signed.envelope_b64url,
                "signature_b64url": signed.signature_b64url,
            }))),
            Err(reason) => refuse(reason),
        }
    } else {
        Ok(None)
    })
}

async fn sign(
    surface: &Arc<ReadSurface>,
    admin: &AdminSurface,
    header: EnvelopeHeader,
    text: ApprovalText,
    live: impl Fn() -> bool,
) -> Result<Answer, ModuleError> {
    let key = match registered_key(surface).await? {
        Ok(Some(key)) => key,
        Ok(None) => return Ok(Err(Refusal::KeyMissing)),
        Err(refusal) => return Ok(Err(refusal)),
    };
    let Some(machine) = machine(surface) else {
        return Ok(Err(Refusal::KeyMissing));
    };
    let request = Arc::new(TextRequest {
        machine: machine.clone(),
        fingerprint: key.fingerprint,
        text,
    });
    let cutoff = match request.computer_cutoff(surface) {
        Ok(cutoff) => cutoff,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let roster = match &cutoff {
        Some(cutoff) => match cutoff.computers(admin.home().outbound()).await {
            Ok(roster) => roster,
            Err(_) => return Ok(Err(Refusal::NotSignable(None))),
        },
        None => None,
    };
    let mut text = match read_text(surface, &request, HashMap::new(), roster).await? {
        Ok(read) => read,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if !text.fonsos.is_empty() {
        let names = fonso_names(surface, admin.home().outbound(), &text.fonsos).await;
        if !names.is_empty() {
            text = match read_text(surface, &request, names, None).await? {
                Ok(read) => read,
                Err(refusal) => return Ok(Err(refusal)),
            };
        }
    }
    let text = text.text;
    // No `kind`: a named operation could be let through without a question.
    let question = OperatorConfirmRequest::new(text.question(), header.channel, header.epoch);
    let confirmation = confirm_here(admin.desktop_confirmation(), question, SIGN);
    let answer = match &cutoff {
        Some(cutoff) => match cutoff.while_live(confirmation).await {
            Ok(answer) => answer,
            Err(_) => return Ok(Err(Refusal::NotSignable(None))),
        },
        None => confirmation.await,
    };
    if let Err(refusal) = answer {
        return Ok(Err(match refusal {
            HereRefusal::Declined(_) => Refusal::Declined,
            HereRefusal::PasswordMissing => Refusal::PasswordMissing,
            HereRefusal::Unavailable => Refusal::PresenceUnavailable,
        }));
    }
    // The answer belongs to the Alfonso that asked. If its route closed meanwhile, nobody
    // is left who asked for a signature.
    if !live() {
        return Ok(Ok(None));
    }
    let store = Arc::clone(surface.store());
    let clock = approval_clock();
    let signed = blocking_task(move || match cutoff {
        Some(cutoff) if cutoff.is_late(clock()) => Err(Refusal::NotSignable(None)),
        Some(cutoff) => store
            .sign_approver_text_while_live(&machine, text, || !cutoff.is_late(clock()))?
            .map_err(|refused| Refusal::NotSignable(refused.part)),
        None => store
            .sign_approver_text(&machine, text)
            .map_err(Refusal::from),
    })
    .await?;
    Ok(match signed {
        Ok(Some(signed)) => {
            let mut reply = json!({"signature_b64url": URL_SAFE_NO_PAD.encode(signed.input)});
            if let Some(signature) = signed.tap_statement {
                reply["tap_signature_b64url"] = json!(URL_SAFE_NO_PAD.encode(signature));
            }
            Ok(Some(reply))
        }
        Ok(None) => Err(Refusal::KeyMissing),
        Err(refusal) => Err(refusal),
    })
}

struct TextRequest {
    machine: String,
    fingerprint: String,
    text: ApprovalText,
}

impl TextRequest {
    fn reader<'a>(
        &'a self,
        now_ms: i64,
        fonso_name: &'a dyn Fn(&str) -> Option<String>,
    ) -> Reader<'a> {
        Reader {
            machine: &self.machine,
            fingerprint: &self.fingerprint,
            now_ms: now_ms.max(0) as u64,
            local_time: &local_time,
            fonso_name,
        }
    }

    fn computer_cutoff(&self, surface: &ReadSurface) -> Result<Option<Cutoff>, Refusal> {
        let reader = self.reader(approval_clock()(), &|_| None);
        surface
            .store()
            .approver_text_computer_lookup(&reader, &self.text)
            // The final reader selects the label by decoding the same immutable bytes again.
            .map(|lookup| lookup.map(|(_, cutoff_ms)| Cutoff::new(cutoff_ms)))
            .map_err(|refused| Refusal::NotSignable(refused.part))
    }
}

struct ReadText {
    text: SignableText,
    /// The ids of the Fonsos that the question names.
    fonsos: BTreeSet<String>,
}

async fn read_text(
    surface: &Arc<ReadSurface>,
    request: &Arc<TextRequest>,
    names: HashMap<String, String>,
    computers_reply: Option<Value>,
) -> Result<Result<ReadText, Refusal>, ModuleError> {
    let surface = Arc::clone(surface);
    let request = Arc::clone(request);
    let clock = approval_clock();
    blocking_task(move || {
        let fonsos = RefCell::new(BTreeSet::new());
        let fonso_name = |id: &str| {
            fonsos.borrow_mut().insert(id.to_owned());
            names.get(id).cloned()
        };
        let reader = request.reader(clock(), &fonso_name);
        match surface.store().read_approver_text_with_computer_names(
            &reader,
            &request.text,
            computers_reply.as_ref(),
            is_display_safe_char,
        ) {
            Ok(Ok(text)) if valid_remove_summary(text.question()) => Ok(ReadText {
                text,
                fonsos: fonsos.into_inner(),
            }),
            Ok(Ok(_)) => Err(Refusal::NotSignable(None)),
            Ok(Err(refused)) => Err(Refusal::NotSignable(refused.part)),
            Err(error) => Err(error.into()),
        }
    })
    .await
}

/// In this computer's time zone, as the person's own clock shows it.
fn local_time(at_ms: i64) -> Option<chrono::NaiveDateTime> {
    // Recorded questions must not depend on where the tests run.
    #[cfg(test)]
    return credentials_core::test_support::approver_texts::local_time(at_ms);
    #[cfg(not(test))]
    chrono::DateTime::from_timestamp_millis(at_ms)
        .map(|at| at.with_timezone(&chrono::Local).naive_local())
}

// ---- Connected Devices ----------------------------------------------------------------

async fn register(
    callosum: &Callosum,
    key: &HeldApproverKey,
    being_withdrawn: &[String],
) -> Result<(), Refusal> {
    let reply = callosum
        .request(
            REGISTER,
            json!({"public_key_b64url": URL_SAFE_NO_PAD.encode(&key.public_key)}),
        )
        .await;
    match reply {
        Ok(reply) if reply["registered"] == true && reply["fingerprint"] == key.fingerprint => {
            Ok(())
        }
        Ok(_) => Err(Refusal::RegistrationUnavailable),
        Err(error) => Err(registration_refusal(&error, being_withdrawn)),
    }
}

fn registration_refusal(error: &OutboundError, being_withdrawn: &[String]) -> Refusal {
    let (code, detail) = match error {
        OutboundError::ModuleRefused { code, refusal, .. } => (
            code.as_str(),
            refusal
                .as_ref()
                .and_then(|body| body["detail"]["fingerprint"].as_str())
                .filter(|fingerprint| is_lower_hex_sha256(fingerprint)),
        ),
        OutboundError::Refused { code, .. } => (code.as_str(), None),
        OutboundError::Unavailable(_) => return Refusal::RegistrationUnavailable,
    };
    match (code, detail) {
        // The vault's own destroyed key is on its way out: trying again later helps.
        ("fed_approval_key_exists", Some(listed))
            if being_withdrawn.iter().any(|own| own == listed) =>
        {
            Refusal::RegistrationUnavailable
        }
        ("fed_approval_key_exists", listed) => {
            Refusal::RegistrationRefused(listed.map(str::to_owned))
        }
        ("fed_not_authorized" | "fed_bad_request", _) => Refusal::RegistrationRefused(None),
        _ => Refusal::RegistrationUnavailable,
    }
}

/// Whether Connected Devices no longer lists the key with this fingerprint.
async fn unregister(callosum: &Callosum, fingerprint: &str) -> bool {
    let reply = callosum
        .request(REMOVE, json!({"fingerprint": fingerprint}))
        .await;
    // `false` means that another key or none was listed, which is just as good.
    reply.is_ok_and(|reply| reply["removed"].is_boolean())
}

/// Ask Connected Devices to forget each destroyed key, and return the ones it hasn't yet.
async fn withdraw(
    surface: &Arc<ReadSurface>,
    callosum: &Callosum,
) -> Result<Result<Vec<String>, Refusal>, ModuleError> {
    let store = Arc::clone(surface.store());
    let waiting = match blocking_task(move || store.approver_key_withdrawals()).await? {
        Ok(waiting) => waiting,
        Err(error) => return Ok(Err(error.into())),
    };
    let mut left = Vec::new();
    for fingerprint in waiting {
        if !unregister(callosum, &fingerprint).await {
            left.push(fingerprint);
            continue;
        }
        let store = Arc::clone(surface.store());
        let done = fingerprint.clone();
        if blocking_task(move || store.finish_approver_key_withdrawal(&done))
            .await?
            .is_err()
        {
            left.push(fingerprint);
        }
    }
    Ok(Ok(left))
}

/// Repeat each withdrawal until Connected Devices has taken it.
pub(crate) async fn run_withdrawals(
    surface: Arc<ReadSurface>,
    client: Option<OutboundClient>,
    retry_interval: Duration,
) {
    loop {
        let left = {
            let _serial = surface.approver_key.serial.lock().await;
            let callosum = surface.fleet_carrier.callosum(client.as_ref());
            withdraw(&surface, &callosum).await
        };
        let retry = !matches!(left, Ok(Ok(left)) if left.is_empty());
        #[cfg(test)]
        surface.approver_key.pass_completed.notify_one();
        tokio::select! {
            () = surface.approver_key.wake.notified() => {},
            () = tokio::time::sleep(retry_interval), if retry => {},
        }
    }
}
