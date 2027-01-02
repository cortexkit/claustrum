//! System prompts for trusted desktop operations and approvals without a phone signature.
use crate::{
    federation::OutboundClient,
    secret_delete_names::{is_display_safe_char, Cutoff},
    secret_phone::{self, PhoneAnswer},
};
use credentials_core::{
    agent_secret::SecretError,
    store::{
        DesktopApprovalBatch, DesktopApprovalCheck, DesktopApprovalOp, DesktopBatchCheck,
        EncryptedStore,
    },
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
    sync::Arc,
};
use subc_protocol::{
    error_codes,
    session::{OperatorConfirmKind, OperatorConfirmRequest},
    EnvelopeHeader, ErrorBody,
};

pub(crate) use claustrum_outbound::desktop_confirm::{
    AskedOver, ConfirmFailure, OperatorConfirmation,
};

pub(crate) const BATCH_OP: &str = "secret.approve_batch";
const MAX_CONFIRM_REASON_LEN: usize = 32;

/// A `ck auth` confirmation uses the admin refusal format, not a desktop reply body.
pub(crate) async fn confirm_admin(
    daemon: Option<&dyn OperatorConfirmation>,
    request: OperatorConfirmRequest,
) -> Result<(), AdminConfirmRefusal> {
    let Some(daemon) = daemon else {
        return Err(AdminConfirmRefusal::Unavailable(
            "unsupported_platform".into(),
        ));
    };
    match daemon.confirm(request).await {
        Ok(reply) if reply.outcome == "confirmed" => Ok(()),
        Err(ConfirmFailure::Unavailable("timeout")) => {
            Err(AdminConfirmRefusal::Unavailable("timeout".into()))
        }
        Err(ConfirmFailure::Refused(error)) => Err(admin_confirmation_refusal(error)),
        _ => Err(AdminConfirmRefusal::Unavailable("provider_error".into())),
    }
}

/// The service's word for a wrong password on Linux.
const WRONG_PASSWORD: &str = "not_authenticated";

/// How a question ended in a no.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decline {
    /// The person said no to this question.
    Now,
    /// The service had asked a moment before without a yes, so it didn't ask again. It names
    /// how long it waits until it does.
    Earlier { retry_after_ms: Option<u64> },
    /// Linux asked for this computer's password, and it was wrong.
    WrongPassword,
}

impl Decline {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Now => "person",
            Self::Earlier { .. } => "backoff",
            Self::WrongPassword => WRONG_PASSWORD,
        }
    }

    pub(crate) fn retry_after_ms(self) -> Option<u64> {
        match self {
            Self::Now | Self::WrongPassword => None,
            Self::Earlier { retry_after_ms } => retry_after_ms,
        }
    }

    /// The service's answer, if it asked and didn't get a yes.
    fn read(error: &ErrorBody) -> Option<Self> {
        if error.code != error_codes::OPERATOR_DECLINED {
            return None;
        }
        let detail = error.detail.as_ref()?;
        match detail.get("reason")?.as_str()? {
            "person" => Some(Self::Now),
            "backoff" => Some(Self::Earlier {
                retry_after_ms: detail.get("retry_after_ms").and_then(Value::as_u64),
            }),
            WRONG_PASSWORD => Some(Self::WrongPassword),
            _ => None,
        }
    }
}

pub(crate) enum AdminConfirmRefusal {
    Declined(Decline),
    Unavailable(String),
}

fn admin_confirmation_refusal(error: ErrorBody) -> AdminConfirmRefusal {
    let reason = error
        .detail
        .as_ref()
        .and_then(|d| d.get("reason"))
        .and_then(Value::as_str);
    if let Some(decline) = Decline::read(&error) {
        return AdminConfirmRefusal::Declined(decline);
    }
    let unavailable = match (error.code.as_str(), reason) {
        (
            error_codes::OPERATOR_DECLINED,
            Some(reason @ ("route_closed" | "caller_cancelled" | "module_closed")),
        ) => reason,
        (error_codes::OPERATOR_PRESENCE_UNAVAILABLE, Some(reason))
            if valid_presence_reason(reason) =>
        {
            reason
        }
        (error_codes::OPERATOR_SUMMARY_INVALID, _) => "summary_invalid",
        (error_codes::OPERATOR_REQUEST_NOT_PERMITTED, _) => "not_permitted",
        _ => "provider_error",
    };
    AdminConfirmRefusal::Unavailable(unavailable.to_owned())
}

fn valid_presence_reason(reason: &str) -> bool {
    (1..=MAX_CONFIRM_REASON_LEN).contains(&reason.len())
        && reason.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

#[cfg(test)]
#[test]
fn admin_presence_reason_accepts_32_ascii_letters_and_refuses_33() {
    for (reason, allowed) in [
        ("a".repeat(32), true),
        ("a".repeat(33), false),
        (String::new(), false),
        ("app_only\n".to_owned(), false),
    ] {
        let error = serde_json::from_value(json!({
            "code": error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
            "message": "test refusal",
            "detail": {"reason":reason},
        }))
        .unwrap();
        let AdminConfirmRefusal::Unavailable(mapped) = admin_confirmation_refusal(error) else {
            panic!("a presence refusal must be unavailable");
        };
        assert_eq!(
            mapped,
            if allowed {
                reason.as_str()
            } else {
                "provider_error"
            }
        );
    }
}

// The pinned protocol crate has no names yet for a question that only this computer may
// answer, nor for a person's answer to it. Only this file and
// `claustrum_outbound::desktop_confirm` know them.

/// Ask the service to put the question to the person at this computer only.
fn here_request(request: &OperatorConfirmRequest) -> Option<Value> {
    let mut request = serde_json::to_value(request).ok()?;
    request["answer_at"] = json!("this_computer");
    Some(request)
}

/// Whether the service says that a person confirmed at this computer. A phone's answer, a
/// confirmation without a person, and any reply that leaves one of them open are a no.
fn answered_here(reply: &Value) -> bool {
    *reply
        == json!({
            "op": "operator.confirm",
            "outcome": "confirmed",
            "answered_at": "this_computer",
            "interactive": true,
        })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HereRefusal {
    Declined(Decline),
    /// The person's account has no password, so "Verify it's you" can't check anything.
    PasswordMissing,
    Unavailable,
}

/// "Verify it's you", answered by a person at this computer and nowhere else.
pub(crate) async fn confirm_here(
    daemon: Option<&dyn OperatorConfirmation>,
    request: OperatorConfirmRequest,
    method: &str,
) -> Result<(), HereRefusal> {
    let result = match (daemon, here_request(&request)) {
        (Some(daemon), Some(request)) => daemon.confirm_here(request).await,
        _ => Err(ConfirmFailure::Unavailable("unsupported_platform")),
    };
    let result = match result {
        Ok(reply) if answered_here(&reply) => Ok(()),
        Ok(_) => Err(HereRefusal::Unavailable),
        Err(failure) => Err(match confirmation_refusal(method, failure) {
            DesktopConfirmRefusal::Declined {
                reason,
                retry_after_ms,
                ..
            } => HereRefusal::Declined(if reason == "backoff" {
                Decline::Earlier { retry_after_ms }
            } else {
                Decline::Now
            }),
            DesktopConfirmRefusal::Unavailable(reason) if reason == "account_without_password" => {
                HereRefusal::PasswordMissing
            }
            DesktopConfirmRefusal::Unavailable(_) | DesktopConfirmRefusal::Store => {
                HereRefusal::Unavailable
            }
        }),
    };
    log_outcome(method, result.is_ok());
    result
}

/// A declared operation can ask on this computer even where ordinary terminal questions
/// are restricted to the app. Keep ordinary admin questions undeclared.
pub(crate) async fn confirm_account_approval(
    daemon: Option<&dyn OperatorConfirmation>,
    summary: &str,
    channel: u16,
    epoch: u32,
) -> Result<(), AdminConfirmRefusal> {
    let mut request = OperatorConfirmRequest::new(summary, channel, epoch)
        .with_kind(Some(OperatorConfirmKind::Operation));
    request.operation = Some(crate::OP_ADMIN_OP.into());
    let answer = match (daemon, here_request(&request)) {
        (Some(daemon), Some(request)) => daemon.confirm_here(request).await,
        _ => Err(ConfirmFailure::Unavailable("unsupported_platform")),
    };
    let result = match answer {
        Ok(reply) if answered_here(&reply) => Ok(()),
        Err(ConfirmFailure::Refused(error)) => Err(admin_confirmation_refusal(error)),
        Err(ConfirmFailure::Unavailable(
            reason @ ("timeout" | "unsupported_platform" | "unsupported_service"),
        )) => Err(AdminConfirmRefusal::Unavailable(reason.into())),
        _ => Err(AdminConfirmRefusal::Unavailable("provider_error".into())),
    };
    log_outcome("admin.operator_sign", result.is_ok());
    result
}

fn log_outcome(method: &str, confirmed: bool) {
    let outcome = if confirmed {
        "confirmed"
    } else {
        "not_confirmed"
    };
    tracing::info!(target: "approvals", operation = method, outcome);
}

pub(crate) fn operation(method: &str, params: &Value) -> Option<DesktopApprovalOp> {
    match method {
        "secret.approve" => Some(DesktopApprovalOp::Secret),
        secret_phone::OP_ACCESS_APPROVE => Some(DesktopApprovalOp::Access),
        "secret.delete" if params.get("envelope_b64url").is_some() => {
            Some(DesktopApprovalOp::Delete)
        }
        _ => None,
    }
}

/// `fonso_names` looks up what people call the Fonsos with these ids. It's asked only when
/// the person is about to read an id, and with no transaction open.
pub(crate) async fn serve<Names>(
    store: Arc<EncryptedStore>,
    daemon: Option<&dyn OperatorConfirmation>,
    route: EnvelopeHeader,
    method: &str,
    params: &Value,
    outbound: Option<&OutboundClient>,
    fonso_names: impl FnOnce(BTreeSet<String>) -> Names,
) -> Option<PhoneAnswer>
where
    Names: Future<Output = HashMap<String, String>>,
{
    let operation = operation(method, params)?;
    if matches!(operation, DesktopApprovalOp::Secret) && params.get("digests").is_some() {
        return serve_signed(store, params).await;
    }
    let clock = secret_phone::approval_clock();
    let params = params.clone();
    let method_name = method.to_owned();
    let read = Arc::clone(&store);
    let check = tokio::task::spawn_blocking(move || {
        if !read.secret_desktop_confirm_enabled()? {
            return Ok(None);
        }
        let (envelope, card_ref) = secret_phone::parse_desktop_confirmation(&method_name, &params)?;
        read.check_desktop_approval(operation, envelope, card_ref, clock())
            .map(Some)
    })
    .await
    .unwrap_or(Err(SecretError::StoreError));
    let checked = match check {
        Ok(Some(DesktopApprovalCheck::Confirm(checked))) => checked,
        Ok(Some(DesktopApprovalCheck::Reply(reply))) => return Some(PhoneAnswer::Reply(reply)),
        Ok(None) => return None,
        Err(error) => return Some(secret_phone::answer(Err(error))),
    };

    let names = match checked.fonso() {
        Some(id) => fonso_names(BTreeSet::from([id.to_owned()])).await,
        None => HashMap::new(),
    };
    let late_from_ms = checked.late_from_ms();
    let cutoff = checked
        .elsewhere_computer()
        .map(|_| Cutoff::new(late_from_ms));
    let fonso_name = |id: &str| names.get(id).cloned();
    let request = |question| OperatorConfirmRequest::new(question, route.channel, route.epoch);
    let answer = if let Some(cutoff) = &cutoff {
        match cutoff.computers(outbound).await {
            Ok(roster) => {
                let question = checked.question_with_computer_label(
                    &fonso_name,
                    roster.as_ref(),
                    is_display_safe_char,
                );
                cutoff
                    .while_live(require_confirmation(daemon, request(question), method))
                    .await
                    .ok()
            }
            Err(_) => None,
        }
    } else {
        ask_while_it_counts(
            daemon,
            request(checked.question(&fonso_name)),
            method,
            late_from_ms,
        )
        .await
    };
    match answer {
        Some(Ok(())) => {}
        Some(Err(refusal)) => return Some(PhoneAnswer::Reply(refusal)),
        None => {
            if cutoff.is_some() {
                log_outcome(method, false);
            }
            let now = secret_phone::approval_clock()();
            let refusal = tokio::task::spawn_blocking(move || {
                store.refuse_late_desktop_approval(checked, now)
            })
            .await
            .unwrap_or(Err(SecretError::StoreError));
            return Some(secret_phone::answer(refusal));
        }
    }

    let clock = secret_phone::approval_clock();
    let result = tokio::task::spawn_blocking(move || {
        store.commit_desktop_approval(checked, || {
            let now = clock();
            if cutoff.as_ref().is_some_and(|cutoff| cutoff.is_late(now)) {
                now.max(late_from_ms)
            } else {
                now
            }
        })
    })
    .await
    .unwrap_or(Err(SecretError::StoreError));
    Some(secret_phone::answer(result))
}

/// Answer a `secret.approve` that carries `digests`: the app asked the person about the whole
/// card and signed it. The signature decides alone. Whatever is wrong with the call, it is
/// refused, and the vault never asks the person in its place.
async fn serve_signed(store: Arc<EncryptedStore>, params: &Value) -> Option<PhoneAnswer> {
    let clock = secret_phone::approval_clock();
    let params = params.clone();
    tokio::task::spawn_blocking(move || {
        if !store.secret_desktop_confirm_enabled()? {
            return Ok(None);
        }
        let approval = secret_phone::parse_signed_desktop_approval(&params)?;
        store.commit_signed_desktop_approval(&approval, clock)
    })
    .await
    .unwrap_or(Err(SecretError::StoreError))
    .transpose()
    .map(secret_phone::answer)
}

pub(crate) async fn serve_batch(
    store: Arc<EncryptedStore>,
    daemon: Option<&dyn OperatorConfirmation>,
    route: EnvelopeHeader,
    params: &Value,
) -> PhoneAnswer {
    let clock = secret_phone::approval_clock();
    let params = params.clone();
    let read = Arc::clone(&store);
    let check = tokio::task::spawn_blocking(move || {
        if !read.secret_desktop_confirm_enabled()? {
            return Err(SecretError::NotFound);
        }
        let items = secret_phone::parse_desktop_approval_batch(&params)?;
        read.check_desktop_approval_batch(items, clock())
    })
    .await
    .unwrap_or(Err(SecretError::StoreError));
    let batch = match check {
        Ok(DesktopBatchCheck::Confirm(batch)) => batch,
        Ok(DesktopBatchCheck::Reply(reply)) => return PhoneAnswer::Reply(reply),
        Err(error) => return secret_phone::answer(Err(error)),
    };
    let request = OperatorConfirmRequest::new(batch.summary(), route.channel, route.epoch);
    match ask_while_it_counts(daemon, request, BATCH_OP, batch.late_from_ms()).await {
        Some(Ok(())) => {}
        Some(Err(refusal)) => return PhoneAnswer::Reply(refusal),
        None => return PhoneAnswer::Reply(DesktopApprovalBatch::stale_reply()),
    }
    let clock = secret_phone::approval_clock();
    let result =
        tokio::task::spawn_blocking(move || store.commit_desktop_approval_batch(batch, clock))
            .await
            .unwrap_or(Err(SecretError::StoreError));
    secret_phone::answer(result)
}

/// Ask the person, but only as long as a yes would count. `None` when it no longer does: the
/// question was then withdrawn, or never asked because the time was over before.
async fn ask_while_it_counts(
    daemon: Option<&dyn OperatorConfirmation>,
    request: OperatorConfirmRequest,
    method: &str,
    late_from_ms: i64,
) -> Option<Result<(), Value>> {
    let clock = secret_phone::approval_clock();
    let late = crate::wall_deadline::reached(Some(clock_ms(late_from_ms)), || clock_ms(clock()));
    // The time comes first, because the first look at the other branch asks the person.
    // Dropping the unanswered question is what withdraws it.
    tokio::select! {
        biased;
        () = late => {
            log_outcome(method, false);
            None
        }
        answer = require_confirmation(daemon, request, method) => Some(answer),
    }
}

fn clock_ms(at_ms: i64) -> u64 {
    u64::try_from(at_ms).unwrap_or(0)
}

pub(crate) async fn require_confirmation(
    daemon: Option<&dyn OperatorConfirmation>,
    request: OperatorConfirmRequest,
    method: &str,
) -> Result<(), Value> {
    confirm_desktop(daemon, request, method)
        .await
        .map_err(DesktopConfirmRefusal::body)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DesktopConfirmRefusal {
    Declined {
        reason: String,
        retry_after_ms: Option<u64>,
        /// Linux asked for this computer's password, and it was wrong. Alfonso up to 0.7.0
        /// can't read a reply whose `reason` it doesn't know, so this stands beside it.
        wrong_password: bool,
    },
    Unavailable(String),
    Store,
}

impl DesktopConfirmRefusal {
    pub(crate) fn parts(&self) -> (&'static str, &'static str, Option<&str>) {
        match self {
            Self::Declined { reason, .. } => ("approval_declined", "permanent", Some(reason)),
            Self::Unavailable(reason) => ("approval_unavailable", "transient", Some(reason)),
            Self::Store => ("store_error", "transient", None),
        }
    }

    pub(crate) fn body(self) -> Value {
        let (code, class, reason) = self.parts();
        let mut reply = json!({"error": {"code": code, "class": class}});
        if let Some(reason) = reason {
            reply["error"]["reason"] = json!(reason);
        }
        if let Self::Declined {
            retry_after_ms,
            wrong_password,
            ..
        } = self
        {
            if let Some(delay) = retry_after_ms {
                reply["error"]["retry_after_ms"] = json!(delay);
            }
            if wrong_password {
                reply["error"]["check"] = json!(WRONG_PASSWORD);
            }
        }
        reply
    }
}

pub(crate) async fn confirm_desktop(
    daemon: Option<&dyn OperatorConfirmation>,
    request: OperatorConfirmRequest,
    method: &str,
) -> Result<(), DesktopConfirmRefusal> {
    confirm_asked_over(daemon, request, None, method).await
}

/// Like [`confirm_desktop`], with the route of a program in a terminal that called the
/// asking module.
pub(crate) async fn confirm_asked_over(
    daemon: Option<&dyn OperatorConfirmation>,
    request: OperatorConfirmRequest,
    asked_over: Option<AskedOver>,
    method: &str,
) -> Result<(), DesktopConfirmRefusal> {
    let result = match (daemon, asked_over) {
        (Some(daemon), Some(asked_over)) => daemon.confirm_asked_over(request, asked_over).await,
        (Some(daemon), None) => daemon.confirm(request).await,
        (None, _) => Err(ConfirmFailure::Unavailable("unsupported_platform")),
    };
    let result = match result {
        Ok(reply) if reply.outcome == "confirmed" => Ok(()),
        Ok(_) => Err(DesktopConfirmRefusal::Unavailable("provider_error".into())),
        Err(error) => Err(confirmation_refusal(method, error)),
    };
    log_outcome(method, result.is_ok());
    result
}

fn confirmation_refusal(method: &str, failure: ConfirmFailure) -> DesktopConfirmRefusal {
    let error = match failure {
        ConfirmFailure::Unavailable(reason) => {
            return DesktopConfirmRefusal::Unavailable(reason.into())
        }
        ConfirmFailure::Refused(error) => error,
    };
    let reason = error
        .detail
        .as_ref()
        .and_then(|body| body.get("reason"))
        .and_then(Value::as_str);
    match (error.code.as_str(), reason) {
        (
            error_codes::OPERATOR_DECLINED,
            Some(
                reason @ ("person" | "backoff" | "route_closed" | "caller_cancelled"
                | "module_closed"),
            ),
        ) => {
            let retry_after_ms = (reason == "backoff")
                .then(|| error.detail.as_ref()?.get("retry_after_ms")?.as_u64())
                .flatten();
            DesktopConfirmRefusal::Declined {
                reason: reason.into(),
                retry_after_ms,
                wrong_password: false,
            }
        }
        (error_codes::OPERATOR_DECLINED, Some(WRONG_PASSWORD)) => DesktopConfirmRefusal::Declined {
            reason: Decline::Now.reason().into(),
            retry_after_ms: None,
            wrong_password: true,
        },
        (error_codes::OPERATOR_PRESENCE_UNAVAILABLE, Some(reason))
            if valid_presence_reason(reason) =>
        {
            DesktopConfirmRefusal::Unavailable(reason.into())
        }
        (
            code @ (error_codes::OPERATOR_SUMMARY_INVALID
            | error_codes::OPERATOR_REQUEST_NOT_PERMITTED),
            _,
        ) => {
            tracing::warn!(target: "approvals", operation = method, code, "daemon refused the vault's confirmation request");
            DesktopConfirmRefusal::Store
        }
        _ => DesktopConfirmRefusal::Unavailable("provider_error".into()),
    }
}
