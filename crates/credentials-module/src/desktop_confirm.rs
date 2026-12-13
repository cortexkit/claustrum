//! System prompts for trusted desktop operations and approvals without a phone signature.
use crate::secret_phone::{self, PhoneAnswer};
use credentials_core::{
    agent_secret::SecretError,
    store::{
        flow_entries::FlowPinCarryPlan, DesktopApprovalCheck, DesktopApprovalOp, DesktopBatchCheck,
        EncryptedStore,
    },
};
use serde_json::{json, Value};
use std::sync::Arc;
use subc_protocol::{
    error_codes,
    session::{OperatorConfirmReply, OperatorConfirmRequest},
    EnvelopeHeader, ErrorBody,
};

pub(crate) enum ConfirmFailure {
    Refused(ErrorBody),
    Unavailable(&'static str),
}

pub(crate) const BATCH_OP: &str = "secret.approve_batch";
pub(crate) use credentials_core::admin_approval::OPERATOR_CONFIRM_DEADLINE;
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

pub(crate) enum AdminConfirmRefusal {
    Declined(&'static str),
    Unavailable(String),
}

fn admin_confirmation_refusal(error: ErrorBody) -> AdminConfirmRefusal {
    let reason = error
        .detail
        .as_ref()
        .and_then(|d| d.get("reason"))
        .and_then(Value::as_str);
    let unavailable = match (error.code.as_str(), reason) {
        (error_codes::OPERATOR_DECLINED, Some("person")) => {
            return AdminConfirmRefusal::Declined("person");
        }
        (error_codes::OPERATOR_DECLINED, Some("backoff")) => {
            return AdminConfirmRefusal::Declined("backoff");
        }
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

#[async_trait::async_trait]
pub(crate) trait OperatorConfirmation: Send + Sync {
    async fn confirm(
        &self,
        request: OperatorConfirmRequest,
    ) -> Result<OperatorConfirmReply, ConfirmFailure>;
}

pub(crate) fn operation(method: &str, params: &Value) -> Option<DesktopApprovalOp> {
    match method {
        "secret.approve" => Some(DesktopApprovalOp::Secret),
        "manifest.approve" => Some(DesktopApprovalOp::Manifest),
        secret_phone::OP_ACCESS_APPROVE => Some(DesktopApprovalOp::Access),
        "secret.delete" if params.get("envelope_b64url").is_some() => {
            Some(DesktopApprovalOp::Delete)
        }
        _ => None,
    }
}

pub(crate) async fn serve(
    store: Arc<EncryptedStore>,
    daemon: Option<&dyn OperatorConfirmation>,
    route: EnvelopeHeader,
    method: &str,
    params: &Value,
) -> Option<PhoneAnswer> {
    let operation = operation(method, params)?;
    let clock = secret_phone::broker_action_clock();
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

    let request = OperatorConfirmRequest::new(checked.summary(), route.channel, route.epoch);
    if let Err(refusal) = require_confirmation(daemon, request, method).await {
        return Some(PhoneAnswer::Reply(refusal));
    }

    let clock = secret_phone::broker_action_clock();
    let result = tokio::task::spawn_blocking(move || store.commit_desktop_approval(checked, clock))
        .await
        .unwrap_or(Err(SecretError::StoreError));
    Some(secret_phone::answer(result))
}

pub(crate) async fn serve_batch(
    store: Arc<EncryptedStore>,
    daemon: Option<&dyn OperatorConfirmation>,
    route: EnvelopeHeader,
    params: &Value,
) -> PhoneAnswer {
    let clock = secret_phone::broker_action_clock();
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
    if let Err(refusal) = require_confirmation(daemon, request, BATCH_OP).await {
        return PhoneAnswer::Reply(refusal);
    }
    let clock = secret_phone::broker_action_clock();
    let result =
        tokio::task::spawn_blocking(move || store.commit_desktop_approval_batch(batch, clock))
            .await
            .unwrap_or(Err(SecretError::StoreError));
    secret_phone::answer(result)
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

pub(crate) async fn confirm_flow_pin_carry(
    daemon: Option<&dyn OperatorConfirmation>,
    (channel, epoch): (u16, u32),
    method: &str,
    plan: Option<FlowPinCarryPlan>,
) -> Option<FlowPinCarryPlan> {
    let plan = plan?;
    let request = OperatorConfirmRequest::new(plan.summary(), channel, epoch);
    confirm_desktop(daemon, request, method).await.ok()?;
    Some(plan)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DesktopConfirmRefusal {
    Declined {
        reason: String,
        retry_after_ms: Option<u64>,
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
            retry_after_ms: Some(delay),
            ..
        } = self
        {
            reply["error"]["retry_after_ms"] = json!(delay);
        }
        reply
    }
}

pub(crate) async fn confirm_desktop(
    daemon: Option<&dyn OperatorConfirmation>,
    request: OperatorConfirmRequest,
    method: &str,
) -> Result<(), DesktopConfirmRefusal> {
    let result = match daemon {
        Some(daemon) => daemon.confirm(request).await,
        None => Err(ConfirmFailure::Unavailable("unsupported_platform")),
    };
    let result = match result {
        Ok(reply) if reply.outcome == "confirmed" => Ok(()),
        Ok(_) => Err(DesktopConfirmRefusal::Unavailable("provider_error".into())),
        Err(error) => Err(confirmation_refusal(method, error)),
    };
    let outcome = if result.is_ok() {
        "confirmed"
    } else {
        "not_confirmed"
    };
    tracing::info!(target: "approvals", operation = method, outcome);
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
            }
        }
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
