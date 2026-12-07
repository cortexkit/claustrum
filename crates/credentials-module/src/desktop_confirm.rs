//! Operator confirmation for unsigned, daemon-stamped desktop card answers.
use crate::secret_phone::{self, PhoneAnswer};
use credentials_core::{
    agent_secret::SecretError,
    store::{DesktopApprovalCheck, DesktopApprovalOp, DesktopBatchCheck, EncryptedStore},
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

    if let Some(refusal) = confirm(daemon, route, method, checked.summary()).await {
        return Some(refusal);
    }

    let clock = secret_phone::broker_action_clock();
    let result = tokio::task::spawn_blocking(move || store.commit_desktop_approval(checked, clock))
        .await
        .unwrap_or(Err(SecretError::StoreError));
    tracing::info!(target: "approvals", operation = method, outcome = "confirmed");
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
    if let Some(refusal) = confirm(daemon, route, BATCH_OP, batch.summary()).await {
        return refusal;
    }
    let clock = secret_phone::broker_action_clock();
    let result =
        tokio::task::spawn_blocking(move || store.commit_desktop_approval_batch(batch, clock))
            .await
            .unwrap_or(Err(SecretError::StoreError));
    tracing::info!(target: "approvals", operation = BATCH_OP, outcome = "confirmed");
    secret_phone::answer(result)
}

async fn confirm(
    daemon: Option<&dyn OperatorConfirmation>,
    route: EnvelopeHeader,
    method: &str,
    summary: &str,
) -> Option<PhoneAnswer> {
    let request = OperatorConfirmRequest::new(summary, route.channel, route.epoch);
    let result = match daemon {
        Some(daemon) => daemon.confirm(request).await,
        None => Err(ConfirmFailure::Unavailable("unsupported_platform")),
    };
    let refusal = match result {
        Ok(reply) if reply.outcome == "confirmed" => None,
        Ok(_) => Some(unavailable("provider_error")),
        Err(error) => Some(confirmation_refusal(method, error)),
    };
    if refusal.is_some() {
        tracing::info!(target: "approvals", operation = method, outcome = "not_confirmed");
    }
    refusal
}

fn unavailable(reason: &str) -> PhoneAnswer {
    PhoneAnswer::Reply(json!({"error": {
        "code": "approval_unavailable", "class": "transient", "reason": reason,
    }}))
}

fn confirmation_refusal(method: &str, failure: ConfirmFailure) -> PhoneAnswer {
    let error = match failure {
        ConfirmFailure::Unavailable(reason) => return unavailable(reason),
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
            let mut reply =
                json!({"code": "approval_declined", "class": "permanent", "reason": reason});
            if reason == "backoff" {
                if let Some(delay) = error
                    .detail
                    .as_ref()
                    .and_then(|body| body.get("retry_after_ms"))
                    .and_then(Value::as_u64)
                {
                    reply["retry_after_ms"] = json!(delay);
                }
            }
            PhoneAnswer::Reply(json!({"error": reply}))
        }
        (
            error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
            Some(
                reason @ ("no_presence"
                | "timeout"
                | "module_limit"
                | "queue_full"
                | "queue_wait"
                | "provider_stuck"
                | "unsupported_platform"
                | "provider_error"),
            ),
        ) => unavailable(reason),
        (
            code @ (error_codes::OPERATOR_SUMMARY_INVALID
            | error_codes::OPERATOR_REQUEST_NOT_PERMITTED),
            _,
        ) => {
            tracing::warn!(target: "approvals", operation = method, code, "daemon refused the vault's confirmation request");
            secret_phone::answer(Err(SecretError::StoreError))
        }
        _ => unavailable("provider_error"),
    }
}
