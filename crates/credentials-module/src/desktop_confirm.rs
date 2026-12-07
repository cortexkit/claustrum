//! System prompts for trusted desktop operations and approvals without a phone signature.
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
    let result = match daemon {
        Some(daemon) => daemon.confirm(request).await,
        None => Err(ConfirmFailure::Unavailable("unsupported_platform")),
    };
    let result = match result {
        Ok(reply) if reply.outcome == "confirmed" => Ok(()),
        Ok(_) => Err(unavailable("provider_error")),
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

fn unavailable(reason: &str) -> Value {
    json!({"error": {
        "code": "approval_unavailable", "class": "transient", "reason": reason,
    }})
}

fn confirmation_refusal(method: &str, failure: ConfirmFailure) -> Value {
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
            json!({"error": reply})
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
            SecretError::StoreError.body()
        }
        _ => unavailable("provider_error"),
    }
}
