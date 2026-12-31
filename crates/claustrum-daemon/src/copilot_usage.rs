use std::sync::Arc;

use credentials_core::engine::CopilotUsageError;
use credentials_core::store::{CopilotUsageTarget, GrantOperation};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::Principal;

use super::{map_store_error, ErrorBody, ReadError, ReadSurface, ScopedGrantCheck};
use crate::federation::ingress::ScopedCaller;
use crate::grant_revoke_wait::Deadline;

pub(crate) const OP: &str = "credential.copilot_usage";
pub(crate) const CAPABILITY: &str = "copilot-usage/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Params {
    credential_id: String,
}

fn refusal(code: ReadError) -> Value {
    json!({"error": ErrorBody { code, class: code.class() }})
}

pub(crate) async fn serve(
    surface: &Arc<ReadSurface>,
    caller: ScopedCaller,
    params: Params,
) -> Value {
    if !matches!(caller.as_ref(), Some(Principal::Reserved { module_id }) if module_id == "insula")
    {
        return refusal(ReadError::NotFound);
    }
    let deadline = Deadline::current();
    let barrier = surface.store().grant_revoke_barrier();
    let request = Arc::new((caller, params.credential_id));

    // Sample the row before authorization so a grant check cannot silently admit a
    // different login after a replacement. Don't disclose the lookup before auth.
    let store = Arc::clone(surface.store());
    let sample = Arc::clone(&request);
    let target = tokio::task::spawn_blocking(move || store.copilot_usage_target(&sample.1)).await;
    let check = |target: Option<CopilotUsageTarget>| {
        let surface = Arc::clone(surface);
        let request = Arc::clone(&request);
        async move {
            tokio::task::spawn_blocking(move || {
                let (caller, id) = request.as_ref();
                let auth = surface.authorize_scoped_as(
                    caller,
                    None,
                    id,
                    GrantOperation::Read,
                    ScopedGrantCheck::Use,
                )?;
                if auth.settings_read.is_some() {
                    return Err(ReadError::NotFound);
                }
                if let Some(target) = target {
                    let current = surface
                        .store()
                        .copilot_usage_target(id)
                        .map_err(|error| map_store_error(&error))?;
                    if current != target {
                        return Err(ReadError::NotFound);
                    }
                }
                Ok(())
            })
            .await
            .map_err(|_| ReadError::StoreError)?
        }
    };
    let pending =
        |result: &Result<(), ReadError>| matches!(result, Err(ReadError::GrantRevocationsPending));
    if let Err(code) = deadline.recheck(barrier, || check(None), pending).await {
        return refusal(code);
    }
    let target = match target {
        Ok(Ok(target)) => target,
        Ok(Err(error)) => return refusal(map_store_error(&error)),
        Err(_) => return refusal(ReadError::StoreError),
    };
    let answer = surface.engine.copilot_usage(target.clone()).await;
    if matches!(answer, Ok(_) | Err(CopilotUsageError::Provider)) {
        // A slow provider does not extend the life of either the grant or the login.
        if let Err(code) = deadline
            .recheck(barrier, || check(Some(target.clone())), pending)
            .await
        {
            return refusal(code);
        }
    }
    match answer {
        Ok(reading) => {
            let mut body = json!({
                "status": reading.response.status,
                "observed_at_ms": reading.observed_at_ms,
            });
            if let Some(usage) = reading.response.usage {
                body["usage"] = json!(usage);
            }
            body
        }
        Err(CopilotUsageError::Store(error)) => refusal(map_store_error(&error)),
        Err(CopilotUsageError::Provider) => refusal(ReadError::RefreshFailed),
        Err(CopilotUsageError::RateLimited(retry)) => {
            let mut body = refusal(ReadError::RateLimited);
            body["error"]["retry_after_ms"] = json!(retry);
            body
        }
    }
}
