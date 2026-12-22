use crate::{
    admin_surface::AdminSurface,
    blocking_task,
    federation::remote_read::{SecretForwardAnswer, SecretRoute},
    grant_revoke_wait::{pending_body, Deadline},
    read_surface::ReadSurface,
    secret_use::{sender_call, UseAnswer},
    ModuleError,
};
use serde_json::Value;
use std::sync::Arc;
use subc_protocol::Principal;

/// Entry approvals and releases run locally. Agent-secret calls go to the
/// vault holding the secrets. Flow revocations also clear local entry approvals and grants.
pub(crate) async fn serve_secret_call(
    surface: &Arc<ReadSurface>,
    admin: &Arc<AdminSurface>,
    principal: Option<&Principal>,
    method: &str,
    params: &Value,
) -> Result<UseAnswer, ModuleError> {
    let route = match sender_call(method, principal, params) {
        Some(call) => surface.remote().route_secret_call(call).await,
        None => SecretRoute::Local,
    };
    match route {
        SecretRoute::Answer(SecretForwardAnswer::Reply(reply)) => {
            return Ok(UseAnswer::Reply(reply))
        }
        SecretRoute::Answer(SecretForwardAnswer::InvalidParams) => {
            return Ok(UseAnswer::InvalidParams)
        }
        SecretRoute::Local => {}
    }
    let pending = |answer: &Result<UseAnswer, ModuleError>| matches!(answer, Ok(UseAnswer::Reply(reply)) if pending_body(reply));
    let attempt = || {
        let admin = Arc::clone(admin);
        let principal = principal.cloned();
        let method = method.to_owned();
        let params = params.clone();
        blocking_task(move || match method.as_str() {
            "secret.use" => admin.serve_secret_use(principal.as_ref(), &params),
            "secret.ssh_sign" => admin.serve_secret_ssh_sign(principal.as_ref(), &params),
            "secret.request_flow_approval" => {
                admin.serve_flow_approval(principal.as_ref(), &params)
            }
            _ => admin.serve_revoke_flow_grants(principal.as_ref(), &params),
        })
    };
    let answer = Deadline::current()
        .recheck(surface.store().grant_revoke_barrier(), attempt, pending)
        .await;
    if pending(&answer)
        && matches!(principal, Some(Principal::Reserved { module_id }) if matches!(module_id.as_str(), "aft" | "cerebellum"))
    {
        let admin = Arc::clone(admin);
        let principal = principal.cloned();
        let params = params.clone();
        let ssh = method == "secret.ssh_sign";
        blocking_task(move || admin.serve_fresh_secret_card(principal.as_ref(), &params, ssh)).await
    } else {
        answer
    }
}
