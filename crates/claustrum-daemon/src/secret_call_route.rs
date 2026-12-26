use crate::{
    admin_surface::AdminSurface,
    blocking_task,
    federation::remote_read::{SecretForwardAnswer, SecretRoute},
    grant_revoke_wait::{pending_body, Deadline},
    read_surface::ReadSurface,
    secret_ports,
    secret_use::{sender_call, UseAnswer},
    supervisor_catalog::declares,
    ModuleError,
};
use serde_json::Value;
use std::sync::Arc;
use subc_protocol::Principal;

/// What the browser module declares when it reads `sign_in` in the reply that releases a
/// login. An older one refuses a reply with a member it doesn't know, and the login with it.
const READS_SIGN_IN: &str = "saved-login-sign-in/v1";

/// Whether the installed browser module can read that a permission also covers signing in.
pub(crate) fn browser_reads_sign_in(catalog: &Value) -> bool {
    declares(catalog, "cerebellum", &[READS_SIGN_IN])
}

/// `secret.targets` for Code Tools: answered here, or by the vault holding the secrets.
pub(crate) async fn serve_secret_targets(
    surface: &Arc<ReadSurface>,
    principal: Option<&Principal>,
    params: &Value,
) -> Result<UseAnswer, ModuleError> {
    if let Some(call) = sender_call("secret.targets", principal, params) {
        // Malformed params are refused before they reach another computer.
        if !crate::secret_use::well_formed_targets(params) {
            return Ok(UseAnswer::InvalidParams);
        }
        match surface.remote().route_secret_call(call).await {
            SecretRoute::Answer(SecretForwardAnswer::Reply(reply)) => {
                return Ok(UseAnswer::Reply(reply))
            }
            SecretRoute::Answer(SecretForwardAnswer::InvalidParams) => {
                return Ok(UseAnswer::InvalidParams)
            }
            SecretRoute::Local => {}
        }
    }
    let store = Arc::clone(surface.store());
    let principal = principal.cloned();
    let params = params.clone();
    blocking_task(move || crate::secret_use::serve_targets(&store, principal.as_ref(), &params))
        .await
}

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
    // Before the switch to fleet permissions the module files the card itself. How long that
    // card may wait is decided when the request is made, so it is asked only then.
    if method == "secret.use" {
        let store = Arc::clone(surface.store());
        let principal = principal.cloned();
        let params = params.clone();
        let makes_card = blocking_task(move || {
            crate::secret_use::makes_own_card(
                &store,
                principal.as_ref(),
                &params,
                crate::federation::sync_status::wall_ms(),
            )
        })
        .await?;
        if makes_card {
            secret_ports::refresh_day_card_senders(surface.store(), admin.home().outbound()).await;
        }
    }
    let mut answer = Deadline::current()
        .recheck(surface.store().grant_revoke_barrier(), attempt, pending)
        .await;
    // Approvals may have been updated since the vault last read what it can show. The
    // refusal changed nothing, so the call is served again if it can show ports now.
    if matches!(&answer, Ok(UseAnswer::Reply(reply)) if secret_ports::unsupported_body(reply))
        && secret_ports::refresh(surface.store(), admin.home().outbound()).await
    {
        answer = attempt().await;
    }
    // A permission can be older than the browser module, which may have been put back to an
    // earlier version since. Nothing on its route says which version asks, and a list of
    // modules from an earlier look may be out of date, so the supervisor is asked now.
    // Without the member the browser only asks the person once more.
    if let Ok(UseAnswer::Reply(Value::Object(reply))) = &mut answer {
        if reply.contains_key("sign_in")
            && !secret_ports::read_catalog(admin.home().outbound())
                .await
                .as_ref()
                .is_some_and(browser_reads_sign_in)
        {
            reply.remove("sign_in");
        }
    }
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
