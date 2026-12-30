use crate::{
    access_cingulate::Cingulate,
    admin_surface::AdminSurface,
    blocking_task,
    federation::remote_read::{SecretForwardAnswer, SecretRoute},
    grant_revoke_wait::{pending_body, Deadline},
    read_surface::ReadSurface,
    secret_ports,
    secret_use::{is_program_input, sender_call, CardLookup, CardReadiness, UseAnswer},
    supervisor_catalog::declares,
    ModuleError,
};
use credentials_core::store::{EncryptedStore, FleetCardMode, OwnCardLifetime};
use serde_json::Value;
use std::{future::Future, sync::Arc};
use subc_protocol::Principal;

/// What the browser module declares when it reads `sign_in` in the reply that releases a
/// login. An older one refuses a reply with a member it doesn't know, and the login with it.
const READS_SIGN_IN: &str = "saved-login-sign-in/v1";

/// Whether the installed browser module can read that a permission also covers signing in.
pub(crate) fn browser_reads_sign_in(catalog: &Value) -> bool {
    declares(catalog, "cerebellum", &[READS_SIGN_IN])
}

/// `secret.targets` for Agent Foundational Toolkit: answered here, or by the vault holding the secrets.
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
    if method == "secret.use" && is_program_input(params) {
        return admin.serve_secret_program_input(principal, params).await;
    }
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
    let mut call = LocalCall {
        admin,
        store: surface.store(),
        principal,
        method,
        params,
        readiness: CardReadiness {
            own: OwnCardLifetime::Unknown,
            fleet: FleetCardMode::Unknown,
        },
    };
    let mut answer = call.serve_when_ready(Deadline::current()).await;
    // Approvals may have been updated since the vault last read what it can show. The
    // refusal changed nothing, so the call is served again if it can show ports now.
    if matches!(&answer, Ok(UseAnswer::Reply(reply)) if secret_ports::unsupported_body(reply))
        && secret_ports::refresh(surface.store(), admin.home().outbound()).await
    {
        answer = call.serve(false).await;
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
    if matches!(&answer, Ok(UseAnswer::Reply(reply)) if pending_body(reply))
        && matches!(principal, Some(Principal::Reserved { module_id }) if matches!(module_id.as_str(), "aft" | "cerebellum"))
    {
        call.serve(true).await
    } else {
        answer
    }
}

type Attempt = Result<Result<UseAnswer, CardLookup>, ModuleError>;

/// A secret call that this vault serves itself. It is attempted again whenever something had to
/// be found out first, and every attempt repeats every check.
struct LocalCall<'a> {
    admin: &'a Arc<AdminSurface>,
    store: &'a EncryptedStore,
    principal: Option<&'a Principal>,
    method: &'a str,
    params: &'a Value,
    /// Each answer is used only within this call, including retries after the revoke wait.
    readiness: CardReadiness,
}

impl LocalCall<'_> {
    /// Make the call. While accepted removals of permissions haven't been applied yet, wait for
    /// them until `deadline`.
    async fn serve_when_ready(&mut self, deadline: Deadline) -> Result<UseAnswer, ModuleError> {
        let pending = |answer: &Attempt| matches!(answer, Ok(Ok(UseAnswer::Reply(reply))) if pending_body(reply));
        loop {
            let answer = deadline
                .recheck(
                    self.store.grant_revoke_barrier(),
                    || self.attempt(false),
                    pending,
                )
                .await?;
            match answer {
                Ok(answer) => return Ok(answer),
                Err(lookup) => self.look_up_card(lookup).await,
            }
        }
    }

    /// Make the call without waiting. `fresh_card` asks for a new approval without using any
    /// permission.
    async fn serve(&mut self, fresh_card: bool) -> Result<UseAnswer, ModuleError> {
        loop {
            match self.attempt(fresh_card).await? {
                Ok(answer) => return Ok(answer),
                Err(lookup) => self.look_up_card(lookup).await,
            }
        }
    }

    /// The transaction that asked for readiness has ended without creating a card.
    async fn look_up_card(&mut self, lookup: CardLookup) {
        let outbound = self.admin.home().outbound();
        match lookup {
            CardLookup::OwnLifetime => {
                let module = match self.principal {
                    Some(Principal::Reserved { module_id }) => module_id,
                    _ => "",
                };
                self.readiness.own = secret_ports::own_card_lifetime(outbound, module).await;
            }
            CardLookup::FleetMode => {
                self.readiness.fleet = match outbound {
                    Some(outbound)
                        if Box::pin(Cingulate::new(outbound).grant_hour_ready()).await =>
                    {
                        FleetCardMode::GrantHour
                    }
                    _ => FleetCardMode::Old,
                };
            }
        }
    }

    fn attempt(&self, fresh_card: bool) -> impl Future<Output = Attempt> + use<> {
        let admin = Arc::clone(self.admin);
        let principal = self.principal.cloned();
        let method = self.method.to_owned();
        let params = self.params.clone();
        let readiness = self.readiness;
        blocking_task(move || {
            let principal = principal.as_ref();
            if method == "secret.use" {
                return admin.serve_secret_use(principal, &params, fresh_card, readiness);
            }
            Ok(match method.as_str() {
                "secret.ssh_sign" if fresh_card => admin.serve_fresh_ssh_card(principal, &params),
                "secret.ssh_sign" => admin.serve_secret_ssh_sign(principal, &params),
                "secret.request_flow_approval" => admin.serve_flow_approval(principal, &params),
                _ => admin.serve_revoke_flow_grants(principal, &params),
            })
        })
    }
}
