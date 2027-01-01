use crate::{
    access_cingulate::Cingulate,
    admin_surface::AdminSurface,
    blocking_task,
    federation::remote_read::{SecretForwardAnswer, SecretRoute},
    grant_revoke_wait::Deadline,
    read_surface::ReadSurface,
    secret_ports,
    secret_use::{
        is_program_input, sender_call, AgentUseAnswer, CardLookup, CardReadiness, UseAnswer,
    },
    supervisor_catalog::declares,
    ModuleError,
};
use credentials_core::store::{EncryptedStore, FleetCardMode, OwnCardLifetime};
use serde_json::Value;
use std::{future::Future, sync::Arc};
use subc_protocol::Principal;
use tokio::{
    sync::watch,
    time::{sleep_until, Instant},
};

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
    // A login reply can include sign-in control, and only the browser module gets logins.
    // Resolve its capability before authorizing a release, not while holding a reply with
    // the secret in it.
    let reads_sign_in = method == "secret.use"
        && matches!(principal, Some(Principal::Reserved { module_id }) if module_id == "cerebellum")
        && params["target"]["origin"].is_string()
        && secret_ports::read_catalog(admin.home().outbound())
            .await
            .as_ref()
            .is_some_and(browser_reads_sign_in);
    let mut call = LocalCall {
        admin,
        store: surface.store(),
        principal,
        method,
        params,
        readiness: CardReadiness {
            own: OwnCardLifetime::Unknown,
            fleet: FleetCardMode::Unknown,
            wait_for_shared_fleet: true,
        },
    };
    let mut answer = call.serve_when_ready(Deadline::current()).await?;
    if matches!(answer, AgentUseAnswer::SharedPaused)
        && surface.store().fleet_guard_waiting_for_first_book()
    {
        if !crate::callosum_fleet::Carrier::wait_for_first_book(surface.store()).await {
            return Ok(answer.into_reply());
        }
        answer = call.serve_when_ready(Deadline::current()).await?;
    }
    // Approvals may have been updated since the vault last read what it can show. The
    // refusal changed nothing, so the call is served again if it can show ports now.
    if matches!(&answer, AgentUseAnswer::Answer(UseAnswer::Reply(reply)) if secret_ports::unsupported_body(reply))
        && secret_ports::refresh(surface.store(), admin.home().outbound()).await
    {
        answer = call.serve(false).await?;
    }
    if answer.pending_queue()
        && matches!(principal, Some(Principal::Reserved { module_id }) if matches!(module_id.as_str(), "aft" | "cerebellum"))
    {
        answer = call.serve(true).await?;
    }
    let mut reply = answer.into_reply();
    if !reads_sign_in {
        if let UseAnswer::Reply(Value::Object(body)) = &mut reply {
            body.remove("sign_in");
        }
    }
    Ok(reply)
}

type Attempt = Result<Result<AgentUseAnswer, CardLookup>, ModuleError>;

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
    async fn serve_when_ready(
        &mut self,
        deadline: Deadline,
    ) -> Result<AgentUseAnswer, ModuleError> {
        let pending = |answer: &Attempt| matches!(answer, Ok(Ok(answer)) if answer.pending_queue());
        let mut writes = self.store.subscribe_writes();
        loop {
            let answer = deadline
                .recheck(
                    self.store.grant_revoke_barrier(),
                    || self.attempt(false),
                    pending,
                )
                .await?;
            match answer {
                Ok(AgentUseAnswer::WaitForSharedFleet(until)) => {
                    wait_for_fleet(&mut writes, until).await
                }
                Ok(answer) => return Ok(answer),
                Err(lookup) => self.look_up_card(lookup).await,
            }
        }
    }

    /// Make the call without waiting for the local queue. A newly observed shared pause can
    /// still defer the question. `fresh_card` asks without using any existing permission.
    async fn serve(&mut self, fresh_card: bool) -> Result<AgentUseAnswer, ModuleError> {
        let mut writes = self.store.subscribe_writes();
        loop {
            match self.attempt(fresh_card).await? {
                Ok(AgentUseAnswer::WaitForSharedFleet(until)) => {
                    wait_for_fleet(&mut writes, until).await
                }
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
            Ok(AgentUseAnswer::Answer(match method.as_str() {
                "secret.ssh_sign" if fresh_card => admin.serve_fresh_ssh_card(principal, &params),
                "secret.ssh_sign" => admin.serve_secret_ssh_sign(principal, &params),
                "secret.request_flow_approval" => admin.serve_flow_approval(principal, &params),
                _ => admin.serve_revoke_flow_grants(principal, &params),
            }))
        })
    }
}

/// The caller subscribes before it asks the store, so a pause that ends meanwhile still
/// wakes this wait.
/// The deadline belongs to the pause, not the call, so any retry has the same deadline.
async fn wait_for_fleet(writes: &mut watch::Receiver<()>, until: Instant) {
    tokio::select! {
        _ = sleep_until(until) => {}
        _ = writes.changed() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::{
        agent_secret::{deposit_plaintext, SecretMaterial, SecretPut},
        audit::{AuditCtx, AuditOp},
        secret::SecretBytes,
        test_support::secret_page,
    };
    use serde_json::json;
    use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};

    #[tokio::test(start_paused = true)]
    async fn a_retry_after_switching_to_fleet_must_check_support_before_filing_an_hour_card() {
        const COMPUTER: &str = "22222222222222222222222222222222";
        const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let (_, admin, store, db, _root) = crate::tests::scoped_rig_with_db(244);
        let admin = Arc::new(
            Arc::try_unwrap(admin)
                .ok()
                .unwrap()
                .with_fleet_machine(Some(COMPUTER)),
        );
        store
            .set_federation_self_member_audited(
                &format!("fed-computer:{COMPUTER}"),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .secret_put_audited(
                &SecretPut {
                    port: None,
                    name: "key".into(),
                    kind: "agent_api_key".into(),
                    host: Some("x.test".into()),
                    path_prefix: None,
                    location: Some("header:X-Api-Key".into()),
                    origin: None,
                    rules: None,
                    origins: None,
                    program: None,
                    r#use: None,
                    targets: None,
                    material_b64url: URL_SAFE_NO_PAD.encode(
                        deposit_plaintext(&SecretMaterial::ApiKey(SecretBytes::new(
                            b"vault-test-material-k8r4j6n2x9c5".to_vec(),
                        )))
                        .expose(),
                    ),
                },
                "operator",
            )
            .unwrap();
        let principal = |module_id: &str| Principal::Reserved {
            module_id: module_id.into(),
        };
        let stamp = ScopeStamp::new(principal("prefrontal-core"), "H", 1, ScopeKind::Head)
            .with_attributes(ScopeAttributes::new().with_agent_id(Some("agent-A".into())));
        let params = json!({"name":"key", "stamp":stamp,
            "target":{"scheme":"https","host":"x.test","path":"/build"}});
        let aft = principal("aft");
        let mut call = LocalCall {
            admin: &admin,
            store: &store,
            principal: Some(&aft),
            method: "secret.use",
            params: &params,
            readiness: CardReadiness {
                own: OwnCardLifetime::Unknown,
                fleet: FleetCardMode::Unknown,
                wait_for_shared_fleet: true,
            },
        };
        let Err(lookup @ CardLookup::OwnLifetime) = call.attempt(false).await.unwrap() else {
            panic!("a new caller-filed card must first learn its lifetime");
        };

        // The vault can switch while the capability lookup is outside the store transaction.
        secret_page::switched(&store, FLEET, true);
        call.look_up_card(lookup).await;
        assert!(
            matches!(
                call.attempt(false).await.unwrap(),
                Err(CardLookup::FleetMode)
            ),
            "the caller's card capability cannot let the vault file an unsupported fleet card"
        );
        let filed: i64 = rusqlite::Connection::open(db)
            .unwrap()
            .query_row("SELECT count(*) FROM secret_agent_cards", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            filed, 0,
            "no fleet card appears before its capability check"
        );
    }
}
