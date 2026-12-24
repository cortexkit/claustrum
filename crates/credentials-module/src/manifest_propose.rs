//! Read-only proposal checks followed by one deadline-admitted store transaction.

use std::{sync::Arc, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    agent_policy::valid_app_slug,
    gh_manifest::validate_installation_permissions,
    http::ReqwestTransport,
    oauth::OAuthCredential,
    refresh_adapters::{
        github_app::{check_github_repository, GithubRepositoryCheck},
        HttpTransport,
    },
    store::{
        BotGrantProposalOutcome, EncryptedStore, GhManifestProposalError, GhManifestProposalInput,
        SecretHomeRole,
    },
};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::Principal;
use tokio::time::Instant;

use crate::{
    access_cingulate::file_bot_grant_proposal,
    federation::OutboundClient,
    manifest_identity::{check_identity, EntorhinalIdentity, GithubIdentitySource},
    recovery_passkey_phone::PhoneRequests,
};

pub const OP_PROPOSE_BINDING: &str = "manifest.propose_binding";
pub const PROPOSE_DEADLINE: Duration = Duration::from_secs(60);
const AGENT_ID_LENGTH_LIMIT: usize = 128;
const REPO_PART_LENGTH_LIMIT: usize = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    agent_id: String,
    app_id: i64,
    app_slug: String,
    repo: String,
}

impl Params {
    fn valid(&self) -> bool {
        valid_bot(&self.agent_id, self.app_id, &self.app_slug) && valid_repo(&self.repo)
    }
}

fn valid_bot(agent_id: &str, app_id: i64, app_slug: &str) -> bool {
    (1..=AGENT_ID_LENGTH_LIMIT).contains(&agent_id.len())
        && agent_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        && app_id > 0
        && valid_app_slug(app_slug)
}

fn valid_repo(repo: &str) -> bool {
    let part = |s: &str| {
        (1..=REPO_PART_LENGTH_LIMIT).contains(&s.len())
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    repo.split_once('/')
        .is_some_and(|(owner, name)| part(owner) && part(name))
}

pub enum ProposeAnswer {
    Reply(Value),
    InvalidParams,
}

fn refusal(code: &str, class: &str) -> ProposeAnswer {
    ProposeAnswer::Reply(json!({"error":{"code":code,"class":class}}))
}

fn store_refusal(error: GhManifestProposalError) -> ProposeAnswer {
    use GhManifestProposalError as Error;
    match error {
        Error::NotFound => refusal("not_found", "permanent"),
        Error::AppNotInstalled => refusal("not_installed", "permanent"),
        Error::InstallationUnusable => refusal("installation_unusable", "permanent"),
        Error::IdentityMismatch => refusal("identity_mismatch", "permanent"),
        Error::AlreadyBound {
            version,
            manifest_sha256,
        } => ProposeAnswer::Reply(json!({
            "error":{"code":"already_bound","class":"permanent","version":version,"manifest_sha256":manifest_sha256}
        })),
        Error::OneTapDisabled => refusal("one_tap_disabled", "transient"),
        Error::ManifestSetupIncomplete => refusal("manifest_setup_incomplete", "permanent"),
        Error::BoundToOtherAgent => refusal("bound_to_other_agent", "permanent"),
        Error::HolderNotBound => refusal("holder_not_bound", "permanent"),
        Error::FleetUnnamed => refusal("fleet_unnamed", "transient"),
        Error::RepositoryPendingOtherAgent => {
            refusal("repository_pending_other_agent", "permanent")
        }
        Error::RepositoryUnsupported => refusal("repository_unsupported", "permanent"),
        Error::GrantsMode => refusal("grants_mode", "permanent"),
        Error::StaleBase => refusal("stale_base", "transient"),
        Error::NotReproducible => refusal("not_reproducible", "permanent"),
        Error::GithubUnavailable => refusal("github_unavailable", "transient"),
        Error::GrantRevocationsPending => refusal(crate::grant_revoke_wait::PENDING, "transient"),
        Error::StoreError => refusal("store_error", "transient"),
    }
}

fn is_plexus(principal: Option<&Principal>) -> bool {
    matches!(principal, Some(Principal::Reserved { module_id }) if module_id == "plexus")
}

fn preflight(
    store: &EncryptedStore,
    principal: Option<&Principal>,
    params: &Value,
) -> Result<Params, ProposeAnswer> {
    if !is_plexus(principal) {
        return Err(refusal("not_found", "permanent"));
    }
    if !params.is_object() {
        return Err(ProposeAnswer::InvalidParams);
    }
    let params: Params =
        serde_json::from_value(params.clone()).map_err(|_| ProposeAnswer::InvalidParams)?;
    if !params.valid() {
        return Err(ProposeAnswer::InvalidParams);
    }
    match store.secret_home_role() {
        SecretHomeRole::Remote { .. } | SecretHomeRole::RemoteSetupIncomplete { .. } => {
            return Err(refusal("not_found", "permanent"))
        }
        SecretHomeRole::StoreError => return Err(refusal("store_error", "transient")),
        SecretHomeRole::Single | SecretHomeRole::Home { .. } => {}
    }
    store
        .check_binding_proposal_setup()
        .map_err(store_refusal)?;
    Ok(params)
}

/// After `ck auth github-app create` confirms installation, Service Connections uses
/// this route to propose the installed App's repositories in either authorization mode.
pub async fn serve(
    store: Arc<EncryptedStore>,
    outbound: Option<&OutboundClient>,
    phone: &Arc<PhoneRequests>,
    machine: Option<&str>,
    principal: Option<&Principal>,
    params: &Value,
) -> ProposeAnswer {
    let deadline = Instant::now() + PROPOSE_DEADLINE;
    let admission_store = Arc::clone(&store);
    let principal = principal.cloned();
    let params = params.clone();
    let params = match tokio::task::spawn_blocking(move || {
        preflight(&admission_store, principal.as_ref(), &params)
    })
    .await
    {
        Ok(Ok(params)) => params,
        Ok(Err(answer)) => return answer,
        Err(_) => return store_refusal(GhManifestProposalError::StoreError),
    };
    let Some(outbound) = outbound else {
        return refusal("identity_unavailable", "transient");
    };
    let identity = EntorhinalIdentity::new(outbound.clone());
    let http = ReqwestTransport::new();
    checked_proposal(
        store,
        params,
        &identity,
        http.as_ref()
            .map(|http| http as &dyn HttpTransport)
            .map_err(|_| ()),
        ProposalTarget {
            deadline,
            machine,
            broker: Some((outbound, phone)),
        },
        wall_now_ms,
        #[cfg(test)]
        None,
    )
    .await
}

#[cfg(test)]
struct WriterGate {
    started: tokio::sync::oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

struct ProposalTarget<'a> {
    deadline: Instant,
    machine: Option<&'a str>,
    broker: Option<(&'a OutboundClient, &'a Arc<PhoneRequests>)>,
}

enum ProposalWrite {
    Legacy(Value),
    Grant(BotGrantProposalOutcome),
}

#[cfg(test)]
impl From<Instant> for ProposalTarget<'_> {
    fn from(deadline: Instant) -> Self {
        Self {
            deadline,
            machine: None,
            broker: None,
        }
    }
}

async fn identity_checked(
    identity: &dyn GithubIdentitySource,
    agent_id: &str,
    app_id: i64,
    app_slug: &str,
    deadline: Instant,
) -> Result<(), ProposeAnswer> {
    if Instant::now() >= deadline {
        return Err(refusal("identity_unavailable", "transient"));
    }
    let identity_result = tokio::time::timeout_at(
        deadline,
        check_identity(
            identity,
            agent_id,
            app_id,
            app_slug,
            deadline.saturating_duration_since(Instant::now()),
        ),
    )
    .await;
    // A ready future can win timeout_at's poll at the deadline itself. The stage
    // that used the remaining budget still determines the refusal code.
    if Instant::now() >= deadline {
        return Err(refusal("identity_unavailable", "transient"));
    }
    match identity_result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(refusal(
            error.code(),
            if error.code() == "identity_mismatch" {
                "permanent"
            } else {
                "transient"
            },
        )),
        Err(_) => Err(refusal("identity_unavailable", "transient")),
    }
}

async fn app_credential(
    store: &Arc<EncryptedStore>,
    record_id: &str,
    agent_id: &str,
) -> Result<OAuthCredential, ProposeAnswer> {
    let reader = Arc::clone(store);
    let id = record_id.to_owned();
    let agent = agent_id.to_owned();
    match tokio::task::spawn_blocking(move || {
        reader.github_app_oauth_for_manifest_proposal(&id, &agent)
    })
    .await
    {
        Ok(Ok(credential)) => Ok(credential),
        Ok(Err(error)) => Err(store_refusal(error)),
        Err(_) => Err(store_refusal(GhManifestProposalError::StoreError)),
    }
}

async fn checked_proposal(
    store: Arc<EncryptedStore>,
    params: Params,
    identity: &dyn GithubIdentitySource,
    http: Result<&dyn HttpTransport, ()>,
    target: ProposalTarget<'_>,
    clock: impl FnOnce() -> i64 + Send + 'static,
    #[cfg(test)] writer_gate: Option<WriterGate>,
) -> ProposeAnswer {
    let deadline = target.deadline;
    if let Err(answer) = identity_checked(
        identity,
        &params.agent_id,
        params.app_id,
        &params.app_slug,
        deadline,
    )
    .await
    {
        return answer;
    }
    if Instant::now() >= deadline {
        return refusal("github_unavailable", "transient");
    }
    let http = match http {
        Ok(http) => http,
        Err(()) => return refusal("github_unavailable", "transient"),
    };
    let record_id = format!("github_app:{}", params.app_slug);
    let credential = match app_credential(&store, &record_id, &params.agent_id).await {
        Ok(credential) => credential,
        Err(answer) => return answer,
    };
    if Instant::now() >= deadline {
        return refusal("github_unavailable", "transient");
    }
    let installation_result = tokio::time::timeout_at(
        deadline,
        check_github_repository(&record_id, &credential, &params.repo, http),
    )
    .await;
    if Instant::now() >= deadline {
        return refusal("github_unavailable", "transient");
    }
    let (repo, permissions) = match installation_result {
        Ok(GithubRepositoryCheck::Found {
            full_name,
            installation_permissions,
        }) => (full_name, installation_permissions),
        Ok(GithubRepositoryCheck::NotInstalled) => return refusal("not_installed", "permanent"),
        Ok(GithubRepositoryCheck::InstallationAll) => {
            return refusal("installation_all", "permanent")
        }
        Ok(GithubRepositoryCheck::InstallationUnusable) => {
            return refusal("installation_unusable", "permanent")
        }
        Ok(GithubRepositoryCheck::InstallationTooLarge) => {
            return refusal("installation_too_large", "permanent")
        }
        Ok(GithubRepositoryCheck::GithubUnavailable) | Err(_) => {
            return refusal("github_unavailable", "transient")
        }
    };
    if validate_installation_permissions(&permissions).is_err() {
        return refusal("installation_permissions_invalid", "permanent");
    }
    let input = GhManifestProposalInput {
        agent_id: params.agent_id,
        app_id: params.app_id,
        app_slug: params.app_slug,
        repo,
        installation_permissions: permissions,
    };
    let reader = Arc::clone(&store);
    let legacy_input = input.clone();
    let prepared = tokio::time::timeout_at(
        deadline,
        tokio::task::spawn_blocking(move || reader.prepare_gh_manifest_proposal(legacy_input)),
    )
    .await;
    if Instant::now() >= deadline {
        return refusal("github_unavailable", "transient");
    }
    let prepared = match prepared {
        Ok(Ok(Ok(prepared))) => Some(prepared),
        Ok(Ok(Err(GhManifestProposalError::GrantsMode))) => None,
        Ok(Ok(Err(error))) => return store_refusal(error),
        Ok(Err(_)) => return store_refusal(GhManifestProposalError::StoreError),
        Err(_) => return refusal("github_unavailable", "transient"),
    };
    // The store checks the deadline with the writer held. Do not cancel this job:
    // an admitted transaction must commit and return its reply even after expiry.
    let writer = Arc::clone(&store);
    let machine = target.machine.map(str::to_owned);
    let result = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        if let Some(gate) = writer_gate {
            gate.started.send(()).unwrap();
            gate.release.recv().unwrap();
        }
        let before_deadline = || Instant::now() < deadline;
        let mut clock = Some(clock);
        // A legacy insertion that sees grants mode refuses before reading the clock.
        let mut now = || clock.take().expect("only the admitted insertion reads the clock")();
        if let Some(prepared) = prepared {
            match writer.propose_gh_manifest_binding(&prepared, "reserved:plexus", before_deadline, &mut now) {
                Ok(proposal) => return Ok(ProposalWrite::Legacy(json!({
                    "status":"approval_required", "proposal_id":proposal.proposal_id,
                    "statement_b64url":URL_SAFE_NO_PAD.encode(&proposal.statement_bytes),
                    "manifest_version":proposal.base_version + 1,
                    "manifest_sha256":proposal.manifest_sha256, "expires_at_ms":proposal.expires_at_ms,
                }))),
                Err(GhManifestProposalError::GrantsMode) => {}
                Err(error) => return Err(error),
            }
        }
        writer.propose_bot_grant(&input, machine.as_deref(), before_deadline, now).map(ProposalWrite::Grant)
    })
    .await
    .unwrap_or(Err(GhManifestProposalError::StoreError));
    match result {
        Ok(ProposalWrite::Legacy(reply)) => ProposeAnswer::Reply(reply),
        Ok(ProposalWrite::Grant(BotGrantProposalOutcome::AlreadyBound)) => {
            ProposeAnswer::Reply(json!({"status":"already_bound"}))
        }
        Ok(ProposalWrite::Grant(BotGrantProposalOutcome::Pending(mut proposal))) => {
            if let Some((outbound, phone)) = target.broker {
                if let Err(error) =
                    file_bot_grant_proposal(&store, outbound, phone, &mut proposal, deadline).await
                {
                    return store_refusal(error);
                }
            }
            ProposeAnswer::Reply(json!({
                "status":"pending", "proposal_id":proposal.proposal_id,
                "grant_id":proposal.grant_id, "card_id":proposal.card_id,
            }))
        }
        Err(error) => store_refusal(error),
    }
}

fn wall_now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

#[path = "manifest_propose_bindings.rs"]
pub(crate) mod bindings;
#[path = "manifest_propose_groups.rs"]
pub(crate) mod groups;

#[cfg(test)]
#[path = "manifest_propose_tests.rs"]
pub(crate) mod tests;
