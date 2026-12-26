//! `manifest.propose_bindings`: one approval card for each bot, asking for the repositories
//! that the caller lists and that still need a permission. The list is always complete; what
//! doesn't fit on one card is asked on the next.

use std::collections::{BTreeMap, BTreeSet};

use credentials_core::{
    refresh_adapters::github_app::{
        read_github_repositories, GithubRepositoryListing, MAX_INSTALLATION_REPOSITORIES,
    },
    store::{BotGrantListInput, BotGrantRepositoryStatus as Status, InstallationRepository},
};

use super::{groups::InstallationReads, *};
use crate::{access_cingulate::take_back_bot_cards, secret_phone::approval_clock};
use serde::Deserialize;

pub const OP: &str = "manifest.propose_bindings";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    agent_id: String,
    app_id: i64,
    app_slug: String,
    repos: Vec<String>,
}

impl ListParams {
    fn valid(&self) -> bool {
        let distinct: BTreeSet<_> = self
            .repos
            .iter()
            .map(|repo| repo.to_ascii_lowercase())
            .collect();
        valid_bot(&self.agent_id, self.app_id, &self.app_slug)
            && self.repos.len() <= MAX_INSTALLATION_REPOSITORIES
            && self.repos.iter().all(|repo| valid_repo(repo))
            && distinct.len() == self.repos.len()
    }
}

fn admit(
    store: &EncryptedStore,
    principal: Option<&Principal>,
    params: &Value,
) -> Result<ListParams, ProposeAnswer> {
    if !is_plexus(principal) {
        return Err(refusal("not_found", "permanent"));
    }
    let params = params
        .is_object()
        .then(|| serde_json::from_value::<ListParams>(params.clone()).ok())
        .flatten()
        .filter(ListParams::valid)
        .ok_or(ProposeAnswer::InvalidParams)?;
    store
        .check_bot_grant_list_admitted()
        .map_err(store_refusal)?;
    Ok(params)
}

pub async fn serve(
    store: &Arc<EncryptedStore>,
    outbound: Option<&OutboundClient>,
    phone: &Arc<PhoneRequests>,
    machine: Option<&str>,
    (reads, http): (&InstallationReads, Option<Arc<dyn HttpTransport>>),
    principal: Option<&Principal>,
    params: &Value,
) -> ProposeAnswer {
    let deadline = Instant::now() + PROPOSE_DEADLINE;
    let reader = Arc::clone(store);
    let principal = principal.cloned();
    let params = params.clone();
    let admitted =
        tokio::task::spawn_blocking(move || admit(&reader, principal.as_ref(), &params)).await;
    let params = match admitted {
        Ok(Ok(params)) => params,
        Ok(Err(answer)) => return answer,
        Err(_) => return store_refusal(BotGrantProposalError::StoreError),
    };
    let Some(outbound) = outbound else {
        return refusal("identity_unavailable", "transient");
    };
    match propose(
        store,
        outbound,
        phone,
        machine,
        (reads, http),
        params,
        deadline,
    )
    .await
    {
        Ok(reply) => ProposeAnswer::Reply(reply),
        Err(answer) => answer,
    }
}

async fn propose(
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    phone: &Arc<PhoneRequests>,
    machine: Option<&str>,
    (reads, http): (&InstallationReads, Option<Arc<dyn HttpTransport>>),
    params: ListParams,
    deadline: Instant,
) -> Result<Value, ProposeAnswer> {
    identity_checked(
        &EntorhinalIdentity::new(outbound.clone()),
        &params.agent_id,
        params.app_id,
        &params.app_slug,
        deadline,
    )
    .await?;
    let (repos, installation_permissions) =
        installation_states(store, http, &params, deadline).await?;
    if !repos.is_empty() {
        let permissions = Some(installation_permissions.clone());
        reads.record(params.app_id, approval_clock()(), permissions);
    }
    let input = BotGrantListInput {
        agent_id: params.agent_id,
        app_id: params.app_id,
        app_slug: params.app_slug,
        repos,
        installation_permissions,
    };
    let names: Vec<String> = input.repos.iter().map(|(name, _)| name.clone()).collect();

    // The store checks the deadline with the writer held. Do not cancel this job: an
    // admitted transaction must commit and return its reply even after expiry.
    let writer = Arc::clone(store);
    let machine = machine.map(str::to_owned);
    let clock = approval_clock();
    let mut list = tokio::task::spawn_blocking(move || {
        writer.propose_bot_grants(
            &input,
            machine.as_deref(),
            || Instant::now() < deadline,
            clock,
        )
    })
    .await
    .unwrap_or(Err(BotGrantProposalError::StoreError))
    .map_err(store_refusal)?;

    match &mut list.card {
        Some(card) => {
            card.ended_grant_ids.append(&mut list.ended_grant_ids);
            file_bot_grant_proposal(store, outbound, phone, card, deadline)
                .await
                .map_err(store_refusal)?;
        }
        None => {
            take_back_bot_cards(store, outbound, phone, &list.ended_grant_ids, deadline).await;
        }
    }

    let repos: Vec<Value> = names
        .iter()
        .zip(&list.repos)
        .map(|(name, status)| repository_reply(name, *status))
        .collect();
    Ok(match list.card {
        Some(card) => json!({
            "status":"pending", "proposal_id":card.proposal_id, "grant_id":card.grant_id,
            "card_id":card.card_id, "repos":repos,
        }),
        None => json!({"status":"none", "repos":repos}),
    })
}

type InstallationStates = (
    Vec<(String, InstallationRepository)>,
    BTreeMap<String, String>,
);

fn repository_reply(name: &str, status: Status) -> Value {
    let refused =
        |code: &str| json!({"repo":name, "status":"refused", "code":code, "class":"permanent"});
    match status {
        Status::Pending => json!({"repo":name, "status":"pending"}),
        Status::AlreadyBound => json!({"repo":name, "status":"already_bound"}),
        Status::Declined => json!({"repo":name, "status":"declined"}),
        Status::NotInstalled => refused("not_installed"),
        Status::Archived => refused("archived"),
        Status::Unsupported => refused("repository_unsupported"),
        Status::BoundToOtherAgent => refused("bound_to_other_agent"),
        Status::PendingOtherAgent => refused("repository_pending_other_agent"),
    }
}

/// Read the installation once: its GitHub permissions, and the state of every requested
/// repository in it. An empty list asks nothing of GitHub, so a card can be taken back for an App that is gone from there.
async fn installation_states(
    store: &Arc<EncryptedStore>,
    http: Option<Arc<dyn HttpTransport>>,
    params: &ListParams,
    deadline: Instant,
) -> Result<InstallationStates, ProposeAnswer> {
    if params.repos.is_empty() {
        return Ok((Vec::new(), BTreeMap::new()));
    }
    let unavailable = || refusal("github_unavailable", "transient");
    let http = http.ok_or_else(unavailable)?;
    let record_id = format!("github_app:{}", params.app_slug);
    let credential = app_credential(store, &record_id, &params.agent_id).await?;
    let listing = tokio::time::timeout_at(
        deadline,
        read_github_repositories(&record_id, &credential, http.as_ref()),
    )
    .await
    .map_err(|_| unavailable())?;
    if Instant::now() >= deadline {
        return Err(unavailable());
    }
    let (archived, permissions) = match listing {
        GithubRepositoryListing::Complete {
            archived,
            installation_permissions,
        } => (archived, installation_permissions),
        GithubRepositoryListing::NotInstalled => return Err(refusal("not_installed", "permanent")),
        GithubRepositoryListing::InstallationUnusable => {
            return Err(refusal("installation_unusable", "permanent"))
        }
        GithubRepositoryListing::InstallationTooLarge => {
            return Err(refusal("installation_too_large", "permanent"))
        }
        GithubRepositoryListing::GithubUnavailable => return Err(unavailable()),
    };
    if validate_installation_permissions(&permissions).is_err() {
        return Err(refusal("installation_permissions_invalid", "permanent"));
    }
    let repos = params
        .repos
        .iter()
        .map(|repo| {
            let state = match archived.get(&repo.to_ascii_lowercase()) {
                None => InstallationRepository::NotInstalled,
                Some(true) => InstallationRepository::Archived,
                Some(false) => InstallationRepository::Usable,
            };
            (repo.clone(), state)
        })
        .collect();
    Ok((repos, permissions))
}

#[cfg(test)]
#[path = "manifest_propose_bindings_tests.rs"]
mod tests;
