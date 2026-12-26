//! Read-only proposal checks followed by one deadline-admitted store transaction.

use std::{sync::Arc, time::Duration};

use credentials_core::{
    agent_policy::valid_app_slug,
    gh_manifest::validate_installation_permissions,
    oauth::OAuthCredential,
    refresh_adapters::HttpTransport,
    store::{BotGrantProposalError, EncryptedStore},
};
use serde_json::{json, Value};
use subc_protocol::Principal;
use tokio::time::Instant;

use crate::{
    access_cingulate::file_bot_grant_proposal,
    federation::OutboundClient,
    manifest_identity::{check_identity, EntorhinalIdentity, GithubIdentitySource},
    recovery_passkey_phone::PhoneRequests,
};

pub const PROPOSE_DEADLINE: Duration = Duration::from_secs(60);
const AGENT_ID_LENGTH_LIMIT: usize = 128;
const REPO_PART_LENGTH_LIMIT: usize = 100;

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

#[cfg(test)]
#[test]
fn manifest_propose_grammar_boundaries() {
    assert!(valid_bot(&"a".repeat(128), 1, "bot"));
    assert!(!valid_bot(&"a".repeat(129), 1, "bot"));
    for (length, accepted) in [(100, true), (101, false)] {
        let part = "a".repeat(length);
        assert_eq!(valid_repo(&format!("{part}/repo")), accepted);
        assert_eq!(valid_repo(&format!("owner/{part}")), accepted);
    }
}

pub enum ProposeAnswer {
    Reply(Value),
    InvalidParams,
}

fn refusal(code: &str, class: &str) -> ProposeAnswer {
    ProposeAnswer::Reply(json!({"error":{"code":code,"class":class}}))
}

fn store_refusal(error: BotGrantProposalError) -> ProposeAnswer {
    use BotGrantProposalError as Error;
    match error {
        Error::NotFound => refusal("not_found", "permanent"),
        Error::AppNotInstalled => refusal("not_installed", "permanent"),
        Error::InstallationUnusable => refusal("installation_unusable", "permanent"),
        Error::HolderNotBound => refusal("holder_not_bound", "permanent"),
        Error::FleetUnnamed => refusal("fleet_unnamed", "transient"),
        Error::GithubUnavailable => refusal("github_unavailable", "transient"),
        Error::GrantRevocationsPending => refusal(crate::grant_revoke_wait::PENDING, "transient"),
        Error::StoreError => refusal("store_error", "transient"),
    }
}

fn is_plexus(principal: Option<&Principal>) -> bool {
    matches!(principal, Some(Principal::Reserved { module_id }) if module_id == "plexus")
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
    match tokio::task::spawn_blocking(move || reader.github_app_oauth_for_bot_proposal(&id, &agent))
        .await
    {
        Ok(Ok(credential)) => Ok(credential),
        Ok(Err(error)) => Err(store_refusal(error)),
        Err(_) => Err(store_refusal(BotGrantProposalError::StoreError)),
    }
}

#[path = "manifest_propose_bindings.rs"]
pub(crate) mod bindings;
#[path = "manifest_propose_groups.rs"]
pub(crate) mod groups;

#[cfg(test)]
#[path = "manifest_propose_tests.rs"]
pub(crate) mod tests;
