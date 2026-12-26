//! The GitHub identity that Agents and Projects (`entorhinal`) keeps for a Fonso: writing it
//! for a new App, replacing the one of an App that is gone, and clearing it once the App's
//! key was removed.
//!
//! The vault replaces another App only when no vault can still hold it. A Fonso's App
//! travels with the Fonso, so that is certain when the Fonso lives here and this vault has
//! no record of the App. A `user_token` identity was set by a person and is never replaced.

use std::{sync::Arc, time::Duration};

use credentials_core::store::{EncryptedStore, StoreOpError};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::time::{timeout_at, Instant};

use super::{refusal, AdminOutcome};
use crate::{
    agent_residence::Residence,
    federation::{management_surface, OutboundClient, OutboundError, RouteCall, ADMIN_OP_BUDGET},
    manifest_identity::{
        decode_identity_reply, GithubIdentity, IdentityRefusal, IdentityReply, IdentitySnapshot,
    },
    supervisor_catalog,
};

/// Agents and Projects with this capability takes `replace_app_id` and `expected_app_id`.
const CONDITIONAL_WRITES: &str = "agent-github-identity-cas/v1";

/// The slug of the App that a new App of this Fonso replaces, or why it can't get one.
pub(super) async fn replaceable_app(
    outbound: &OutboundClient,
    store: &Arc<EncryptedStore>,
    agent: &str,
    deadline: Instant,
) -> Result<Option<String>, &'static str> {
    match read_identity(outbound, agent, deadline).await? {
        None => Ok(None),
        Some(GithubIdentity::UserToken { .. }) => Err("github_identity_conflict"),
        Some(GithubIdentity::App {
            app_id,
            app_slug,
            credential_ref,
            ..
        }) => {
            check_replacement(
                outbound,
                store,
                agent,
                (app_id, &app_slug, &credential_ref),
                deadline,
            )
            .await?;
            Ok(Some(app_slug))
        }
    }
}

/// `Ok` only if no vault can still hold the old App and Agents and Projects can replace it
/// on the condition that it is still the recorded one.
async fn check_replacement(
    outbound: &OutboundClient,
    store: &Arc<EncryptedStore>,
    agent: &str,
    (app_id, slug, credential_ref): (i64, &str, &str),
    deadline: Instant,
) -> Result<(), &'static str> {
    let app_id = u64::try_from(app_id).map_err(|_| "identity_unavailable")?;
    let ids = [format!("github_app:{slug}"), credential_ref.to_owned()];
    let store = Arc::clone(store);
    let agent_id = agent.to_owned();
    let held = tokio::task::spawn_blocking(move || {
        // An unfinished or finished move away also stops the vault from saving a new App.
        store.github_app_creation_check(&agent_id)?;
        store.github_app_held(app_id, [&ids[0], &ids[1]])
    })
    .await
    .map_err(|_| "identity_unavailable")?
    .map_err(|error| match error {
        StoreOpError::Encode(message) if message.starts_with("invalid_state:") => "invalid_state",
        StoreOpError::Encode(message) if message.starts_with("agent_held_elsewhere:") => {
            "agent_held_elsewhere"
        }
        _ => "identity_unavailable",
    })?;
    if held {
        return Err("github_app_agent_exists");
    }
    match residence(outbound, agent, deadline).await? {
        Residence::HeldHere | Residence::Unshared => {}
        Residence::Elsewhere => return Err("agent_held_elsewhere"),
        Residence::Moving => return Err("invalid_state"),
        Residence::Unconfirmed | Residence::Unknown | Residence::NoHolder => {
            return Err("agent_residence_unknown")
        }
    }
    check_conditional_writes(outbound, deadline).await
}

async fn residence(
    outbound: &OutboundClient,
    agent: &str,
    deadline: Instant,
) -> Result<Residence, &'static str> {
    call_entorhinal_identity(
        outbound,
        "agent.where",
        json!({"agent_id": agent}),
        deadline,
    )
    .await
    .map(|place| Residence::read(&place))
    .map_err(identity_route_error)
}

async fn check_conditional_writes(
    outbound: &OutboundClient,
    deadline: Instant,
) -> Result<(), &'static str> {
    let catalog = outbound
        .control_request(&json!({"op": "catalog.list"}), remaining(deadline))
        .await
        .map_err(|_| "identity_unavailable")?;
    supervisor_catalog::modules(&catalog)
        .ok_or("identity_unavailable")?
        .iter()
        .filter(|entry| supervisor_catalog::module_id(entry) == Some("entorhinal"))
        .filter_map(supervisor_catalog::provides)
        .flatten()
        .any(|capability| capability == CONDITIONAL_WRITES)
        .then_some(())
        .ok_or("identity_replace_unsupported")
}

/// The refusal of a new App, before anything was made at GitHub.
pub(super) fn creation_refusal(code: &'static str) -> AdminOutcome {
    refusal(match code {
        "gone" => "gone/permanent: Agents and Projects has no live Fonso with this id",
        "github_identity_conflict" => {
            "github_identity_conflict/permanent: a person set another GitHub identity for this Fonso"
        }
        "github_app_agent_exists" => {
            "github_app_agent_exists/permanent: this vault still holds the Fonso's GitHub App"
        }
        "agent_held_elsewhere" => {
            "agent_held_elsewhere/permanent: this Fonso doesn't live on this computer"
        }
        "invalid_state" => "invalid_state/permanent: a move of this Fonso isn't finished",
        "agent_residence_unknown" => {
            "agent_residence_unknown/transient: where this Fonso lives isn't known yet"
        }
        "identity_replace_unsupported" => {
            "identity_replace_unsupported/permanent: Agents and Projects can't replace a GitHub App yet"
        }
        "caller_forbidden" => {
            "caller_forbidden/permanent: Agents and Projects did not allow the vault's request"
        }
        _ => {
            "identity_unavailable/transient: could not read the Fonso's GitHub identity in Agents and Projects"
        }
    })
}

/// An App whose key was just removed, and the Fonso it was recorded for.
pub(in crate::admin_surface) struct RemovedApp {
    agent: String,
    app_id: i64,
}

impl RemovedApp {
    /// Read this before the removal. A failed read only means that nothing is cleared.
    pub(in crate::admin_surface) fn read(store: &EncryptedStore, id: &str) -> Option<Self> {
        id.strip_prefix("github_app:")?;
        let (agent, app_id) = store.github_app_recorded_fonso(id).ok()??;
        Some(Self {
            agent,
            app_id: i64::try_from(app_id).ok()?,
        })
    }
}

/// Whether Agents and Projects keeps no GitHub identity at all for this Fonso. Any other one
/// counts as recorded: a person may have chosen it.
pub(super) async fn has_no_identity(
    outbound: &OutboundClient,
    agent: &str,
    deadline: Instant,
) -> Result<bool, &'static str> {
    Ok(read_identity(outbound, agent, deadline).await?.is_none())
}

/// Clear the identity of an App after its removal was committed. This runs on its own task,
/// so it neither delays nor fails the removal. A missed one does no harm: creating the
/// Fonso's next App replaces the old identity.
pub(in crate::admin_surface) fn clear_after_removal(
    outbound: Option<OutboundClient>,
    app: RemovedApp,
) {
    tokio::spawn(async move {
        let deadline = Instant::now() + ADMIN_OP_BUDGET;
        let clear = async {
            let outbound = outbound.as_ref().ok_or("identity_unavailable")?;
            clear_identity(outbound, &app, deadline).await
        };
        match timeout_at(deadline, clear)
            .await
            .unwrap_or(Err("identity_unavailable"))
        {
            // With the last two, no entry of the removed App is left.
            Ok(()) | Err("gone" | "github_identity_conflict") => {}
            Err(reason) => tracing::warn!(
                target: "claustrum",
                reason,
                "could not clear a removed bot's GitHub identity in Agents and Projects"
            ),
        }
    });
}

pub(super) async fn clear_identity(
    outbound: &OutboundClient,
    app: &RemovedApp,
    deadline: Instant,
) -> Result<(), &'static str> {
    match residence(outbound, &app.agent, deadline).await? {
        Residence::HeldHere | Residence::Unshared => {}
        // The App travels with its Fonso, so its live copy and its identity belong there.
        Residence::Elsewhere => return Ok(()),
        Residence::Moving => return Err("invalid_state"),
        Residence::Unconfirmed | Residence::Unknown | Residence::NoHolder => {
            return Err("agent_residence_unknown")
        }
    }
    check_conditional_writes(outbound, deadline).await?;
    let condition = ("expected_app_id", app.app_id);
    write_identity(outbound, &app.agent, None, Some(condition), deadline).await
}

/// Skip an unchanged identity. Replace the identity of another App only if
/// [`check_replacement`] allows it, and only while that App is still the recorded one.
/// At startup, stop if the second read finds a choice, even another installation of the
/// same App. The writer compares App ids, not installations.
pub(super) async fn record_entorhinal_identity(
    outbound: &OutboundClient,
    store: &Arc<EncryptedStore>,
    agent: &str,
    app_id: i64,
    identity: &GithubIdentity,
    only_if_missing: bool,
    deadline: Instant,
) -> Result<(), &'static str> {
    let condition = match read_identity(outbound, agent, deadline).await? {
        None => None,
        Some(current) if &current == identity => return Ok(()),
        Some(_) if only_if_missing => return Err("github_identity_conflict"),
        Some(GithubIdentity::UserToken { .. }) => return Err("github_identity_conflict"),
        Some(GithubIdentity::App {
            app_id: current_id, ..
        }) if current_id == app_id => None,
        Some(GithubIdentity::App {
            app_id: old_id,
            app_slug,
            credential_ref,
            ..
        }) => {
            let old = (old_id, app_slug.as_str(), credential_ref.as_str());
            check_replacement(outbound, store, agent, old, deadline).await?;
            Some(("replace_app_id", old_id))
        }
    };
    write_identity(outbound, agent, Some(identity), condition, deadline).await
}

async fn read_identity(
    outbound: &OutboundClient,
    agent: &str,
    deadline: Instant,
) -> Result<Option<GithubIdentity>, &'static str> {
    let reply = call_entorhinal_identity(
        outbound,
        "agent.github_identity",
        json!({"agent_id": agent}),
        deadline,
    )
    .await
    .map_err(identity_route_error)?;
    match decode_identity_reply(reply).map_err(|_| "identity_unavailable")? {
        IdentityReply::Success(IdentitySnapshot {
            github_identity, ..
        }) => Ok(github_identity),
        IdentityReply::Refused(
            IdentityRefusal::Gone { .. } | IdentityRefusal::UnknownAgent { .. },
        ) => Err("gone"),
        IdentityReply::Refused(_) => Err("identity_unavailable"),
    }
}

async fn write_identity(
    outbound: &OutboundClient,
    agent: &str,
    identity: Option<&GithubIdentity>,
    condition: Option<(&str, i64)>,
    deadline: Instant,
) -> Result<(), &'static str> {
    let request_key =
        credentials_core::oauth_login::generate_state().map_err(|_| "identity_unavailable")?;
    let mut params = json!({
        "agent_id": agent, "github_identity": identity, "request_key": request_key,
    });
    if let Some((member, app_id)) = condition {
        params[member] = json!(app_id);
    }
    let reply =
        call_entorhinal_identity(outbound, "agent.set_github_identity", params, deadline).await;
    confirm_entorhinal_identity_write(reply, identity)
}

pub(super) async fn call_entorhinal_identity(
    outbound: &OutboundClient,
    method: &str,
    params: Value,
    deadline: Instant,
) -> Result<Value, OutboundError> {
    outbound
        .call(
            "entorhinal-github-identity",
            RouteCall {
                target: management_surface("entorhinal"),
                prelude: None,
                request: json!({"method": method, "params": params}),
            },
            remaining(deadline),
        )
        .await
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

// Entorhinal may add reply members later; a write it confirmed stays confirmed.
#[derive(Deserialize)]
struct IdentityWriteReply {
    #[serde(rename = "changed")]
    _changed: bool,
    #[serde(rename = "generation")]
    _generation: i64,
    // Null after a clear. A reply without the member is not a confirmation.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    github_identity: Option<GithubIdentity>,
    #[serde(rename = "incarnation")]
    _incarnation: String,
}

pub(super) fn confirm_entorhinal_identity_write(
    reply: Result<Value, OutboundError>,
    expected: Option<&GithubIdentity>,
) -> Result<(), &'static str> {
    // OutboundClient unwraps a Response's result. Only an Error on Entorhinal's
    // route is a ModuleRefused; an Error on the control channel does not say
    // whether Entorhinal processed the write.
    let result = reply.map_err(|error| match error {
        OutboundError::ModuleRefused { code, .. } => identity_refusal_code(&code),
        _ => "identity_unavailable",
    })?;
    let result: IdentityWriteReply =
        serde_json::from_value(result).map_err(|_| "identity_unavailable")?;
    (result.github_identity.as_ref() == expected)
        .then_some(())
        .ok_or("identity_unavailable")
}

fn identity_route_error(error: OutboundError) -> &'static str {
    match error {
        OutboundError::Refused { code, .. } | OutboundError::ModuleRefused { code, .. } => {
            identity_refusal_code(&code)
        }
        OutboundError::Unavailable(_) => "identity_unavailable",
    }
}

fn identity_refusal_code(code: &str) -> &'static str {
    match code {
        "gone" | "unknown_agent" => "gone",
        "github_identity_conflict" => "github_identity_conflict",
        "caller_forbidden" => "caller_forbidden",
        _ => "identity_unavailable",
    }
}
