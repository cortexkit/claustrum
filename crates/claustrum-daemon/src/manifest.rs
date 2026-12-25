//! Query and watch routes for bot permissions and GitHub App credentials.

use std::sync::Arc;

use credentials_core::store::{BotGrantsSnapshot, StoreOpError};
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame, FrameType, Principal};
use tokio::sync::mpsc;

use crate::{
    github_app_present,
    policy_token::{self, OP_INSTALLATION_REPOSITORIES, OP_POLICY_TOKEN},
    read_surface::ReadSurface,
    ModuleError,
};

pub(crate) const OP_BOT_GRANTS_ACTIVE: &str = "bot_grants.active";
pub(crate) const OP_BOT_GRANTS_WATCH: &str = "bot_grants.watch";

pub(crate) fn is_op(method: &str) -> bool {
    matches!(
        method,
        OP_BOT_GRANTS_ACTIVE
            | OP_BOT_GRANTS_WATCH
            | OP_POLICY_TOKEN
            | OP_INSTALLATION_REPOSITORIES
            | github_app_present::OP
    )
}

pub(crate) fn admitted(method: &str, principal: Option<&Principal>) -> bool {
    matches!(principal, Some(Principal::Reserved { module_id }) if match method {
        OP_POLICY_TOKEN | OP_INSTALLATION_REPOSITORIES => module_id == "aft" || module_id == "plexus",
        OP_BOT_GRANTS_ACTIVE | OP_BOT_GRANTS_WATCH | github_app_present::OP => module_id == "plexus",
        _ => false,
    })
}

fn refusal(code: &str, class: &str) -> Value {
    json!({"error":{"code":code,"class":class}})
}

pub(crate) fn bot_grants_snapshot(
    surface: &ReadSurface,
) -> Result<BotGrantsSnapshot, crate::read_surface::ReadError> {
    surface
        .store()
        .bot_grants_snapshot(|| surface.watches.bot_grants_now())
        .map_err(|error| match error {
            StoreOpError::NotFound => crate::read_surface::ReadError::NotFound,
            StoreOpError::GrantRevocationsPending => {
                crate::read_surface::ReadError::GrantRevocationsPending
            }
            _ => crate::read_surface::ReadError::StoreError,
        })
}

/// The `bot_grants.active` reply body.
fn bot_grants_active_reply(surface: &ReadSurface) -> Value {
    match bot_grants_snapshot(surface) {
        Ok(view) => json!(view),
        Err(crate::read_surface::ReadError::NotFound) => refusal("not_found", "permanent"),
        Err(crate::read_surface::ReadError::GrantRevocationsPending) => {
            refusal(crate::grant_revoke_wait::PENDING, "transient")
        }
        Err(_) => refusal("store_error", "transient"),
    }
}

pub(crate) async fn serve(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    surface: &Arc<ReadSurface>,
    principal: Option<&Principal>,
    method: &str,
    params: &Value,
) -> Result<(), ModuleError> {
    if !admitted(method, principal) {
        return crate::send_route_result(writer, header, crate::uniform_not_found()).await;
    }
    if method == github_app_present::OP {
        return github_app_present::serve(header, writer, surface.store(), params).await;
    }
    if let (OP_POLICY_TOKEN, Some(Principal::Reserved { module_id })) = (method, principal) {
        return policy_token::serve(
            header,
            writer,
            surface.store(),
            &surface.policy_tokens,
            module_id,
            params,
        )
        .await;
    }
    if let (OP_INSTALLATION_REPOSITORIES, Some(Principal::Reserved { module_id })) =
        (method, principal)
    {
        return policy_token::serve_installation_repositories(
            header,
            writer,
            surface.store(),
            &surface.policy_tokens,
            module_id,
            params,
        )
        .await;
    }
    if !params.as_object().is_some_and(|p| p.is_empty()) {
        return crate::invalid_params(
            writer,
            header.ver,
            header.channel,
            header.epoch,
            header.corr,
            "invalid manifest parameters",
        )
        .await;
    }
    if method == OP_BOT_GRANTS_WATCH {
        let opened = surface
            .watches
            .open_bot_grants(Arc::clone(surface), writer.clone(), header);
        if !opened {
            let writer = writer.clone();
            tokio::spawn(async move {
                let _ = crate::watch_scoped::refusal(
                    &writer,
                    header,
                    FrameType::Response,
                    crate::read_surface::ReadError::NotFound,
                )
                .await;
            });
        }
        return Ok(());
    }
    let reply = crate::grant_revoke_wait::Deadline::current()
        .recheck(
            surface.store().grant_revoke_barrier(),
            || async {
                let surface = Arc::clone(surface);
                tokio::task::spawn_blocking(move || bot_grants_active_reply(&surface))
                    .await
                    .unwrap_or_else(|_| refusal("store_error", "transient"))
            },
            crate::grant_revoke_wait::pending_body,
        )
        .await;
    crate::send_route_result(writer, header, crate::wrap_result(reply)).await
}

#[cfg(test)]
#[path = "manifest_tests.rs"]
mod tests;
