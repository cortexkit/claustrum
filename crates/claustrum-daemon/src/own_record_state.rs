//! State-only reads of a supervised module's own opaque credential names.

use std::sync::Arc;

use credentials_core::{
    credential_id::is_valid_deposit_credential_id,
    store::{is_github_app_companion_id, GrantOperation, OwnRecordLife},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subc_protocol::{peer::CallerClaim, EnvelopeHeader, Frame, Principal};
use tokio::sync::mpsc;

use super::{ErrorBody, ReadError, ReadSurface, ScopedGrantCheck};
use crate::{
    blocking_task,
    federation::{
        ingress::{carries_bearer, ScopedCaller},
        RouteCaller,
    },
    grant_revoke_wait::Deadline,
    invalid_params, send_route_result, uniform_not_found, wrap_result, ModuleError,
};

pub(crate) const OP: &str = "credential.own_record_state";
pub(crate) const CAPABILITY: &str = "own-record-state/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    credential_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Absent,
    Retired,
    Unreadable,
    NoPermission,
    Available,
}

fn owns_name(module_id: &str, id: &str) -> bool {
    let mut segments = id.split(':');
    // Opaque is a storage kind, not a provider auth method in the legacy ID parser.
    is_valid_deposit_credential_id(id)
        && !is_github_app_companion_id(id)
        && segments.next() == Some("opaque")
        && segments
            .next()
            .and_then(|name| name.strip_prefix(module_id))
            .and_then(|tail| tail.strip_prefix('-'))
            .is_some_and(|name| !name.is_empty())
}

fn caller_module(caller: &ScopedCaller) -> Option<&str> {
    let Principal::Reserved { module_id } = caller.as_ref()? else {
        return None;
    };
    (caller.attestation.as_ref()?.claim == CallerClaim::Own).then_some(module_id.as_str())
}

pub(crate) async fn serve(
    writer: &mpsc::Sender<Frame>,
    header: EnvelopeHeader,
    surface: &Arc<ReadSurface>,
    route: RouteCaller,
    params: &Value,
    deadline: Deadline,
) -> Result<(), ModuleError> {
    let RouteCaller::Principal(caller) = route else {
        return send_route_result(writer, header, uniform_not_found()).await;
    };
    let Some(module_id) = caller_module(&caller).filter(|_| !carries_bearer(params)) else {
        return send_route_result(writer, header, uniform_not_found()).await;
    };
    let Some(params) = params
        .as_object()
        .and_then(|_| Params::deserialize(params).ok())
    else {
        return invalid_params(
            writer,
            header.ver,
            header.channel,
            header.epoch,
            header.corr,
            "invalid own record state parameters",
        )
        .await;
    };
    if !owns_name(module_id, &params.credential_id) {
        return send_route_result(writer, header, uniform_not_found()).await;
    }

    let request = Arc::new((caller, params.credential_id));
    let result = deadline
        .recheck(
            surface.store().grant_revoke_barrier(),
            || {
                let (surface, request) = (Arc::clone(surface), Arc::clone(&request));
                blocking_task(move || read_state(&surface, &request.0, &request.1))
            },
            |result| matches!(result, Ok(Err(ReadError::GrantRevocationsPending))),
        )
        .await?;
    let body = match result {
        Ok(state) => json!({"state": state}),
        Err(code) => json!({"error": ErrorBody { code, class: code.class() }}),
    };
    send_route_result(writer, header, wrap_result(body)).await
}

fn read_state(surface: &ReadSurface, caller: &ScopedCaller, id: &str) -> Result<State, ReadError> {
    match surface
        .store()
        .own_record_life(id)
        .map_err(|_| ReadError::StoreError)?
    {
        None => Ok(State::Absent),
        Some(OwnRecordLife::Unreadable) => Ok(State::Unreadable),
        Some(OwnRecordLife::Retired) => Ok(State::Retired),
        Some(OwnRecordLife::NotGettable) => Err(ReadError::NotFound),
        Some(OwnRecordLife::Active) => {
            match surface.authorize_scoped_as(
                caller,
                None,
                id,
                GrantOperation::Read,
                ScopedGrantCheck::Inspect,
            ) {
                Ok(authorization) if authorization.settings_read.is_none() => Ok(State::Available),
                Ok(_) | Err(ReadError::NotFound) => Ok(State::NoPermission),
                Err(error) => Err(error),
            }
        }
    }
}
