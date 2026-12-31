//! Private, attested module-owned secret operations.

use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine};
use credentials_core::secret::Secret;
use credentials_core::store::{module_secrets, EncryptedStore};
use module_secrets::{
    validate_module_secret_name, ModuleSecretOwner, MODULE_SECRET_MAX_VALUE_BYTES,
};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::{
    peer::CallerClaim, session::OperatorConfirmRequest, EnvelopeHeader, Frame, Principal,
};

use crate::{
    blocking_task, cancelled_watch_frame,
    desktop_confirm::{confirm_here, HereRefusal, OperatorConfirmation},
    federation::{ingress::carries_bearer, RouteCaller},
    operator_admission::live_epoch,
    read_surface::confirmed_account_token::Pending,
    route_result_frame, wrap_result, ModuleError, RouteEpochs,
};

pub const PUT: &str = "module_secret.put";
pub const GET: &str = "module_secret.get";
pub const DELETE: &str = "module_secret.delete";
pub const LIST: &str = "module_secret.list";
pub const SET_ASIDE: &str = "module_secret.set_aside";
pub const SET_ASIDE_CAPABILITY: &str = "module-secret-set-aside/v1";

pub(crate) const SET_ASIDE_QUESTION: &str =
    "Give this computer a new identity in Connected Devices? Every pairing on it ends.";

pub fn is_op(method: &str) -> bool {
    matches!(method, PUT | GET | DELETE | LIST | SET_ASIDE)
}

pub fn admit(caller: &RouteCaller, params: &Value) -> Option<ModuleSecretOwner> {
    let RouteCaller::Principal(caller) = caller else {
        return None;
    };
    let Principal::Reserved { module_id } = caller.as_ref()? else {
        return None;
    };
    if caller.attestation.as_ref()?.claim != CallerClaim::Own || carries_bearer(params) {
        return None;
    }
    ModuleSecretOwner::new(module_id).ok()
}

pub use module_secrets::ModuleSecretError;

/// The refusal body, with the code and class the store defines. The operator's
/// `ck auth module-secret` commands report the same code and class.
pub fn reply(error: ModuleSecretError) -> Value {
    json!({"error": {"code": error.code(), "class": error.class()}})
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PutParams {
    name: String,
    value: Secret<String>,
    #[serde(default, deserialize_with = "present_version")]
    expected_version: Option<u64>,
    protected: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NameParams {
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteParams {
    name: String,
    #[serde(default, deserialize_with = "present_version")]
    expected_version: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetAsideParams {
    name: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    expected_version: Option<u64>,
}

fn present_version<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(decoder).map(Some)
}

fn decode<T: serde::de::DeserializeOwned>(params: &Value) -> Result<T, ModuleSecretError> {
    if !params.is_object() {
        return Err(ModuleSecretError::InvalidParams);
    }
    serde_json::from_value(params.clone()).map_err(|_| ModuleSecretError::InvalidParams)
}

fn validate(name: &str, expected_version: Option<u64>) -> Result<(), ModuleSecretError> {
    validate_module_secret_name(name)?;
    if expected_version == Some(0) {
        return Err(ModuleSecretError::InvalidParams);
    }
    Ok(())
}

pub(crate) async fn serve_set_aside(
    store: &Arc<EncryptedStore>,
    owner: ModuleSecretOwner,
    params: &Value,
    header: EnvelopeHeader,
    routes: &Arc<RouteEpochs>,
    confirmation: Option<&dyn OperatorConfirmation>,
    mut pending: Option<Pending>,
) -> Result<Option<Frame>, ModuleError> {
    let response = |result| route_result_frame(header, wrap_result(result)).map(Some);
    let params: SetAsideParams = match decode(params) {
        Ok(params) => params,
        Err(error) => return response(reply(error)),
    };
    let db = Arc::clone(store);
    let checked = blocking_task(move || {
        db.check_module_secret_set_aside(&owner, &params.name, params.expected_version)
    })
    .await?;
    let checked = match checked {
        Ok(checked) => checked,
        Err(error) => return response(reply(error)),
    };
    let (channel, epoch) = (header.channel, header.epoch);
    if !routes.matches(channel, epoch) {
        return Ok(None);
    }
    // Leave the confirmation kind unset so the service cannot skip this question
    // as a routine operation at a less restrictive safety level.
    let question = OperatorConfirmRequest::new(SET_ASIDE_QUESTION, channel, epoch);
    let confirm = confirm_here(confirmation, question, SET_ASIDE);
    let answer = match &mut pending {
        Some(pending) => tokio::select! {
            biased;
            _ = pending.cancelled() => return cancelled_watch_frame(header).map(Some),
            answer = confirm => answer,
        },
        None => confirm.await,
    };
    match answer {
        Ok(()) => (),
        Err(HereRefusal::Declined(_)) => {
            return response(json!({"error":{"code":"approval_declined", "class":"permanent"}}))
        }
        Err(HereRefusal::PasswordMissing | HereRefusal::Unavailable) => {
            return response(json!({"error":{"code":"approval_unavailable", "class":"transient"}}));
        }
    }
    let db = Arc::clone(store);
    let epochs = Arc::clone(&routes.0);
    let cancellation = pending.as_ref().map(Pending::cancellation);
    let result = blocking_task(move || {
        db.set_aside_module_secret(&checked, || {
            let route = live_epoch(&epochs, channel, epoch)?;
            let cancelled = cancellation.as_ref().map(|c| c.borrow());
            if cancelled.as_ref().is_some_and(|c| **c) {
                return None;
            }
            Some((route, cancelled))
        })
    })
    .await?;
    match result {
        Ok(Some(done)) => response(json!({"set_aside": done.set_aside})),
        Ok(None) => Ok(None),
        Err(error) => response(reply(error)),
    }
}

pub fn serve(
    store: &EncryptedStore,
    owner: &ModuleSecretOwner,
    method: &str,
    params: &Value,
) -> Value {
    match execute(store, owner, method, params) {
        Ok(reply) => reply,
        Err(error) => reply(error),
    }
}

fn execute(
    store: &EncryptedStore,
    owner: &ModuleSecretOwner,
    method: &str,
    params: &Value,
) -> Result<Value, ModuleSecretError> {
    match method {
        PUT => {
            let params: PutParams = decode(params)?;
            validate(&params.name, params.expected_version)?;
            let value = Secret::new(
                STANDARD
                    .decode(params.value.expose())
                    .map_err(|_| ModuleSecretError::InvalidParams)?,
            );
            if !(1..=MODULE_SECRET_MAX_VALUE_BYTES).contains(&value.expose().len()) {
                return Err(ModuleSecretError::InvalidParams);
            }
            let written = store.put_module_secret(
                owner,
                &params.name,
                value.expose(),
                params.expected_version,
                params.protected,
            )?;
            Ok(
                json!({"name": written.name, "version": written.version, "created": written.created}),
            )
        }
        GET => {
            let params: NameParams = decode(params)?;
            validate(&params.name, None)?;
            let secret = store.get_module_secret(owner, &params.name)?;
            let value = Secret::new(STANDARD.encode(secret.value.expose()));
            Ok(
                json!({"name": secret.name, "version": secret.version, "value": value,
                "protected": secret.protected}),
            )
        }
        DELETE => {
            let params: DeleteParams = decode(params)?;
            validate(&params.name, params.expected_version)?;
            store.delete_module_secret(owner, &params.name, params.expected_version)?;
            Ok(json!({"deleted": true}))
        }
        LIST => {
            let _: ListParams = decode(params)?;
            let items: Vec<_> = store
                .list_module_secrets(owner)?
                .into_iter()
                .map(|item| {
                    json!({"name": item.name, "version": item.version, "protected": item.protected,
                    "state": item.state.as_str(), "updated_at_ms": item.updated_at_ms})
                })
                .collect();
            Ok(json!({"items": items}))
        }
        _ => Err(ModuleSecretError::NotFound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_secret_request_debug_redacts_values() {
        let params: PutParams = decode(&json!({"name":"key", "value":"c2VjcmV0"})).unwrap();
        let debug = format!("{params:?}");
        assert!(!debug.contains("c2VjcmV0") && !debug.contains("secret"));
    }
}
