//! Attested release of Engram's recovery-copy key.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    recovery::{derive_engram_key, recovery_key_id, RecoveryAudit, RecoveryRowError},
    secret::Secret,
    store::EncryptedStore,
};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame};
use tokio::sync::mpsc;

use crate::{
    blocking_task, federation::RouteCaller, module_secret, send_route_result, uniform_not_found,
    wrap_result, ModuleError, RouteEpochs,
};

pub const DERIVED_KEY: &str = "recovery.derived_key";
pub(crate) const PURPOSE: &str = "engram/recovery-copy/v1";

pub(crate) fn admit_engram(caller: &RouteCaller, params: &Value) -> bool {
    module_secret::admit(caller, params).is_some_and(|owner| owner.as_str() == "engram")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params<'a> {
    purpose: &'a str,
}

enum Refusal {
    InvalidParams,
    Unfinished,
    NoRecoveryKey,
    Unreadable,
    Store,
}

impl Refusal {
    fn body(self) -> Value {
        let (code, class) = match self {
            Self::InvalidParams => ("invalid_params", "permanent"),
            Self::Unfinished => ("recovery_change_unfinished", "transient"),
            Self::NoRecoveryKey => ("no_recovery_key", "permanent"),
            Self::Unreadable => ("recovery_key_unreadable", "permanent"),
            Self::Store => ("store_error", "transient"),
        };
        json!({"error": {"code": code, "class": class}})
    }
}

pub(crate) async fn serve(
    writer: &mpsc::Sender<Frame>,
    header: EnvelopeHeader,
    store: &Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    caller: &RouteCaller,
    params: &Value,
) -> Result<(), ModuleError> {
    if !admit_engram(caller, params) {
        return send_route_result(writer, header, uniform_not_found()).await;
    }
    if !params.is_object()
        || !Params::deserialize(params).is_ok_and(|params| params.purpose == PURPOSE)
    {
        return send_route_result(writer, header, wrap_result(Refusal::InvalidParams.body())).await;
    }

    let store = Arc::clone(store);
    let routes = Arc::clone(routes);
    let body = blocking_task(move || {
        let lock = routes.recovery_change_lock();
        #[cfg(test)]
        if let Some(hook) = &lock.before_derived_key {
            hook();
        }
        let result = lock
            .lock()
            .map_err(|_| Refusal::Store)
            .and_then(|_guard| release(&store));
        result.unwrap_or_else(Refusal::body)
    })
    .await?;
    send_route_result(writer, header, wrap_result(body)).await
}

fn release(store: &EncryptedStore) -> Result<Value, Refusal> {
    if store
        .has_pending_recovery_key()
        .map_err(|_| Refusal::Store)?
    {
        return Err(Refusal::Unfinished);
    }
    let key = store
        .read_confirmed_recovery_key()
        .map_err(|error| match error {
            RecoveryRowError::Unreadable => Refusal::Unreadable,
            _ => Refusal::Store,
        })?
        .ok_or(Refusal::NoRecoveryKey)?;

    // The audit row must commit before any key material is put into a reply.
    store
        .append_recovery_audit(RecoveryAudit::DerivedKeyServed(&key))
        .map_err(|_| Refusal::Store)?;
    let derived = derive_engram_key(&key);
    let encoded = Secret::new(URL_SAFE_NO_PAD.encode(derived.expose()));
    Ok(json!({"key_b64url": encoded, "recovery_key_id": recovery_key_id(&key)}))
}
