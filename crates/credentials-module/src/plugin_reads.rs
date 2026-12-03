//! The desktop's vault-screen reads: the plugins list (`enrollment.list`) and the
//! sign-in catalog (`login.providers`), plus the last-use time a plugin's scoped calls
//! leave for that list.

use std::sync::Arc;

use credentials_core::store::{EncryptedStore, StoreOpError};
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame};
use tokio::sync::mpsc;

use crate::{
    admin_surface::AdminSurface,
    read_surface::{ReadError, ReadSurface},
    secret_phone::wall_now_ms,
    ModuleError,
};

pub(crate) const OP_ENROLLMENT_LIST: &str = "enrollment.list";
pub(crate) const OP_LOGIN_PROVIDERS: &str = "login.providers";

/// Scoped operations whose `enrollment_token`, when present, is what authorizes them.
const TOKEN_AUTHORIZED: [&str; 8] = [
    "credential.get_scoped",
    "credential.list_scoped",
    "usage.report_scoped",
    "credential.open",
    "credential.seal",
    "credential.report_condition",
    "credential.clear_condition",
    "credential.account_token",
];

/// Scoped operations that also accept a capability handle. The token authorizes them
/// only when they address a `credential_id` and carry no handle; a handle call is
/// anonymous and ignores the token.
const TOKEN_OR_HANDLE: [&str; 4] = [
    "credential.sign",
    "credential.public_key",
    "credential.status",
    "credential.report_auth_failure",
];

pub(crate) fn is_op(method: &str) -> bool {
    matches!(method, OP_ENROLLMENT_LIST | OP_LOGIN_PROVIDERS)
}

/// Serve either read on the admission `connectors.list` uses. Both take `{}`.
pub(crate) async fn serve(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    surface: &Arc<ReadSurface>,
    admin: &Arc<AdminSurface>,
    method: &str,
    params: &Value,
) -> Result<(), ModuleError> {
    // The development admission log line names connectors reads only.
    if !crate::connectors::admit(header, writer, admin, false).await? {
        return Ok(());
    }
    if !params.as_object().is_some_and(|params| params.is_empty()) {
        return crate::invalid_params(
            writer,
            header.ver,
            header.channel,
            header.epoch,
            header.corr,
            "parameters must be an empty object",
        )
        .await;
    }
    let body = if method == OP_LOGIN_PROVIDERS {
        crate::login_daemon::providers()
    } else {
        let store = Arc::clone(surface.store());
        // The access-request clock, so recorded samples can fix the time; it is the
        // wall clock outside tests.
        let now = crate::secret_phone::broker_action_clock()();
        match tokio::task::spawn_blocking(move || store.enrollment_plugins(now)).await {
            Ok(Ok(list)) => list,
            _ => {
                let code = ReadError::StoreError;
                json!({"error":{"code":code,"class":code.class()}})
            }
        }
    };
    crate::send_route_result(writer, header, crate::wrap_result(body)).await
}

/// The enrollment token of a scoped call it authorizes, held until the call's reply is
/// known. Deliberately not `Debug`: the token is a bearer secret.
pub(crate) struct LastUse(String);

impl LastUse {
    /// `Some` when `method` is a scoped operation that `params`' enrollment token
    /// authorizes.
    pub(crate) fn capture(method: &str, params: &Value) -> Option<Self> {
        let token = params.get("enrollment_token")?.as_str()?;
        let authorized = TOKEN_AUTHORIZED.contains(&method)
            || (TOKEN_OR_HANDLE.contains(&method)
                && params.get("handle").is_none_or(Value::is_null)
                && params.get("credential_id").is_some_and(Value::is_string));
        authorized.then(|| Self(token.to_owned()))
    }

    /// Record the plugin's last use once its call has succeeded. `reply` is the route
    /// reply (`{"result": ...}`), built after the call's own transaction committed.
    ///
    /// The token is resolved again to the id of the consumer incarnation it belongs to,
    /// and the write is keyed by that id. A token belongs to one incarnation only, and a
    /// revoked or rotated one resolves to nothing, so a consumer later enrolled under
    /// the same name never receives this call's time. A failed write is logged and
    /// dropped: the call's result is returned either way.
    pub(crate) async fn record_if_succeeded(self, store: &Arc<EncryptedStore>, reply: &Value) {
        if !succeeded(reply) {
            return;
        }
        let store = Arc::clone(store);
        let now = wall_now_ms();
        let written = tokio::task::spawn_blocking(move || -> Result<(), StoreOpError> {
            if let Some((enrollment_id, _, _)) = store.resolve_enrollment_token(&self.0)? {
                store.record_enrollment_last_used(&enrollment_id, now)?;
            }
            Ok(())
        })
        .await;
        if !matches!(written, Ok(Ok(()))) {
            tracing::warn!(target: "enrollment", "plugin last-use time not recorded");
        }
    }
}

/// Whether a scoped route reply is a success. Refusals carry `error`; a status reply
/// reports its refusal as `last_error_code`, and a report that was not taken says
/// `accepted` or `cleared` false.
fn succeeded(reply: &Value) -> bool {
    let Some(result) = reply.get("result").and_then(Value::as_object) else {
        return false;
    };
    !result.contains_key("error")
        && result.get("last_error_code").is_none_or(Value::is_null)
        && ["accepted", "cleared"]
            .iter()
            .all(|field| result.get(*field) != Some(&Value::Bool(false)))
}

#[cfg(test)]
#[path = "../tests/support/plugin_reads.rs"]
mod tests;
