use std::sync::Arc;

use credentials_core::fleet_record_guard::sign_record;
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame, Principal};
use tokio::sync::mpsc;

use crate::{
    blocking_task, federation::RouteCaller, invalid_params, send_route_result, uniform_not_found,
    wrap_result, ModuleError, ReadSurface,
};

pub(crate) const RECORD_SIGN: &str = "fleet.record_sign";
pub(crate) const CAPABILITY: &str = "fleet-record-sign/v1";

pub(crate) enum Admission {
    Sign,
    List,
    Refuse,
}

/// Keep Callosum's signing and query-only access separate from epoch sealers.
pub(crate) fn admission(caller: &RouteCaller, method: &str) -> Option<Admission> {
    let callosum = matches!(caller, RouteCaller::Principal(context)
        if matches!(context.as_ref(), Some(Principal::Reserved { module_id }) if module_id == "callosum"));
    match (method, callosum) {
        (RECORD_SIGN, true) => Some(Admission::Sign),
        (RECORD_SIGN, false) => Some(Admission::Refuse),
        ("fleet.list", true) => Some(Admission::List),
        _ => None,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignParams {
    record_b64url: String,
}

impl Admission {
    pub(crate) async fn serve(
        self,
        writer: &mpsc::Sender<Frame>,
        header: EnvelopeHeader,
        surface: &Arc<ReadSurface>,
        params: &Value,
    ) -> Result<(), ModuleError> {
        let surface = Arc::clone(surface);
        let reply = match self {
            Self::Refuse => uniform_not_found(),
            Self::List if params.as_object().is_some_and(serde_json::Map::is_empty) => {
                blocking_task(move || match surface.store().fleet_list() {
                    Ok(list) => wrap_result(list),
                    Err(error) => {
                        wrap_result(json!({"error":{"code":error.code(),"class":error.class()}}))
                    }
                })
                .await?
            }
            Self::Sign if params.is_object() => {
                let Ok(params) = SignParams::deserialize(params) else {
                    return bad_params(writer, header).await;
                };
                blocking_task(move || {
                    match sign_record(
                        surface.store(),
                        surface.fleet_record_guard(),
                        &params.record_b64url,
                    ) {
                        Ok(signed) => wrap_result(signed),
                        Err(error) => wrap_result(json!({"error":error})),
                    }
                })
                .await?
            }
            _ => return bad_params(writer, header).await,
        };
        send_route_result(writer, header, reply).await
    }
}

async fn bad_params(
    writer: &mpsc::Sender<Frame>,
    header: EnvelopeHeader,
) -> Result<(), ModuleError> {
    invalid_params(
        writer,
        header.ver,
        header.channel,
        header.epoch,
        header.corr,
        "invalid fleet parameters",
    )
    .await
}
