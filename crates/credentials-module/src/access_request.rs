//! Desktop requests for access that only an approval can grant.

use std::sync::Arc;

use credentials_core::{
    agent_secret::SecretError,
    store::{AccessRequestOutcome, EncryptedStore},
};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::EnvelopeHeader;

use crate::{
    access_cingulate::Cingulate,
    federation::OutboundClient,
    operator_admission::{admitted_bind, decode_op, OperatorBind},
    secret_phone::broker_action_clock,
    RouteEpochs,
};

pub(crate) const OP_REQUEST: &str = "operator.request";
pub(crate) const OP_STATUS: &str = "operator.request_status";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestParams {
    request_key: String,
    op: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusParams {
    request_id: String,
}

pub(crate) async fn serve(
    method: &str,
    store: &Arc<EncryptedStore>,
    outbound: Option<&OutboundClient>,
    bind: Option<&OperatorBind>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    params: Value,
) -> Option<Value> {
    admitted_bind(bind, &routes.0, header, &params)?;
    let store = Arc::clone(store);
    let worker_store = Arc::clone(&store);
    let worker_routes = Arc::clone(routes);
    let status = match method {
        OP_STATUS => true,
        OP_REQUEST => false,
        _ => return None,
    };
    // The wall clock outside tests; recorded samples fix it (captured on this thread
    // before the blocking hand-off).
    let clock = broker_action_clock();
    let outcome = tokio::task::spawn_blocking(move || {
        if !worker_routes.matches(header.channel, header.epoch) {
            return None;
        }
        Some(if status {
            match serde_json::from_value::<StatusParams>(params) {
                Ok(params) => worker_store
                    .access_request_status(&params.request_id, clock)
                    .map(AccessRequestOutcome::Reply),
                Err(_) => Err(SecretError::InvalidParams),
            }
        } else {
            match serde_json::from_value::<RequestParams>(params) {
                Ok(params) => match decode_op(params.op) {
                    Some(op) => worker_store.request_access(&params.request_key, &op, clock),
                    None => Err(SecretError::InvalidParams),
                },
                Err(_) => Err(SecretError::InvalidParams),
            }
        })
    })
    .await
    .unwrap_or(Some(Err(SecretError::StoreError)))?;

    Some(match outcome {
        Ok(AccessRequestOutcome::Reply(reply)) => reply,
        Ok(AccessRequestOutcome::File(filing)) => {
            let filed = match outbound {
                Some(outbound) => Cingulate::new(outbound).file(&store, &filing).await,
                None => false,
            };
            routes.access_card_wake().notify_one();
            if filed {
                filing.approval_required()
            } else {
                json!({"error":{"code":"card_unavailable","class":"transient"}})
            }
        }
        Err(error) => error.body(),
    })
}
