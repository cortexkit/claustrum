use std::sync::Arc;

use credentials_core::store::EncryptedStore;
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame};
use tokio::sync::mpsc;

use crate::ModuleError;

pub(crate) const OP: &str = "github_app.present";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    app_id: String,
}

pub(crate) async fn serve(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    store: &Arc<EncryptedStore>,
    params: &Value,
) -> Result<(), ModuleError> {
    let app_id = params
        .as_object()
        .and_then(|_| serde_json::from_value::<Params>(params.clone()).ok())
        .and_then(|params| {
            let id: u64 = params.app_id.parse().ok()?;
            (id > 0 && id.to_string() == params.app_id).then_some(id)
        });
    let Some(app_id) = app_id else {
        return crate::invalid_params(
            writer,
            header.ver,
            header.channel,
            header.epoch,
            header.corr,
            "invalid github_app.present parameters",
        )
        .await;
    };
    let store = Arc::clone(store);
    let reply = match tokio::task::spawn_blocking(move || store.github_app_present(app_id)).await {
        Ok(Ok(present)) => json!({"present":present}),
        _ => json!({"error":{"code":"store_error","class":"transient"}}),
    };
    crate::send_route_result(writer, header, crate::wrap_result(reply)).await
}
