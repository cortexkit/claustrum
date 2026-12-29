use std::sync::Arc;

use credentials_core::fleet_record_guard::{record_shown, RecordShownError};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{decode_container, lifecycle::transient, now_ms, ContainerParams};
use crate::{blocking_task, ModuleError, ReadSurface};

pub(super) async fn ingest(
    surface: &Arc<ReadSurface>,
    params: &Value,
) -> Result<Option<Value>, ModuleError> {
    let Ok(params) = ContainerParams::deserialize(params) else {
        return Ok(None);
    };
    let Some(bytes) = decode_container(&params.container_b64url) else {
        return Ok(Some(json!({})));
    };
    let serial = Arc::clone(&surface.fleet_carrier.serial).lock_owned().await;
    let surface = Arc::clone(surface);
    let reply = blocking_task(move || {
        // The store task outlives a cancelled waiter. Keep the next carrier delivery behind it.
        let _serial = serial;
        let machine = surface.fleet_record_guard().map(|guard| guard.machine_id());
        match record_shown(surface.store(), machine, &bytes, now_ms()) {
            Ok(()) => json!({}),
            Err(RecordShownError::MachineIdUnavailable) => transient("machine_id_unavailable"),
            Err(RecordShownError::StoreError) => transient("store_error"),
        }
    })
    .await?;
    Ok(Some(reply))
}
