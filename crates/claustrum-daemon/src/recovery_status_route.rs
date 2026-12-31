//! Read and repair recovery-key state on a daemon-stamped desktop route.

use std::{path::Path, sync::Arc};

use credentials_core::{
    recovery::{RecoveryChangeActor, RecoveryHealError},
    store::EncryptedStore,
};
use serde_json::{json, Value};
use subc_protocol::{session::OperatorConfirmRequest, EnvelopeHeader};

use crate::{
    admin_surface::AdminSurface,
    blocking_task, desktop_confirm,
    federation::hub_recovery_key::FleetRecovery,
    operator_admission,
    read_surface::ReadSurface,
    recovery_create_route::{no_key_confirmed, require_lease, Refusal},
    RouteEpochs,
};

pub(crate) const STATUS: &str = "recovery.status";
pub(crate) const DISCARD: &str = "recovery.key_change_discard";
const DISCARD_SUMMARY: &str = "Discard the unfinished recovery key change";

pub(crate) async fn serve(
    method: &str,
    surface: &Arc<ReadSurface>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    bind: Option<&operator_admission::OperatorBind>,
    admin: &AdminSurface,
    params: &Value,
) -> Option<Value> {
    let bind = operator_admission::admitted_bind(bind, &routes.0, header, params)?;
    if !params.as_object().is_some_and(serde_json::Map::is_empty) {
        return Some(Refusal::InvalidParams.body());
    }
    let Some(data_dir) = admin.login_data_dir().map(Path::to_path_buf) else {
        return Some(Refusal::Store.body());
    };
    let fleet = admin.fleet_recovery();
    let store = Arc::clone(surface.store());
    if method == STATUS {
        let report = blocking_task(move || status(&store, &data_dir, &fleet))
            .await
            .unwrap_or(Err(Refusal::Store));
        return bind.while_live(&routes.0, || report.unwrap_or_else(Refusal::body));
    }

    match blocking_task(move || store.has_pending_recovery_key()).await {
        Ok(Ok(true)) => (),
        Ok(Ok(false)) => return Some(Refusal::NoRecoveryChange.body()),
        _ => return Some(Refusal::Store.body()),
    }
    bind.while_live(&routes.0, || ())?;
    let prompt = OperatorConfirmRequest::new(DISCARD_SUMMARY, header.channel, header.epoch);
    if let Err(refusal) =
        desktop_confirm::require_confirmation(admin.desktop_confirmation(), prompt, DISCARD).await
    {
        return Some(refusal);
    }

    let surface = Arc::clone(surface);
    let task_routes = Arc::clone(routes);
    let task = bind.while_live(&routes.0, || {
        tokio::task::spawn_blocking(move || {
            let _guard = task_routes
                .recovery_change_lock()
                .lock()
                .map_err(|_| Refusal::Store)?;
            discard(&surface, &data_dir, &fleet)
        })
    })?;
    Some(
        task.await
            .unwrap_or(Err(Refusal::Store))
            .unwrap_or_else(Refusal::body),
    )
}

pub(crate) fn status(
    store: &EncryptedStore,
    data_dir: &Path,
    fleet: &FleetRecovery,
) -> Result<Value, Refusal> {
    let (fleet_id, conflict) = fleet.status();
    let recovery = store
        .live_recovery_status(data_dir, (fleet_id.as_deref(), conflict))
        .map_err(|_| Refusal::Store)?;
    let mut reply = json!({
        "recovery_key_id": recovery.key_id,
        "recovery_change_pending": recovery.change_pending,
        "recovery_key_unreadable": recovery.unreadable,
        "kept_at_ms": recovery.kept_at_ms,
        "passkey_file_made_at_ms": recovery.passkey_file_made_at_ms,
        "password_file_made_at_ms": recovery.password_file_made_at_ms,
        "passkey_file_older_key": recovery.passkey_file_older_key,
        "fleet_recovery_key_id": recovery.fleet_key_id,
        "fleet_recovery_key_conflict": recovery.fleet_key_conflict,
        "vault_opened_at_ms": store.opened_at_ms(),
    });
    recovery.coverage.attach(&mut reply);
    Ok(reply)
}

fn discard(
    surface: &ReadSurface,
    data_dir: &Path,
    fleet: &FleetRecovery,
) -> Result<Value, Refusal> {
    let store = surface.store();
    require_lease(store)?;
    let repaired = store
        .repair_pending_recovery_change_as(data_dir, RecoveryChangeActor::AlfonsoDesktop)
        .map_err(|_| Refusal::Store);
    let report = require_lease(store)
        .and(repaired)
        .and_then(|()| status(store, data_dir, fleet));
    let heal_detail = report
        .as_ref()
        .ok()
        .filter(|reply| reply["recovery_key_unreadable"] == true)
        .map(|_| RecoveryHealError::UnopenableConfirmed);
    surface.update_recovery_health_details(no_key_confirmed(data_dir), heal_detail, report.is_ok());
    report
}
