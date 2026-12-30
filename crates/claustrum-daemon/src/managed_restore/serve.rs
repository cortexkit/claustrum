//! Run a confirmed restore step in the vault that is serving.
//!
//! `ck-claustrum restore` only passes the call on. The serving vault asks the service about
//! the run itself, so neither the caller nor its arguments authorize anything.

use std::{path::PathBuf, sync::Arc, time::Duration};

use claustrum_outbound::outbound::OutboundClient;
use cortexkit_restore::{
    answer::Answer,
    call::{Call, CallKind},
    run::RestoreRunRequest,
};
use cortexkit_store::StorageDescriptor;
use credentials_core::{recovery::RecoveryKey, store::EncryptedStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame};
use tokio::sync::mpsc;

use super::{
    check::{self, CheckedBinding},
    destination::Destination,
    place::PlaceInputs,
    plan::BackupSelection,
    refusal::Refusal,
    step::decode_run_reply,
};
use crate::{
    blocking_task, restore_key_route, send_route_result, uniform_not_found, wrap_result,
    ModuleError, ReadSurface, RouteEpochs,
};

pub(crate) const STEP: &str = "recovery.restore_step";
const RUN_QUERY_TIME: Duration = Duration::from_secs(15);

/// Runs one restore step at a time and remembers the last successful check.
#[derive(Clone, Default)]
pub(crate) struct Steps(Arc<tokio::sync::Mutex<Option<CheckedBinding>>>);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Params {
    run: String,
    folder: String,
    check: bool,
}

impl Params {
    /// `None` for a call that the running vault doesn't take, or a folder that isn't UTF-8.
    pub(crate) fn from_call(call: &Call) -> Option<Self> {
        let (folder, check) = match &call.kind {
            CallKind::Check { folder } => (folder, true),
            CallKind::TakeOver {
                folder,
                replace: false,
            } => (folder, false),
            _ => return None,
        };
        Some(Self {
            run: call.run.clone()?,
            folder: folder.to_str()?.to_owned(),
            check,
        })
    }

    fn into_call(self) -> Call {
        let folder = PathBuf::from(self.folder);
        Call {
            kind: if self.check {
                CallKind::Check { folder }
            } else {
                CallKind::TakeOver {
                    folder,
                    replace: false,
                }
            },
            run: Some(self.run),
            json: true,
        }
    }
}

/// Asks the service about a run. `None` means that it gave no answer.
#[async_trait::async_trait]
pub(super) trait Service: Send + Sync + 'static {
    async fn ask(&self, run: &str) -> Option<Vec<u8>>;
}

#[async_trait::async_trait]
impl Service for Option<OutboundClient> {
    async fn ask(&self, run: &str) -> Option<Vec<u8>> {
        self.as_ref()?
            .control_request_raw(&json!(RestoreRunRequest::new(run)), RUN_QUERY_TIME)
            .await
            .ok()
            .map(|body| body.expose().to_vec())
    }
}

/// The vault that takes the data over, as the service registered it.
pub(super) struct Vault {
    pub(super) store: Arc<EncryptedStore>,
    pub(super) descriptor: StorageDescriptor,
    pub(super) machine_id: String,
    pub(super) account_id: String,
}

/// The entered recovery key and the backup that it is bound to.
pub(crate) struct Material {
    pub(crate) key: RecoveryKey,
    pub(crate) device: String,
    pub(crate) manifest_id: String,
    pub(crate) commit_hash: String,
}

pub(super) async fn run(
    steps: &Steps,
    vault: Vault,
    call: Call,
    service: Arc<impl Service>,
    material: impl FnOnce(&str, Option<&[u8]>) -> Result<Option<Material>, Refusal>,
) -> Result<Answer, ModuleError> {
    // The lock goes along into the blocking task, which also runs on when the caller leaves.
    let mut checked = Arc::clone(&steps.0).lock_owned().await;
    let id = call.run.clone().unwrap_or_default();
    let reply = service.ask(&id).await;
    let material = match material(&id, reply.as_deref()) {
        Ok(material) => material,
        Err(refusal) => return Ok(refusal.into_answer()),
    };
    let handle = tokio::runtime::Handle::current();
    blocking_task(move || {
        let asked = reply.as_deref().and_then(|body| decode_run_reply(body).ok());
        // Without an entered key only an already finished restore can be answered, and that
        // answer needs no selection of its own.
        let planned = asked.as_ref().and_then(|reply| reply.plan.as_ref());
        let selection = match (&material, planned) {
            (Some(held), _) => {
                BackupSelection::new(&held.device, &held.manifest_id, &held.commit_hash)
            }
            (None, Some(plan)) => BackupSelection::new(
                &plan.backup.device,
                &plan.backup.manifest_id,
                &plan.backup.commit_hash,
            ),
            (None, None) => BackupSelection::new("", "", ""),
        };
        // The service made this empty private folder for the step, on the vault's own disk and
        // outside its data folder. A vault that keeps running puts nothing else there.
        let scratch = asked
            .as_ref()
            .and_then(|reply| reply.step.as_ref()?.undo.as_deref());
        let destination = Destination::new(
            &vault.store,
            &vault.descriptor,
            &vault.machine_id,
            &vault.account_id,
        );
        let mut fresh = || handle.block_on(service.ask(&id));
        // A vault that restarted since the check remembers none. The service gives out the
        // place only after a successful check of the same plan.
        let earlier = checked.take().filter(|checked| checked.is_for(&id));
        let place = PlaceInputs::new(earlier.as_ref(), &mut fresh);
        let outcome = check::run(
            &call,
            &destination,
            &selection,
            reply.as_deref(),
            scratch,
            material.as_ref().map(|held| &held.key),
            Some(place),
        );
        let Ok(outcome) = outcome else {
            return Refusal::binding_changed().into_answer();
        };
        if outcome.cleanup_failed {
            tracing::warn!(target: "claustrum.restore", "could not delete the restore's working copy");
        }
        *checked = outcome.checked.or(earlier);
        outcome.answer
    })
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    routes: &Arc<RouteEpochs>,
    surface: &Arc<ReadSurface>,
    outbound: Option<&OutboundClient>,
    descriptor: Option<&StorageDescriptor>,
    admitted: bool,
    params: &Value,
) -> Result<(), ModuleError> {
    if !admitted {
        return send_route_result(writer, header, uniform_not_found()).await;
    }
    let Ok(params) = Params::deserialize(params) else {
        let refusal = json!({"error":{"code":"invalid_params","class":"permanent"}});
        return send_route_result(writer, header, wrap_result(refusal)).await;
    };
    let Some(descriptor) = descriptor else {
        return send_answer(writer, header, Refusal::unverified_run().into_answer()).await;
    };
    let accounts = Arc::clone(surface);
    let account = blocking_task(move || accounts.verified_local_account()).await?;
    let account_id = account.unwrap_or_default();
    let vault = Vault {
        store: Arc::clone(surface.store()),
        descriptor: descriptor.clone(),
        machine_id: surface
            .fleet_record_guard()
            .map(|guard| guard.machine_id().to_owned())
            .unwrap_or_default(),
        account_id: account_id.clone(),
    };
    let keys = routes.restore_keys();
    let answer = run(
        keys.steps(),
        vault,
        params.into_call(),
        Arc::new(outbound.cloned()),
        |run, reply| {
            restore_key_route::material_for_step(keys, &account_id, run, reply)
                .map_err(|()| Refusal::binding_changed())
        },
    )
    .await?;
    send_answer(writer, header, answer).await
}

async fn send_answer(
    writer: &mpsc::Sender<Frame>,
    header: EnvelopeHeader,
    answer: Answer,
) -> Result<(), ModuleError> {
    let body = serde_json::to_value(answer).map_err(ModuleError::Json)?;
    send_route_result(writer, header, wrap_result(body)).await
}

#[cfg(test)]
#[path = "serve_tests.rs"]
mod tests;
