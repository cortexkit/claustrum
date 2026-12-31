//! Run a confirmed restore step in the vault that is serving.
//!
//! `ck-claustrum restore` only passes the call on. The serving vault asks the service about
//! the run itself, so neither the caller nor its arguments authorize anything.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use claustrum_outbound::outbound::OutboundClient;
use cortexkit_restore::{
    answer::Answer,
    call::{Call, CallKind},
    run::RestoreRunRequest,
};
use cortexkit_store::StorageDescriptor;
use credentials_core::{
    recovery::RecoveryKey,
    store::{EncryptedStore, RestoreError},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame};
use tokio::sync::mpsc;

use super::{
    check::{self, CheckedBinding, EarlierRefusal, StepKey},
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

/// Runs one restore step at a time; retains successful checks and earlier-key refusals.
#[derive(Clone, Default)]
pub(crate) struct Steps(Arc<tokio::sync::Mutex<StepState>>);

#[derive(Default)]
struct StepState {
    checked: Option<CheckedBinding>,
    earlier: HashMap<String, Arc<EarlierRefusal>>,
}

impl Steps {
    pub(crate) async fn begin_skip(&self) -> PendingSkip {
        PendingSkip(Arc::clone(&self.0).lock_owned().await)
    }

    pub(crate) async fn earlier(
        &self,
        run: &str,
        plan: &str,
        account: &str,
        machine: &str,
    ) -> Option<Arc<EarlierRefusal>> {
        self.0
            .lock()
            .await
            .earlier
            .get(run)
            .filter(|earlier| earlier.matches_plan(run, plan, account, machine))
            .cloned()
    }
}

/// A skip and a place cannot act on the same step at once.
pub(crate) struct PendingSkip(tokio::sync::OwnedMutexGuard<StepState>);

impl PendingSkip {
    pub(crate) fn earlier(
        &self,
        run: &str,
        plan: &str,
        account: &str,
        machine: &str,
    ) -> Option<&EarlierRefusal> {
        self.0
            .earlier
            .get(run)
            .map(Arc::as_ref)
            .filter(|earlier| earlier.matches_plan(run, plan, account, machine))
    }
}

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
            // The arguments never have `--replace` beside a run.
            CallKind::TakeOver { folder, .. } => (folder, false),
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
    pub(crate) earlier: Option<EarlierKey>,
    pub(crate) device: String,
    pub(crate) manifest_id: String,
    pub(crate) commit_hash: String,
}

impl Material {
    pub(super) fn step_key(&self) -> &RecoveryKey {
        self.earlier
            .as_ref()
            .map_or(&self.key, |earlier| &earlier.key)
    }

    pub(super) fn selection(&self) -> BackupSelection<'_> {
        BackupSelection::new(&self.device, &self.manifest_id, &self.commit_hash)
    }
}

/// Key bytes cloned for a step share one audit flag with the retained key.
pub(crate) struct EarlierKey {
    pub(crate) key: RecoveryKey,
    audited: Arc<Mutex<bool>>,
}

impl EarlierKey {
    pub(crate) fn new(key: RecoveryKey) -> Self {
        Self {
            key,
            audited: Arc::default(),
        }
    }

    pub(crate) fn for_step(&self) -> Self {
        Self {
            key: RecoveryKey::new(*self.key.expose()),
            audited: Arc::clone(&self.audited),
        }
    }

    pub(super) fn audit_use(&self, store: &EncryptedStore) -> Result<(), RestoreError> {
        let mut audited = self.audited.lock().unwrap();
        if !*audited {
            store.audit_earlier_restore_key(&self.key)?;
            *audited = true;
        }
        Ok(())
    }
}

pub(super) async fn run(
    steps: &Steps,
    vault: Vault,
    call: Call,
    service: Arc<impl Service>,
    material: impl FnOnce(&str, Option<&[u8]>) -> Result<Option<Material>, Refusal> + Send + 'static,
) -> Result<Answer, ModuleError> {
    // The lock goes along into the blocking task, which also runs on when the caller leaves.
    let mut step_state = Arc::clone(&steps.0).lock_owned().await;
    let id = call.run.clone().unwrap_or_default();
    let reply = service.ask(&id).await;
    let handle = tokio::runtime::Handle::current();
    blocking_task(move || {
        let asked = reply.as_deref().and_then(|body| decode_run_reply(body).ok());
        // Verify the step before binding any held key. A skip needs no key at all.
        let selection = match asked.as_ref().and_then(|reply| reply.plan.as_ref()) {
            Some(plan) => BackupSelection::new(
                &plan.backup.device,
                &plan.backup.manifest_id,
                &plan.backup.commit_hash,
            ),
            None => BackupSelection::new("", "", ""),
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
        let checked = step_state.checked.take();
        let place = PlaceInputs::new(checked.as_ref(), &mut fresh);
        let outcome = check::run_keyed(
            &call,
            &destination,
            &selection,
            reply.as_deref(),
            scratch,
            StepKey::Route(Box::new(|| material(&id, reply.as_deref()))),
            Some(place),
        );
        let Ok(outcome) = outcome else {
            return Refusal::binding_changed().into_answer();
        };
        if outcome.cleanup_failed {
            tracing::warn!(target: "claustrum.restore", "could not delete the restore's working copy");
        }
        step_state.checked = outcome.checked.or(checked);
        if let Some(earlier) = outcome.earlier {
            step_state.earlier.insert(id, Arc::new(earlier));
        } else if outcome.answer.result == cortexkit_restore::answer::AnswerResult::Placed {
            step_state.earlier.remove(&id);
        }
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
    let key_routes = Arc::clone(routes);
    let answer = run(
        keys.steps(),
        vault,
        params.into_call(),
        Arc::new(outbound.cloned()),
        move |run, reply| {
            restore_key_route::material_for_step(key_routes.restore_keys(), &account_id, run, reply)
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
