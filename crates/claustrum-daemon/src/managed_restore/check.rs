use std::{collections::BTreeMap, ffi::OsString, fmt, path::Path};

use cortexkit_restore::{answer::Answer, call::Call, run::Phase};
use credentials_core::{
    recovery::{recovery_key_id, restore_context::RestoreRunContext},
    store::{RestoreError, RestoreMode, RestoreSourceError},
};

#[cfg(test)]
use credentials_core::recovery::RecoveryKey;

use super::{
    answer,
    call::{ManagedCall, WrongCall},
    destination::Destination,
    handoff::VerifiedHandoff,
    place::PlaceInputs,
    plan::{AdmittedPlan, BackupSelection},
    refusal::Refusal,
    scratch::with_verified_copy,
    serve::Material,
    step::VerifiedStep,
    working_source::WorkingSource,
};

/// A successful preview of the source, not a replay of an already committed receipt.
/// Kept only in memory so a later place can require exactly the same authorization.
#[derive(PartialEq, Eq)]
pub(super) struct CheckedBinding {
    run: String,
    plan_sha256: String,
    document_sha256: String,
    module_prefixes: BTreeMap<String, Vec<String>>,
    backup_device: String,
    backup_manifest_id: String,
    backup_commit_hash: String,
    source_machine: Option<String>,
    target_machine: String,
    account_id: String,
    registered_storage: serde_json::Value,
    // OsString preserves exact spelling when compared, unlike PathBuf.
    folder: OsString,
}

impl CheckedBinding {
    fn from_check(plan: &AdmittedPlan<'_>) -> Self {
        let step = plan.step();
        let approved = step.plan();
        Self {
            run: step.run().into(),
            plan_sha256: step.plan_sha256().into(),
            document_sha256: step.document_sha256().into(),
            module_prefixes: approved.secrets.clone(),
            backup_device: approved.backup.device.clone(),
            backup_manifest_id: approved.backup.manifest_id.clone(),
            backup_commit_hash: approved.backup.commit_hash.clone(),
            source_machine: plan.source_machine().map(str::to_owned),
            target_machine: approved.here.machine_id.clone(),
            account_id: approved.backup.account_id.clone(),
            registered_storage: step.registered_storage().clone(),
            folder: step.folder().as_os_str().to_owned(),
        }
    }

    pub(super) fn require_match(&self, plan: &AdmittedPlan<'_>) -> Result<(), Refusal> {
        let step = plan.step();
        let approved = step.plan();
        if self.run == step.run()
            && self.plan_sha256 == step.plan_sha256()
            && self.document_sha256 == step.document_sha256()
            && self.module_prefixes == approved.secrets
            && self.backup_device == approved.backup.device
            && self.backup_manifest_id == approved.backup.manifest_id
            && self.backup_commit_hash == approved.backup.commit_hash
            && self.source_machine.as_deref() == plan.source_machine()
            && self.target_machine == approved.here.machine_id
            && self.account_id == approved.backup.account_id
            && &self.registered_storage == step.registered_storage()
            && self.folder == step.folder().as_os_str()
        {
            Ok(())
        } else {
            Err(Refusal::binding_changed())
        }
    }
}

impl fmt::Debug for CheckedBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckedBinding").finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub(super) struct Outcome {
    pub(super) answer: Answer,
    pub(super) checked: Option<CheckedBinding>,
    pub(super) earlier: Option<EarlierRefusal>,
    pub(super) cleanup_failed: bool,
}

#[derive(Debug)]
pub(crate) struct EarlierRefusal {
    binding: CheckedBinding,
    pub(crate) context: RestoreRunContext,
    pub(crate) needs_key_id: Option<String>,
}

impl EarlierRefusal {
    pub(super) fn matches_plan(&self, run: &str, plan: &str, account: &str, machine: &str) -> bool {
        self.binding.run == run
            && self.binding.plan_sha256 == plan
            && self.binding.account_id == account
            && self.binding.target_machine == machine
    }
}

impl Outcome {
    fn finish(
        result: Result<(Answer, Option<CheckedBinding>), Refusal>,
        cleanup_failed: bool,
    ) -> Self {
        let (answer, checked) = result.unwrap_or_else(|refusal| (refusal.into_answer(), None));
        Self {
            answer,
            checked,
            earlier: None,
            cleanup_failed,
        }
    }
}

#[cfg(test)]
pub(super) fn run(
    call: &Call,
    destination: &Destination<'_>,
    selection: &BackupSelection<'_>,
    reply_bytes: Option<&[u8]>,
    scratch_parent: Option<&Path>,
    recovery_key: Option<&RecoveryKey>,
    place: Option<PlaceInputs<'_>>,
) -> Result<Outcome, WrongCall> {
    run_keyed(
        call,
        destination,
        selection,
        reply_bytes,
        scratch_parent,
        StepKey::Fixture(recovery_key),
        place,
    )
}

pub(super) enum StepKey<'a> {
    #[cfg(test)]
    Fixture(Option<&'a RecoveryKey>),
    Route(Box<dyn FnOnce() -> Result<Option<Material>, Refusal> + 'a>),
}

pub(super) fn run_keyed(
    call: &Call,
    destination: &Destination<'_>,
    selection: &BackupSelection<'_>,
    reply_bytes: Option<&[u8]>,
    scratch_parent: Option<&Path>,
    recovery_key: StepKey<'_>,
    place: Option<PlaceInputs<'_>>,
) -> Result<Outcome, WrongCall> {
    let call = ManagedCall::try_from(call)?;
    Ok(execute(
        &call,
        destination,
        selection,
        reply_bytes,
        scratch_parent,
        recovery_key,
        place,
    )
    .unwrap_or_else(|refusal| Outcome::finish(Err(refusal), false)))
}

fn execute(
    call: &ManagedCall<'_>,
    destination: &Destination<'_>,
    selection: &BackupSelection<'_>,
    reply_bytes: Option<&[u8]>,
    scratch_parent: Option<&Path>,
    recovery_key: StepKey<'_>,
    place: Option<PlaceInputs<'_>>,
) -> Result<Outcome, Refusal> {
    let step = VerifiedStep::read(call, destination, reply_bytes)?;
    let plan = AdmittedPlan::admit(&step, selection)?;
    let destination = step.destination();
    let check = step.phase() == Phase::Check;
    let replay = destination.store().replay_restore_receipt(plan.context());
    // A skip does not use any key, even if a key for another restore is held.
    if let Some(skip) = replay
        .as_ref()
        .ok()
        .and_then(Option::as_ref)
        .and_then(|summary| summary.skipped())
    {
        return Ok(Outcome::finish(
            answer::skipped_earlier_key(skip.needs_key_id()).map(|answer| (answer, None)),
            false,
        ));
    }
    let (key, material) = match recovery_key {
        #[cfg(test)]
        StepKey::Fixture(key) => (key, None),
        StepKey::Route(resolve) => (None, resolve()?),
    };
    if material
        .as_ref()
        .is_some_and(|held| !held.selection().matches(step.plan()))
    {
        return Err(Refusal::binding_changed());
    }
    if let Some(summary) = replay? {
        let answer = if check {
            answer::would_place(&summary, 0)
        } else {
            answer::placed(&summary)?
        };
        return Ok(Outcome::finish(Ok((answer, None)), false));
    }

    if !plan.can_be_opened() {
        // Nothing is read or changed, so the other parts can go on with their own data.
        return Ok(Outcome::finish(
            answer::cannot_be_opened().map(|answer| (answer, None)),
            false,
        ));
    }

    let place = if check {
        None
    } else {
        let place = place.ok_or_else(Refusal::missing_check)?;
        place.require_checked_plan(&plan)?;
        Some(place)
    };
    let key = material
        .as_ref()
        .map(Material::step_key)
        .or(key)
        .ok_or_else(Refusal::missing_recovery_key)?;
    let handoff = VerifiedHandoff::open(&plan)?;
    let (result, cleanup_failed) = with_verified_copy(scratch_parent, &handoff, |copy| {
        let source = WorkingSource::prepare(copy)?;
        let restore = |mode| {
            if let Some(earlier) = material.as_ref().and_then(|m| m.earlier.as_ref()) {
                earlier.audit_use(destination.store())?;
            }
            let result = source.restore(destination, key, plan.context(), mode);
            let (Err(RestoreError::Source(RestoreSourceError::WrongRecoveryKey)), Some(held)) =
                (&result, &material)
            else {
                return result.map_err(Refusal::from);
            };
            let needs = source.listed_recovery_key_id();
            if needs
                .as_ref()
                .is_some_and(|id| id == &recovery_key_id(&held.key) || id == &recovery_key_id(key))
            {
                return Err(RestoreSourceError::WrongRecoveryKey.into());
            }
            Err(Refusal::earlier_recovery_key(needs))
        };
        if let Some(place) = place {
            // Core can still commit if the run expires after this callback. Checking later
            // would require a service query inside core's source transaction.
            place.revalidate(
                &CheckedBinding::from_check(&plan),
                call,
                destination,
                selection,
            )?;
            #[cfg(test)]
            super::test_support::record_restore_event(super::test_support::RestoreEvent::Apply);
            let report = restore(RestoreMode::Apply)?;
            return Ok((answer::placed(&report.summary)?, None));
        }
        let report = restore(RestoreMode::Check)?;
        if report.replay {
            // A place committed while we prepared the source; preview its receipt instead.
            return Ok((answer::would_place(&report.summary, 0), None));
        }
        // Report the copied file bytes. Core may change the database size during schema
        // migration, but the adapter did not measure that change.
        Ok((
            answer::would_place(&report.summary, copy.copied_bytes()),
            Some(CheckedBinding::from_check(&plan)),
        ))
    });
    let earlier = result
        .as_ref()
        .err()
        .and_then(Refusal::earlier_key_id)
        .map(|id| EarlierRefusal {
            binding: CheckedBinding::from_check(&plan),
            needs_key_id: id.map(str::to_owned),
            context: plan.into_context(),
        });
    let mut outcome = Outcome::finish(result, cleanup_failed);
    outcome.earlier = earlier;
    Ok(outcome)
}

#[cfg(test)]
#[path = "check_tests.rs"]
mod tests;
