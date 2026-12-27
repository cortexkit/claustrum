use std::{collections::BTreeMap, ffi::OsString, fmt, path::Path};

use cortexkit_restore::{answer::Answer, call::Call, run::Phase};
use credentials_core::{recovery::RecoveryKey, store::RestoreMode};

use super::{
    answer,
    call::{ManagedCall, WrongCall},
    destination::Destination,
    handoff::VerifiedHandoff,
    plan::{AdmittedPlan, BackupSelection},
    refusal::Refusal,
    scratch::with_verified_copy,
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
    source_machine: String,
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
            source_machine: plan.source_machine().into(),
            target_machine: approved.here.machine_id.clone(),
            account_id: approved.backup.account_id.clone(),
            registered_storage: step.registered_storage().clone(),
            folder: step.folder().as_os_str().to_owned(),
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
    pub(super) cleanup_failed: bool,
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
            cleanup_failed,
        }
    }
}

pub(super) fn run(
    call: &Call,
    destination: &Destination<'_>,
    selection: &BackupSelection<'_>,
    reply_bytes: Option<&[u8]>,
    scratch_parent: Option<&Path>,
    recovery_key: Option<&RecoveryKey>,
) -> Result<Outcome, WrongCall> {
    let call = ManagedCall::try_from(call)?;
    Ok(execute(
        &call,
        destination,
        selection,
        reply_bytes,
        scratch_parent,
        recovery_key,
    )
    .unwrap_or_else(|refusal| Outcome::finish(Err(refusal), false)))
}

fn execute(
    call: &ManagedCall<'_>,
    destination: &Destination<'_>,
    selection: &BackupSelection<'_>,
    reply_bytes: Option<&[u8]>,
    scratch_parent: Option<&Path>,
    recovery_key: Option<&RecoveryKey>,
) -> Result<Outcome, Refusal> {
    let step = VerifiedStep::read(call, destination, reply_bytes)?;
    let plan = AdmittedPlan::admit(&step, selection)?;
    let destination = step.destination();
    let check = step.phase() == Phase::Check;
    if let Some(summary) = destination.store().replay_restore_receipt(plan.context())? {
        let answer = if check {
            answer::would_place(&summary, 0)
        } else {
            answer::placed(&summary)?
        };
        return Ok(Outcome::finish(Ok((answer, None)), false));
    }

    if !check {
        // A place without a receipt needs a checked binding, which this entry point has not received.
        return Err(Refusal::missing_check());
    }
    let key = recovery_key.ok_or_else(Refusal::missing_recovery_key)?;
    let handoff = VerifiedHandoff::open(&plan)?;
    let (result, cleanup_failed) = with_verified_copy(scratch_parent, &handoff, |copy| {
        let source = WorkingSource::prepare(copy)?;
        let report = source.restore(destination, key, plan.context(), RestoreMode::Check)?;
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
    Ok(Outcome::finish(result, cleanup_failed))
}

#[cfg(test)]
#[path = "check_tests.rs"]
mod tests;
