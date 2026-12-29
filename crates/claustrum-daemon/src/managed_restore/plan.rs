use std::{collections::HashSet, fmt};

use cortexkit_restore::manifest::How;
use credentials_core::{
    contract::MODULE_ID,
    recovery::restore_context::{
        RestoreDocumentDigest, RestoreMachineId, RestoreModulePrefixes, RestorePlanDigest,
        RestoreRunContext, RestoreRunId,
    },
};

use super::{refusal::Refusal, step::VerifiedStep};

pub(super) const STORE_ENTRY: &str = "claustrum/store";
pub(super) const RECOVERY_ENTRY: &str = "claustrum/recovery";
pub(super) const SIGNED_PAYLOADS_ENTRY: &str = "claustrum/signed-payloads";
pub(super) const SIGNED_ENVELOPES_ENTRY: &str = "claustrum/signed-envelopes";

/// Identifies the caller's selected backup under the destination's registered account.
pub(super) struct BackupSelection<'a> {
    device: &'a str,
    manifest_id: &'a str,
    commit_hash: &'a str,
}

impl<'a> BackupSelection<'a> {
    pub(super) fn new(device: &'a str, manifest_id: &'a str, commit_hash: &'a str) -> Self {
        Self {
            device,
            manifest_id,
            commit_hash,
        }
    }
}

/// The service step after checking the vault's inventory, destination and backup.
pub(super) struct AdmittedPlan<'a> {
    step: &'a VerifiedStep<'a>,
    entries: &'a [String],
    source_machine: Option<&'a str>,
    context: RestoreRunContext,
}

impl<'a> AdmittedPlan<'a> {
    pub(super) fn admit(
        step: &'a VerifiedStep<'a>,
        selection: &BackupSelection<'_>,
    ) -> Result<Self, Refusal> {
        let plan = step.plan();
        let destination = step.destination();
        let source_machine = plan.lost.as_ref().map(|lost| lost.machine_id.as_str());

        // Account membership of the lost computer is separate from the backup identity.
        if plan.this_computer
            || plan.here.machine_id != destination.machine_id()
            || plan.backup.account_id != destination.account_id()
            || plan.backup.device != selection.device
            || plan.backup.manifest_id != selection.manifest_id
            || plan.backup.commit_hash != selection.commit_hash
        {
            return Err(Refusal::binding_changed());
        }

        let mut rows = plan.modules.iter().filter(|row| row.module == MODULE_ID);
        let row = rows.next().ok_or_else(Refusal::binding_changed)?;
        if rows.next().is_some()
            || row.how != How::Running
            || !row.lost_here.is_empty()
            || !valid_entries(&row.entries)
        {
            return Err(Refusal::binding_changed());
        }

        // An older backup may not identify its source. That never proves this
        // computer made it. We import neither machine identity nor pairings here.
        let context = RestoreRunContext::new(
            RestoreRunId::new(step.run())?,
            RestorePlanDigest::from_hex(step.plan_sha256())?,
            RestoreDocumentDigest::from_hex(step.document_sha256())?,
            source_machine.map(RestoreMachineId::new).transpose()?,
            RestoreMachineId::new(&plan.here.machine_id)?,
            RestoreModulePrefixes::new(plan.secrets.clone())?,
        )?;
        Ok(Self {
            step,
            entries: &row.entries,
            source_machine,
            context,
        })
    }

    pub(super) fn step(&self) -> &'a VerifiedStep<'a> {
        self.step
    }

    pub(super) fn entries(&self) -> &'a [String] {
        self.entries
    }

    pub(super) fn context(&self) -> &RestoreRunContext {
        &self.context
    }

    pub(super) fn source_machine(&self) -> Option<&str> {
        self.source_machine
    }
}

fn valid_entries(entries: &[String]) -> bool {
    let mut seen = HashSet::new();
    entries.iter().all(|entry| {
        matches!(
            entry.as_str(),
            STORE_ENTRY | RECOVERY_ENTRY | SIGNED_PAYLOADS_ENTRY | SIGNED_ENVELOPES_ENTRY
        ) && seen.insert(entry.as_str())
    }) && seen.contains(STORE_ENTRY)
        && seen.contains(RECOVERY_ENTRY)
}

impl fmt::Debug for AdmittedPlan<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdmittedPlan").finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
