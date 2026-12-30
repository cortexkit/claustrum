use std::{
    fmt,
    path::{Path, PathBuf},
};

use cortexkit_restore::{
    plan::Plan,
    run::{Phase, RestoreRunReply, RestoreRunRequest, RunError},
};
use credentials_core::contract::MODULE_ID;

use super::{call::ManagedCall, destination::Destination, refusal::Refusal};

pub(super) fn run_request(call: &ManagedCall<'_>) -> RestoreRunRequest {
    RestoreRunRequest::new(call.run())
}

pub(crate) fn decode_run_reply(bytes: &[u8]) -> Result<RestoreRunReply, RunError> {
    RestoreRunReply::decode(bytes)
}

/// A confirmed service step matched to the local call and destination.
pub(super) struct VerifiedStep<'a> {
    run: String,
    phase: Phase,
    folder: PathBuf,
    plan: Plan,
    plan_sha256: String,
    document_sha256: String,
    registered_storage: serde_json::Value,
    destination: &'a Destination<'a>,
}

impl<'a> VerifiedStep<'a> {
    /// `reply_bytes` must come from the caller's own fresh `restore.run` query.
    /// No reply means the service was unavailable; the call alone authorizes nothing.
    pub(super) fn read(
        call: &ManagedCall<'_>,
        destination: &'a Destination<'a>,
        reply_bytes: Option<&[u8]>,
    ) -> Result<Self, Refusal> {
        let request = run_request(call);
        let reply = decode_run_reply(reply_bytes.ok_or_else(Refusal::unverified_run)?)?;
        reply.verify_step_for(&request.run, MODULE_ID)?;
        let RestoreRunReply {
            run,
            confirmed_at_ms: Some(1..),
            plan: Some(plan),
            plan_sha256: Some(plan_sha256),
            step: Some(step),
            ..
        } = reply
        else {
            return Err(Refusal::unverified_run());
        };
        // The shared verifier checks the syntax of any supplied digest, but allows omission.
        let document_sha256 = step.document_sha256.ok_or_else(Refusal::unverified_run)?;

        let folder = step
            .folder
            // Path equality normalizes some spellings; only the service's exact path matches.
            .filter(|folder| {
                folder.is_absolute() && folder.as_os_str() == call.folder().as_os_str()
            })
            .ok_or_else(Refusal::binding_changed)?;
        if step.phase != call.phase() {
            return Err(Refusal::binding_changed());
        }
        let registered_storage = step
            .storage
            .filter(|storage| destination.matches_registration(Some(storage)))
            .ok_or_else(Refusal::binding_changed)?;

        Ok(Self {
            run,
            phase: step.phase,
            folder,
            plan,
            plan_sha256,
            document_sha256,
            registered_storage,
            destination,
        })
    }

    pub(super) fn run(&self) -> &str {
        &self.run
    }

    pub(super) fn phase(&self) -> Phase {
        self.phase
    }

    pub(super) fn folder(&self) -> &Path {
        &self.folder
    }

    pub(super) fn plan(&self) -> &Plan {
        &self.plan
    }

    pub(super) fn plan_sha256(&self) -> &str {
        &self.plan_sha256
    }

    pub(super) fn document_sha256(&self) -> &str {
        &self.document_sha256
    }

    pub(super) fn registered_storage(&self) -> &serde_json::Value {
        &self.registered_storage
    }

    pub(super) fn destination(&self) -> &'a Destination<'a> {
        self.destination
    }
}

impl fmt::Debug for VerifiedStep<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedStep").finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "step_tests.rs"]
mod tests;
