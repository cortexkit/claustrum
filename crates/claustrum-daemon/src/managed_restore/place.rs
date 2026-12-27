use super::{
    call::ManagedCall,
    check::CheckedBinding,
    destination::Destination,
    plan::{AdmittedPlan, BackupSelection},
    refusal::Refusal,
    step::VerifiedStep,
};

pub(super) struct PlaceInputs<'a> {
    checked: &'a CheckedBinding,
    fresh_reply: &'a mut dyn FnMut() -> Option<Vec<u8>>,
}

impl<'a> PlaceInputs<'a> {
    /// The callback obtains a fresh reply from the service. `None` means it was unavailable.
    pub(super) fn new(
        checked: &'a CheckedBinding,
        fresh_reply: &'a mut dyn FnMut() -> Option<Vec<u8>>,
    ) -> Self {
        Self {
            checked,
            fresh_reply,
        }
    }

    pub(super) fn require_checked_plan(&self, plan: &AdmittedPlan<'_>) -> Result<(), Refusal> {
        self.checked.require_match(plan)
    }

    pub(super) fn revalidate(
        self,
        call: &ManagedCall<'_>,
        destination: &Destination<'_>,
        selection: &BackupSelection<'_>,
    ) -> Result<(), Refusal> {
        let bytes = (self.fresh_reply)();
        let step = VerifiedStep::read(call, destination, bytes.as_deref())?;
        let plan = AdmittedPlan::admit(&step, selection)?;
        // The original place step already matched both the call and the checked binding.
        // Matching both again proves the fresh reply authorizes the same action and inputs.
        self.require_checked_plan(&plan)
    }
}

#[cfg(test)]
#[path = "place_tests.rs"]
mod tests;
