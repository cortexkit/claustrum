use super::{
    call::ManagedCall,
    check::CheckedBinding,
    destination::Destination,
    plan::{AdmittedPlan, BackupSelection},
    refusal::Refusal,
    step::VerifiedStep,
};

pub(super) struct PlaceInputs<'a> {
    checked: Option<&'a CheckedBinding>,
    fresh_reply: &'a mut dyn FnMut() -> Option<Vec<u8>>,
}

impl<'a> PlaceInputs<'a> {
    /// `checked` is absent when the vault restarted since the check. The callback obtains a
    /// fresh reply from the service; `None` from it means that the service was unavailable.
    pub(super) fn new(
        checked: Option<&'a CheckedBinding>,
        fresh_reply: &'a mut dyn FnMut() -> Option<Vec<u8>>,
    ) -> Self {
        Self {
            checked,
            fresh_reply,
        }
    }

    pub(super) fn require_checked_plan(&self, plan: &AdmittedPlan<'_>) -> Result<(), Refusal> {
        self.checked
            .map_or(Ok(()), |checked| checked.require_match(plan))
    }

    pub(super) fn revalidate(
        self,
        admitted: &CheckedBinding,
        call: &ManagedCall<'_>,
        destination: &Destination<'_>,
        selection: &BackupSelection<'_>,
    ) -> Result<(), Refusal> {
        let bytes = (self.fresh_reply)();
        let step = VerifiedStep::read(call, destination, bytes.as_deref())?;
        let plan = AdmittedPlan::admit(&step, selection)?;
        // The step that began this place already matched the call and any earlier check.
        // Matching it again proves the fresh reply authorizes the same action and inputs.
        admitted.require_match(&plan)
    }
}

#[cfg(test)]
#[path = "place_tests.rs"]
mod tests;
