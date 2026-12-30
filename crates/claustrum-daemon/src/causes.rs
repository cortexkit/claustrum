//! Only facts the vault itself knows. Never copy a provider's error, a credential id or a
//! request parameter into a cause. The published list owns the group for each code.

use cortexkit_causes::{Cause, CauseList};
use std::sync::LazyLock;

pub(crate) use credentials_core::{cause_code as code, causes::Code};

static LIST: LazyLock<CauseList> = LazyLock::new(|| {
    CauseList::parse(credentials_core::causes::PUBLISHED).expect("checked public cause list")
});

/// A [`Code`] is always in the list, so this finds its entry.
pub(crate) fn fact(code: Code) -> Cause {
    let code = code.as_str();
    let mut entries = LIST.causes.iter();
    let entry = entries.find(|entry| entry.code == code);
    Cause::new(code, entry.expect("a listed code").group.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compiling reads the list as text. It has to accept every code that is in it.
    #[test]
    fn every_code_of_the_list_becomes_a_cause_of_its_group() {
        assert!(!LIST.causes.is_empty());
        for entry in &LIST.causes {
            let cause = fact(Code::listed(entry.code.clone().leak()));
            assert_eq!((&cause.code, &cause.group), (&entry.code, &entry.group));
        }
    }
}
