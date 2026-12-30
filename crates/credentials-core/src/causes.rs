//! The codes that the vault may name as the cause of a problem. The apps translate them by the
//! published list `causes-claustrum.json`.

/// The published list. Only this file decides which codes there are.
pub const PUBLISHED: &[u8] = include_bytes!("../../../causes-claustrum.json");

/// A code of the published list. Write it as `cause_code!("…")`: a code that isn't in the list
/// doesn't compile. The health check runs all the time, so a code that is only found to be
/// missing while the vault runs would end the vault at every start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Code(&'static str);

impl Code {
    /// Only for `cause_code!`, which runs this while compiling.
    #[doc(hidden)]
    pub const fn listed(code: &'static str) -> Self {
        assert!(
            is_published(code),
            "this code isn't in causes-claustrum.json"
        );
        Self(code)
    }

    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl PartialEq<&str> for Code {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

#[macro_export]
macro_rules! cause_code {
    // A named constant, because `cargo check` doesn't look into a `const { … }` block.
    ($code:literal) => {{
        const CODE: $crate::causes::Code = $crate::causes::Code::listed($code);
        CODE
    }};
}

/// Whether the list has a line `"code": "<code>"`.
const fn is_published(code: &str) -> bool {
    const BEFORE: &[u8] = b"\"code\": \"";
    let code = code.as_bytes();
    let mut at = 0;
    while at + BEFORE.len() + code.len() < PUBLISHED.len() {
        if starts_with(at, BEFORE)
            && starts_with(at + BEFORE.len(), code)
            && PUBLISHED[at + BEFORE.len() + code.len()] == b'"'
        {
            return true;
        }
        at += 1;
    }
    false
}

const fn starts_with(at: usize, part: &[u8]) -> bool {
    let mut i = 0;
    while i < part.len() {
        if PUBLISHED[at + i] != part[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::is_published;

    #[test]
    fn only_a_whole_code_of_the_list_counts() {
        assert!(is_published("recovery_key_differs_from_fleet"));
        for other in [
            "",
            "recovery_key_",
            "ecovery_key_absent",
            "recovery_key_absent\"",
            "input",
        ] {
            assert!(!is_published(other), "{other}");
        }
    }
}
