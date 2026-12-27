//! Only facts the vault itself knows. Never copy a provider's error, a credential id or a
//! request parameter into a cause. The published list owns the group for each code.

use cortexkit_causes::{Cause, CauseList};
use std::sync::LazyLock;

static LIST: LazyLock<CauseList> = LazyLock::new(|| {
    CauseList::parse(include_bytes!("../../../causes-claustrum.json"))
        .expect("checked public cause list")
});

pub(crate) fn fact(code: &'static str) -> Cause {
    let index = LIST
        .causes
        .binary_search_by_key(&code, |entry| entry.code.as_str())
        .expect("fixed cause code in the vault list");
    Cause::new(code, LIST.causes[index].group.clone())
}
