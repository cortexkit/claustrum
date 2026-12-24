//! How a question to a person names a Fonso.
//!
//! Anybody can give a Fonso any name, so a name never stands alone: the end of the id
//! follows it, and a name that could be read as part of the question isn't used at all.

use super::desktop::clean_label;
use crate::display_name::validate_display_name;

pub(in crate::store) struct NamedFonso {
    pub name: String,
    /// The words after the name: ` (agent …4444)`.
    pub id_end: String,
}

/// `None` if the question must show the whole id instead.
pub(in crate::store) fn named_fonso(id: &str, name: &str) -> Option<NamedFonso> {
    let end = id
        .strip_prefix("agent_")
        .filter(|rest| rest.len() >= 8 && rest.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(|rest| &rest[rest.len() - 4..])?;
    Some(NamedFonso {
        name: fonso_label(name)?,
        id_end: format!(" (agent …{end})"),
    })
}

/// `None` for a name that could be read as something else than a name. Only letters, digits
/// and a few joining characters are left, so it can't end the sentence or close the
/// brackets after it, and none of the words that say what is allowed.
fn fonso_label(raw: &str) -> Option<String> {
    let label = validate_display_name(raw).ok()?;
    let plain = label
        .chars()
        .all(|c| (c.is_alphanumeric() && !BLANK_LETTERS.contains(&c)) || " -_".contains(c));
    let sentence = label.to_lowercase().split([' ', '-', '_']).any(|word| {
        matches!(
            word,
            "to" | "allow" | "allowed" | "once" | "until" | "agent" | "permissions" | "requests"
        )
    });
    (plain && !sentence && clean_label(&label) == label).then_some(label)
}

/// Letters by their Unicode class that show as empty space.
const BLANK_LETTERS: [char; 4] = ['\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}'];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approver_fonso_label_accepts_40_plain_characters_and_refuses_41() {
        for good in [
            "Cedar",
            " Cedar ",
            "Ada 2",
            "Jean-Luc_1",
            "Fonso Ağaoğlu",
            "雪",
        ] {
            assert_eq!(fonso_label(good).as_deref(), Some(good.trim()));
        }
        assert!(fonso_label(&"n".repeat(40)).is_some());
        assert!(fonso_label(&"n".repeat(41)).is_none());
        for bad in [
            "",
            "Cedar\nOak",
            "Cedar\u{2028}Oak",
            "Cedar\u{202e}Oak",
            "Cedar\u{3164}",
            "\u{ad}Cedar",
            "Cedar (agent …4444)",
            "\"Cedar\"",
            "Cedar’s",
            "Cedar. Oak",
            "Cedar, Oak",
            "Cedar: Oak",
            "Cedar…",
            "Cedar to read nothing",
            "Cedar ONCE",
            "agent_4444444444444444",
        ] {
            assert_eq!(fonso_label(bad), None, "{bad:?}");
        }
    }
}
