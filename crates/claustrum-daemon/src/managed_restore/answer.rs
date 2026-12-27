use cortexkit_causes::{Cause, Group, Value};
use cortexkit_restore::{
    answer::{Answer, AnswerResult, CountRow},
    What,
};
use credentials_core::{
    recovery::restore_summary::{RestoreSummary, RestoreTotals},
    store::RestoreError,
};

use super::refusal::Refusal;

#[cfg(test)]
#[path = "answer_tests.rs"]
mod tests;

pub(super) fn would_place(summary: &RestoreSummary, needs_bytes: u64) -> Answer {
    let totals = summary.totals();
    let restored = totals.restored;
    let mut sentence = if restored == 1 {
        "The restore would bring back 1 credential.".to_owned()
    } else {
        format!("The restore would bring back {restored} credentials.")
    };
    match totals.unreadable {
        0 => (),
        1 => sentence.push_str(" The backup contains 1 damaged item."),
        damaged => sentence.push_str(&format!(" The backup contains {damaged} damaged items.")),
    }
    let mut answer = credentials_answer(AnswerResult::WouldPlace, restored, sentence);
    answer.needs_bytes = Some(needs_bytes);
    answer
}

/// An already committed run uses its stored summary, not a new preview.
pub(super) fn placed(summary: &RestoreSummary) -> Result<Answer, Refusal> {
    placed_from_totals(summary.totals())
}

fn placed_from_totals(totals: RestoreTotals) -> Result<Answer, Refusal> {
    let restored = totals.restored;
    let sentence = if restored == 1 {
        "The restore brought back 1 credential.".to_owned()
    } else {
        format!("The restore brought back {restored} credentials.")
    };
    let mut answer = credentials_answer(AnswerResult::Placed, restored, sentence);
    for (code, group, count) in [
        (
            "restore_sign_in_again",
            Group::SIGN_IN,
            totals.sign_in_again,
        ),
        (
            "restore_chat_key_conflict",
            Group::OTHER,
            totals.chat_key_conflict,
        ),
        ("restore_unreadable", Group::DISK, totals.unreadable),
        ("restore_not_accepted", Group::OTHER, totals.not_accepted),
    ] {
        if count != 0 {
            let cause = Cause::new(code, group).with_value("count", Value::count(count));
            // Refuse the entire answer if the task count cannot be encoded.
            answer = answer
                .with_todo(cause)
                .map_err(|_| Refusal::from(RestoreError::InvalidSummary))?;
        }
    }
    Ok(answer)
}

fn credentials_answer(result: AnswerResult, restored: u64, sentence: String) -> Answer {
    let mut answer = Answer::new(result, sentence);
    answer
        .comes_back
        .push(CountRow::new(What::CREDENTIALS, restored));
    answer
}
