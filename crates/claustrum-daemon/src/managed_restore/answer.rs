use cortexkit_causes::{Cause, Value};
use cortexkit_restore::{
    answer::{Answer, AnswerResult, CountRow},
    What,
};
use credentials_core::{
    recovery::restore_summary::{RestoreSummary, RestoreTotals},
    store::RestoreError,
};

use super::refusal::Refusal;
use crate::causes::{code, fact, Code};

#[cfg(test)]
#[path = "answer_tests.rs"]
mod tests;

pub(super) fn would_place(summary: &RestoreSummary, needs_bytes: u64) -> Answer {
    if let Some(skip) = summary.skipped() {
        return skipped_earlier_key(skip.needs_key_id()).unwrap_or_else(Refusal::into_answer);
    }
    let totals = summary.totals();
    let restored = totals.restored;
    let (result, mut sentence) = match restored {
        0 => (
            AnswerResult::Nothing,
            "There are no credentials to bring back.".to_owned(),
        ),
        1 => (
            AnswerResult::WouldPlace,
            "The restore would bring back 1 credential.".to_owned(),
        ),
        _ => (
            AnswerResult::WouldPlace,
            format!("The restore would bring back {restored} credentials."),
        ),
    };
    match totals.unreadable {
        0 => (),
        1 => sentence.push_str(" The backup contains 1 damaged item."),
        damaged => sentence.push_str(&format!(" The backup contains {damaged} damaged items.")),
    }
    let mut answer = credentials_answer(result, restored, sentence);
    answer.needs_bytes = (restored != 0).then_some(needs_bytes);
    answer
}

/// An already committed run uses its stored summary, not a new preview.
pub(super) fn placed(summary: &RestoreSummary) -> Result<Answer, Refusal> {
    if let Some(skip) = summary.skipped() {
        return skipped_earlier_key(skip.needs_key_id());
    }
    placed_from_totals(summary.totals())
}

fn placed_from_totals(totals: RestoreTotals) -> Result<Answer, Refusal> {
    let restored = totals.restored;
    let (result, sentence) = match restored {
        0 => (
            AnswerResult::Nothing,
            "There were no credentials to bring back.".to_owned(),
        ),
        1 => (
            AnswerResult::Placed,
            "The restore brought back 1 credential.".to_owned(),
        ),
        _ => (
            AnswerResult::Placed,
            format!("The restore brought back {restored} credentials."),
        ),
    };
    let mut answer = credentials_answer(result, restored, sentence);
    for (code, count) in [
        (code!("restore_sign_in_again"), totals.sign_in_again),
        (code!("restore_chat_key_conflict"), totals.chat_key_conflict),
        (code!("restore_unreadable"), totals.unreadable),
        (code!("restore_not_accepted"), totals.not_accepted),
    ] {
        if count != 0 {
            let cause = fact(code).with_value("count", Value::count(count));
            // Refuse the entire answer if the task count cannot be encoded.
            answer = answer
                .with_todo(cause)
                .map_err(|_| Refusal::from(RestoreError::InvalidSummary))?;
        }
    }
    Ok(answer)
}

/// The backup is from a vault that had no recovery key. How much it holds isn't known,
/// so no count is given.
pub(super) fn cannot_be_opened() -> Result<Answer, Refusal> {
    Answer::new(
        AnswerResult::Nothing,
        "The sign-ins and keys in this backup can't come back. The computer it is from had no \
         recovery key."
            .to_owned(),
    )
    .with_todo(fact(code!("restore_no_recovery_key")))
    .map_err(|_| Refusal::from(RestoreError::InvalidSummary))
}

pub(super) fn key_sentence(prefix: &str, id: Option<&str>) -> String {
    match id {
        Some(id) => format!("{prefix} (ID {id})."),
        None => format!("{prefix}."),
    }
}

pub(super) fn key_fact(code: Code, id: Option<&str>) -> Cause {
    let cause = fact(code);
    match id {
        Some(id) => cause.with_value("needs_key_id", Value::thing(id)),
        None => cause,
    }
}

pub(super) fn skipped_earlier_key(id: Option<&str>) -> Result<Answer, Refusal> {
    Answer::new(
        AnswerResult::Nothing,
        key_sentence(
            "The sign-ins and keys in this backup weren't brought back, because they open with an earlier recovery key",
            id,
        ),
    )
    .with_todo(key_fact(code!("restore_earlier_recovery_key"), id))
    .map_err(|_| Refusal::from(RestoreError::InvalidSummary))
}

fn credentials_answer(result: AnswerResult, restored: u64, sentence: String) -> Answer {
    let mut answer = Answer::new(result, sentence);
    answer
        .comes_back
        .push(CountRow::new(What::CREDENTIALS, restored));
    answer
}
