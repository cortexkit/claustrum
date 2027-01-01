use rusqlite::Transaction;

use super::{
    current_fleet, retire_question, BookEpoch, EncryptedStore, HoldAcknowledgment, Live,
    QuestionEpoch, StandingHold, StartupMark, StoreOpError,
};
use crate::store::fleet_records::{
    computer_was_removed, left_out::KeptBackNotice, FleetRecordTransaction,
};

struct GuardQuestion {
    request: String,
    membership: Option<String>,
}

impl Live {
    fn can_ack_hold(&self) -> bool {
        self.startup_mark == StartupMark::Ready
            && self.pending.is_none()
            && self.readable
            && self.accepted.fleet.named().is_some()
            && self
                .accepted
                .hold
                .as_ref()
                .is_some_and(|h| h.fleet.is_some())
    }

    fn can_ask_question(&self) -> bool {
        self.startup_mark == StartupMark::Ready
            && self.startup_open
            && self.named_on_watch
            && self.pending.is_none()
            && self.accepted.hold.is_none()
    }

    fn question_fleet(&self, tx: &Transaction<'_>) -> rusqlite::Result<Option<String>> {
        // A live watch can still carry the old book while the roster says the computer
        // is out of the account. Do not start or count a catch-up until it is back.
        if !self.can_ask_question()
            || StandingHold::read(tx)?.is_some()
            || computer_was_removed(tx)?
        {
            return Ok(None);
        }
        Ok(current_fleet(tx)?.filter(|fleet| self.accepted.fleet.named() == Some(fleet)))
    }

    fn current_question(
        &self,
        tx: &Transaction<'_>,
        fleet: &str,
    ) -> rusqlite::Result<Option<GuardQuestion>> {
        let Some((epoch, request)) = &self.question else {
            return Ok(None);
        };
        if *epoch != QuestionEpoch(self.question_epoch) {
            return Ok(None);
        }
        let matches: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM fleet_guard_question WHERE singleton = 1
             AND request = ?1 AND fleet_id = ?2 AND membership IS ?3)",
            rusqlite::params![request, fleet, self.accepted.membership],
            |r| r.get(0),
        )?;
        Ok(matches.then(|| GuardQuestion {
            request: request.clone(),
            membership: self.accepted.membership.clone(),
        }))
    }
}

impl EncryptedStore {
    /// Only a published, still-standing hold with a fleet named by the watch can be
    /// acknowledged. Local fleet selection is not required: a hold also pauses future rows.
    pub fn fleet_guard_hold_ack(&self) -> Result<Option<HoldAcknowledgment>, StoreOpError> {
        if !self.fleet_guard_gate.live().can_ack_hold() {
            return Ok(None);
        }
        self.store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                let live = self.fleet_guard_gate.live();
                if !live.can_ack_hold() {
                    return Ok(None);
                }
                let Some(hold) = live.accepted.hold.as_ref().filter(|h| h.fleet.is_some()) else {
                    return Ok(None);
                };
                if StandingHold::read(&tx)?.as_ref() != Some(hold) {
                    return Ok(None);
                }
                Ok(Some(HoldAcknowledgment {
                    hold: hold.id.clone(),
                    watch_epoch: live.watch_epoch,
                    hold_epoch: live.hold_epoch,
                }))
            })
            .map_err(Into::into)
    }

    /// Ask or retry the current catch-up question. Do not send while held, before a matching
    /// book on this watch, or while the current answer is kept back. An unanswered retry keeps
    /// the same name. Send outside the store transaction; the daemon owns the retry timer.
    pub fn fleet_guard_catch_up_request(&self) -> Result<Option<String>, StoreOpError> {
        if !self.fleet_guard_gate.live().can_ask_question() {
            return Ok(None);
        }
        let (mut live, request, minted) = self.fenced_write_defer_mark(
            |raw| {
                let live = self.fleet_guard_gate.live();
                let Some(fleet) = live.question_fleet(raw)? else {
                    return Ok((live, None, false));
                };
                let tx = FleetRecordTransaction::for_read(raw, self);
                if let Some(question) = live.current_question(raw, &fleet)? {
                    let deferred = tx
                        .kept_back_caught_up()?
                        .is_some_and(|notice| notice.request == question.request);
                    return Ok((live, (!deferred).then_some(question.request), false));
                }
                if !live.readable
                    || super::stored_catch_up(raw, &fleet)?.is_some_and(|caught| {
                        caught.eligible() && caught.membership == live.accepted.membership
                    })
                {
                    return Ok((live, None, false));
                }
                retire_question(raw)?;
                let request = raw.query_row(
                    "INSERT INTO fleet_guard_question (singleton, request, fleet_id, membership)
                 VALUES (1, lower(hex(randomblob(16))), ?1, ?2) RETURNING request",
                    rusqlite::params![fleet, live.accepted.membership],
                    |r| r.get::<_, String>(0),
                )?;
                Ok((live, Some(request), true))
            },
            |_| {},
        )?;
        if minted {
            live.retire_live_question();
            let epoch = QuestionEpoch(live.question_epoch);
            live.question = request.clone().map(|id| (epoch, id));
        }
        drop(live);
        self.publish_fleet_guard_mark_best_effort();
        Ok(request)
    }

    /// Revalidate an outbound request after waiting for the carrier or a timer. An answer
    /// must still pass the live and durable checks in its own writer transaction.
    pub fn fleet_guard_request_is_current(&self, request: &str) -> Result<bool, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                let live = self.fleet_guard_gate.live();
                let Some(fleet) = live.question_fleet(&tx)? else {
                    return Ok(false);
                };
                let current = live
                    .current_question(&tx, &fleet)?
                    .is_some_and(|question| question.request == request);
                Ok(current
                    && !FleetRecordTransaction::for_read(&tx, self)
                        .caught_up_is_kept_back(&fleet)?)
            })
            .map_err(Into::into)
    }

    /// A protocol refusal ends this question, not the wait. Retire it in memory even if
    /// the store is unavailable. Minting a new question will replace the old row on disk.
    pub fn fleet_guard_refuse_request(&self, request: &str) -> Option<QuestionEpoch> {
        let mut live = self.fleet_guard_gate.live();
        if live.question.as_ref().is_none_or(|(_, id)| id != request) {
            return None;
        }
        live.resync_update_needed = true;
        live.retire_live_question();
        Some(QuestionEpoch(live.question_epoch))
    }

    /// Called only for a reply to the current hold acknowledgment or catch-up call.
    pub fn note_fleet_guard_resync_support(&self, supported: bool) {
        let mut live = self.fleet_guard_gate.live();
        if live.readable {
            live.resync_update_needed = !supported;
        }
    }

    /// Record the notice as history. Only the live question may change eligibility. An absent
    /// or unknown name retires an unanswered question; the sender then asks a new one.
    pub fn record_fleet_caught_up(
        &self,
        fleet: Option<&str>,
        through: u64,
        request: Option<&str>,
    ) -> Result<bool, StoreOpError> {
        let (mut live, outcome) = self.commit_fenced_write(
            |raw| {
                let live = self.fleet_guard_gate.live();
                let tx = FleetRecordTransaction::for_read(raw, self);
                let receipt_id = tx.record_caught_up_history(fleet.unwrap_or_default(), through)?;
                let outcome = check_notice(&live, &tx, fleet, through, request, receipt_id)?;
                Ok(((live, outcome), outcome.changed()))
            },
            |_| {},
        )?;
        finish_answer(&mut live, outcome);
        drop(live);
        self.publish_fleet_guard_mark_best_effort();
        Ok(outcome.switch_opened())
    }

    /// Call after the waiting-record recheck using this exact book has committed, with
    /// delivery serialized against that recheck. An older recheck cannot release an answer.
    pub fn fleet_guard_rechecked(&self, book: BookEpoch) -> Result<bool, StoreOpError> {
        let (mut live, outcome, checked) = self.commit_fenced_write(
            |raw| {
                let live = self.fleet_guard_gate.live();
                if !live.readable || live.book_epoch != book.0 || live.pending.is_some() {
                    return Ok(((live, Answer::Ignored, false), false));
                }
                let tx = FleetRecordTransaction::for_read(raw, self);
                let outcome = count_deferred(&live, &tx)?;
                Ok(((live, outcome, true), outcome.changed()))
            },
            |_| {},
        )?;
        if checked {
            live.checked_book = Some(book);
        }
        finish_answer(&mut live, outcome);
        drop(live);
        self.publish_fleet_guard_mark_best_effort();
        Ok(outcome.switch_opened())
    }

    /// Simulate a ready key-book watch for store tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_fleet_catch_up_question(&self, fleet: &str) -> Option<String> {
        if self.store.with_conn(current_fleet).unwrap().as_deref() != Some(fleet) {
            return None;
        }
        let book = super::GuardBook::decode(
            &serde_json::json!({"box_id": "test", "fleet_id": fleet, "membership": "test",
                "devices": [], "computers": []}),
            "test",
        )
        .unwrap();
        self.prepare_fleet_guard_startup(true, || Ok(())).unwrap();
        self.submit_fleet_guard_book(&book, || Ok(())).unwrap();
        self.fleet_guard_rechecked(self.fleet_guard_book_epoch().unwrap())
            .unwrap();
        self.fleet_guard_catch_up_request().unwrap()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn test_answer_fleet_catch_up(
        &self,
        fleet: &str,
        through: u64,
    ) -> Result<bool, StoreOpError> {
        let request = self.test_fleet_catch_up_question(fleet);
        self.record_fleet_caught_up(Some(fleet), through, request.as_deref())
    }
}

#[derive(Clone, Copy)]
enum Answer {
    Ignored,
    KeptBack,
    Retired,
    Counted { switch_opened: bool },
}

impl Answer {
    fn changed(self) -> bool {
        !matches!(self, Self::Ignored)
    }

    fn switch_opened(self) -> bool {
        matches!(
            self,
            Self::Counted {
                switch_opened: true
            }
        )
    }
}

fn finish_answer(live: &mut Live, answer: Answer) {
    if matches!(answer, Answer::Counted { .. }) {
        live.shared_pause_seen = None;
        // The notice may arrive before the RPC reply. Its current request proves support too.
        live.resync_update_needed = false;
        if let Some(initial) = &mut live.initial {
            initial
                .caught_membership
                .clone_from(&live.accepted.membership);
        }
    }
    if matches!(answer, Answer::Retired | Answer::Counted { .. }) {
        live.retire_live_question();
    }
}

fn check_notice(
    live: &Live,
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: Option<&str>,
    through: u64,
    request: Option<&str>,
    receipt_id: i64,
) -> rusqlite::Result<Answer> {
    let raw = tx.transaction();
    let Some(current) = live.question_fleet(raw)? else {
        return Ok(Answer::Ignored);
    };
    let Some(question) = live.current_question(raw, &current)? else {
        return Ok(Answer::Ignored);
    };
    if fleet.is_some_and(|fleet| fleet != current) || tx.kept_back_caught_up()?.is_some() {
        return Ok(Answer::Ignored);
    }
    if request != Some(&question.request) {
        if request.is_some_and(|request| live.retired.contains(request)) {
            return Ok(Answer::Ignored);
        }
        retire_question(raw)?;
        return Ok(Answer::Retired);
    }
    if fleet.is_none() {
        return Ok(Answer::Ignored);
    }
    let notice = KeptBackNotice {
        fleet_id: current,
        request: question.request,
        through: through.to_string(),
        receipt_id,
    };
    if !live.readable
        || live.checked_book != Some(BookEpoch(live.book_epoch))
        || tx.removal_blocks_caught_up(&notice.fleet_id)?
    {
        tx.keep_back_caught_up(&notice)?;
        return Ok(Answer::KeptBack);
    }
    count_notice(live, tx, &notice)
}

fn count_deferred(live: &Live, tx: &FleetRecordTransaction<'_, '_>) -> rusqlite::Result<Answer> {
    let Some(notice) = tx.kept_back_caught_up()? else {
        return Ok(Answer::Ignored);
    };
    count_notice(live, tx, &notice)
}

// Both paths hold the live lock through commit, so a newer guard transition cannot fit
// between the question check and clearing the pause. The writer serializes switch and recovery.
fn count_notice(
    live: &Live,
    tx: &FleetRecordTransaction<'_, '_>,
    notice: &KeptBackNotice,
) -> rusqlite::Result<Answer> {
    let raw = tx.transaction();
    if live.question_fleet(raw)?.as_deref() != Some(&notice.fleet_id) {
        return Ok(Answer::Ignored);
    }
    let Some(question) = live.current_question(raw, &notice.fleet_id)? else {
        return Ok(Answer::Ignored);
    };
    if question.request != notice.request || tx.removal_blocks_caught_up(&notice.fleet_id)? {
        return Ok(Answer::Ignored);
    }
    let switch_opened = tx.count_caught_up(notice, question.membership.as_deref())?;
    Ok(Answer::Counted { switch_opened })
}
