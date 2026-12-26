//! Deletes closed approval cards some time after their deadline, so that a vault whose
//! programs ask often doesn't grow for ever.
//!
//! Kept are the parts that still decide something:
//! - The prepared record behind a permission that is accepted, waits for its signer, or was
//!   accepted before a recovery and hasn't been delivered again. A recovery needs its bytes
//!   and its reviewed destination to accept the permission once more.
//! - Prepared records of automations and of the secrets switch. Their status and rules read
//!   them, and there is only one for each installed version or reviewed permission.
//! - The generation counters, one for each agent and secret. A counter that restarted would
//!   give a new card the key of an old one, and Approvals would show the old card.
//! - The newest head stamps, which refuse calls from an older session.
//! - The card of a bot whose signed record still waits for its check. It says whether another
//!   card has replaced it.
//! - The durable removal queue (`grant_revoke_*`), which answers a repeated removal.
//!
//! An answer that arrives after a card is gone grants nothing, as after its deadline.

use std::sync::atomic::Ordering;

use rusqlite::{params, Transaction};

use crate::store::EncryptedStore;

/// THRESHOLD: how long a closed card stays after its deadline: 30 days.
pub const MAX_CLOSED_CARD_AGE_MS: i64 = 30 * DAY_MS;
/// THRESHOLD: the most rows of one table that one step deletes.
pub const MAX_CLOSED_CARD_STEP: u32 = 200;

const DAY_MS: i64 = 86_400_000;
/// The value before the first clean-up of this process.
pub(in crate::store) const NEVER_CLEANED: i64 = i64::MIN;

impl EncryptedStore {
    /// Whether a clean-up step is due. The first pass after a start runs one, and later
    /// passes one a day, except that a step which reached its limit is continued by the next
    /// pass.
    pub(super) fn closed_card_step_due(&self, now: i64) -> bool {
        let last = self.closed_cards_cleaned_at_ms.load(Ordering::Relaxed);
        last == NEVER_CLEANED || now < last || now - last >= DAY_MS
    }

    pub(super) fn closed_card_step_done(&self, now: i64) {
        self.closed_cards_cleaned_at_ms
            .store(now, Ordering::Relaxed);
    }
}

/// Delete one step of what is past its time. Returns whether nothing more was left.
pub(super) fn step(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<bool> {
    let before = now.saturating_sub(MAX_CLOSED_CARD_AGE_MS);
    let limit = MAX_CLOSED_CARD_STEP;
    let mut finished = true;

    let cards: Vec<String> = tx
        .prepare(
            "SELECT request_id FROM secret_agent_cards
             WHERE active = 0 AND expires_at_ms <= ?1 LIMIT ?2",
        )?
        .query_map(params![before, limit], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    finished &= cards.len() < limit as usize;
    for id in &cards {
        for sql in [
            "DELETE FROM secret_agent_card_withdrawals WHERE request_id = ?1",
            "DELETE FROM secret_pending_answers WHERE request_id = ?1",
            "DELETE FROM secret_agent_cards WHERE request_id = ?1",
        ] {
            tx.execute(sql, [id])?;
        }
    }
    for sql in [
        // The filed statements, with the registrations noted at filing.
        "DELETE FROM secret_filed_requests WHERE request_id IN (
             SELECT request_id FROM secret_filed_requests f WHERE request_expires_at_ms <= ?1
               AND NOT EXISTS (SELECT 1 FROM secret_agent_cards c WHERE c.request_id = f.request_id)
             LIMIT ?2)",
        "DELETE FROM secret_prepared_records WHERE record_id IN (
             SELECT record_id FROM secret_prepared_records p
             WHERE flow_install_id IS NULL AND request_id IS NOT NULL AND deliver_until_ms <= ?1
               AND NOT EXISTS (SELECT 1 FROM secret_agent_cards c WHERE c.request_id = p.request_id)
               AND NOT EXISTS (SELECT 1 FROM secret_switch_run_records s WHERE s.record_id = p.record_id)
               AND NOT EXISTS (SELECT 1 FROM fleet_accepted_grants g WHERE g.grant_id = p.record_id)
               AND NOT EXISTS (SELECT 1 FROM fleet_held_records h
                               WHERE h.record_id = p.record_id AND h.phase = 'held')
               AND NOT EXISTS (SELECT 1 FROM settings, json_each(settings.value) kept
                               WHERE settings.name = 'fleet.recovered_grants' AND kept.key = p.record_id)
             LIMIT ?2)",
        // Bot permission cards. The refusals a person gave are kept in their own table.
        "DELETE FROM bot_grant_proposals WHERE proposal_id IN (
             SELECT proposal_id FROM bot_grant_proposals
             WHERE state NOT IN ('pending', 'filed') AND deliver_until_ms <= ?1
               AND NOT EXISTS (SELECT 1 FROM fleet_held_records h
                               WHERE h.record_id = bot_grant_proposals.grant_id AND h.phase = 'held')
             LIMIT ?2)",
        // Grants that came before this computer had an id and that nobody brought again.
        "DELETE FROM fleet_record_arrivals WHERE container_hash IN (
             SELECT container_hash FROM fleet_record_arrivals a WHERE deliver_until_ms <= ?1
               AND NOT EXISTS (SELECT 1 FROM fleet_record_containers c
                               WHERE c.container_hash = a.container_hash)
             LIMIT ?2)",
    ] {
        finished &= tx.execute(sql, params![before, limit])? < limit as usize;
    }
    tx.execute(
        "DELETE FROM secret_decline_cooldowns WHERE until_ms <= ?1",
        [now],
    )?;
    Ok(finished)
}
