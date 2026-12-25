use cortexkit_fleet_records::Record;
use rusqlite::{params, Transaction};
use serde::Serialize;

pub(super) const GRANT_CARD_DELIVERY_WINDOW_MS: i64 = 24 * 60 * 60 * 1_000;
pub(super) const TOMBSTONE_RETENTION_MS: i64 = 25 * 60 * 60 * 1_000;

pub enum GrantCardFilingOutcome<'a> {
    Filed(&'a str),
    Unknown,
    Failed,
}

/// Consent feed data identifies cards but cannot apply a signed grant.
pub fn grant_card_record_id(record_bytes: &[u8]) -> Option<String> {
    match Record::decode(record_bytes).ok()? {
        Record::Grant(grant) => Some(grant.id),
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct GrantCardWithdrawal {
    pub grant_id: String,
    pub card_id: Option<String>,
    pub drop_after_ms: i64,
}

pub enum GrantCardAnswer<'a> {
    Answered {
        card_id: &'a str,
        grant_id: Option<&'a str>,
        declined: bool,
    },
    Expired {
        card_id: &'a str,
        grant_id: Option<&'a str>,
    },
    Withdrawn {
        card_id: &'a str,
        grant_id: Option<&'a str>,
    },
    Tombstone {
        card_id: &'a str,
    },
}

pub(in crate::store) fn grant_card_answer(
    tx: &Transaction<'_>,
    answer: &GrantCardAnswer<'_>,
    now: i64,
) -> rusqlite::Result<()> {
    let (card, grant, state, tombstone) = match *answer {
        GrantCardAnswer::Answered {
            card_id,
            grant_id,
            declined,
        } => (
            card_id,
            grant_id,
            if declined { "declined" } else { "answered" },
            false,
        ),
        GrantCardAnswer::Expired { card_id, grant_id } => (card_id, grant_id, "expired", false),
        GrantCardAnswer::Withdrawn { card_id, grant_id } => (card_id, grant_id, "withdrawn", false),
        GrantCardAnswer::Tombstone { card_id } => (card_id, None, "expired", true),
    };
    if card.is_empty() {
        return Ok(());
    }
    let withdrawn = tx.execute(
        "DELETE FROM agent_policy_migration_withdrawals AS w
         WHERE (w.card_id = ?1 OR w.grant_id = ?2)
           AND EXISTS (SELECT 1 FROM bot_grant_proposals AS p WHERE p.grant_id = w.grant_id)",
        params![card, grant],
    )?;
    let proposal = super::bot_grant_proposals::bot_grant_card_answer(tx, card, grant, state)?;
    if tombstone && withdrawn == 0 && proposal == 0 {
        tx.execute(
            "INSERT INTO grant_card_tombstones (card_id, seen_at_ms) VALUES (?1, ?2)
             ON CONFLICT(card_id) DO NOTHING",
            params![card, now],
        )?;
    }
    Ok(())
}

pub(in crate::store) fn prune_grant_cards(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM agent_policy_migration_withdrawals AS w WHERE w.drop_after_ms < ?1
         AND EXISTS (SELECT 1 FROM bot_grant_proposals AS p WHERE p.grant_id = w.grant_id)",
        [now],
    )?;
    tx.execute(
        "DELETE FROM grant_card_tombstones WHERE seen_at_ms < ?1",
        [now.saturating_sub(TOMBSTONE_RETENTION_MS)],
    )?;
    Ok(())
}
