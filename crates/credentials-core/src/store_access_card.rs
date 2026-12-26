//! Durable card bookkeeping. The daemon calls Cingulate outside these transactions.

use std::cmp::Ordering;

use rusqlite::{params, Connection, OptionalExtension, Transaction};

use super::access_request::{live_access_request, AccessRequestFiling};
use super::bot_grant_proposals::expire_bot_grant_proposals;
use super::grant_cards::{grant_card_answer, prune_grant_cards};
use super::lost_cards::CardTable;
use super::{rusqlite_err, store_agent_secrets, EncryptedStore, GrantCardAnswer};
use crate::agent_secret::SecretError;
use crate::gh_manifest::sha256_hex;

const ANSWERS_CURSOR_SETTING: &str = "access.answers_cursor";
// Terminal requests keep their key binding and extra cards for 24 hours.
const ACCESS_REQUEST_RETENTION_LIMIT_MS: i64 = 24 * 60 * 60 * 1_000;

/// A feed record the daemon decoded for the vault-access kind, or a bodiless tombstone.
pub enum AccessAnswer<'a> {
    Settled {
        elicitation_id: &'a str,
        statement_bytes: &'a [u8],
        declined: bool,
    },
    Tombstone {
        elicitation_id: &'a str,
    },
}

/// A card owed withdrawal, identified separately from the request's other cards.
#[derive(Debug, PartialEq, Eq)]
pub struct AccessWithdrawal {
    pub request_id: String,
    pub elicitation_id: String,
}

macro_rules! card_state_on_end {
    () => {
        "CASE card_state WHEN 'open' THEN 'withdraw_owed' WHEN 'unfiled' THEN 'closed' ELSE card_state END"
    };
}

pub(super) fn end_access_request(
    tx: &Transaction<'_>,
    request_id: &str,
    state: &str,
    now: i64,
) -> rusqlite::Result<()> {
    let changed = tx.execute(
        concat!(
            "UPDATE access_requests SET state = ?2, decided_at_ms = ?3, card_state = ",
            card_state_on_end!(),
            " WHERE request_id = ?1 AND state = 'pending'",
        ),
        params![request_id, state, now],
    )?;
    if changed != 1 {
        return Err(rusqlite_err("pending access request did not end"));
    }
    Ok(())
}

/// Whether this vault files, keeps open and answers access cards. Before the switch to
/// fleet permissions only the vault that holds the secrets does; after it there is no
/// secrets home, so every vault does.
fn approving_role(conn: &Connection) -> rusqlite::Result<bool> {
    match store_agent_secrets::serving_home_role_conn(conn).phone_deposit_refusal() {
        None => Ok(true),
        Some(Ok(_)) => Ok(false),
        Some(Err(_)) => Err(rusqlite_err("access card role read failed")),
    }
}

fn answers_cursor(conn: &Connection) -> rusqlite::Result<i64> {
    let value: String = conn.query_row(
        "SELECT value FROM settings WHERE name = ?1",
        [ANSWERS_CURSOR_SETTING],
        |row| row.get(0),
    )?;
    value
        .parse::<i64>()
        .ok()
        .filter(|cursor| *cursor >= 0)
        .ok_or_else(|| rusqlite_err("invalid access answers cursor in settings"))
}

enum CardSource {
    FilingReply,
    Feed,
}

struct RequestCard {
    request_id: String,
    live: bool,
    elicitation_id: Option<String>,
}

impl RequestCard {
    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            request_id: row.get(0)?,
            live: row.get(1)?,
            elicitation_id: row.get(2)?,
        })
    }

    fn record(
        &self,
        tx: &Transaction<'_>,
        elicitation_id: &str,
        source: CardSource,
    ) -> rusqlite::Result<()> {
        let approving = approving_role(tx)?;
        let state = match source {
            CardSource::FilingReply => "withdraw_owed",
            CardSource::Feed => "closed",
        };
        match self.elicitation_id.as_deref() {
            None => {
                let state = if matches!(source, CardSource::FilingReply) && self.live && approving {
                    "open"
                } else {
                    state
                };
                tx.execute(
                    "UPDATE access_requests SET elicitation_id = ?2, card_state = ?3 \
                     WHERE request_id = ?1",
                    params![self.request_id, elicitation_id, state],
                )?;
            }
            Some(id) if id == elicitation_id => {
                if matches!(source, CardSource::Feed) {
                    close_main_card(tx, &self.request_id, elicitation_id, true)?;
                }
            }
            Some(_) => {
                tx.execute(
                    "INSERT INTO access_request_extra_cards (request_id, elicitation_id, card_state) \
                     VALUES (?1, ?2, ?3) ON CONFLICT(request_id, elicitation_id) DO NOTHING",
                    params![self.request_id, elicitation_id, state],
                )?;
            }
        }
        Ok(())
    }
}

fn close_main_card(
    tx: &Transaction<'_>,
    request_id: &str,
    elicitation_id: &str,
    from_feed: bool,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE access_requests SET card_state = 'closed' WHERE request_id = ?1 \
         AND elicitation_id = ?2 AND (card_state = 'withdraw_owed' OR (?3 AND card_state = 'open'))",
        params![request_id, elicitation_id, from_feed],
    )?;
    Ok(())
}

pub(super) const CARDS: CardTable = CardTable {
    table: "access_requests",
    request: "request_id",
    card_id: "elicitation_id",
    open: concat!("card_state = 'open' AND ", live_access_request!()),
    records: None,
    set_unsent: "card_state = 'unfiled'",
    end: |tx, request_id, elicitation_id, _| close_main_card(tx, request_id, elicitation_id, true),
};

fn record_answer(
    tx: &Transaction<'_>,
    answer: &AccessAnswer<'_>,
    now: i64,
) -> rusqlite::Result<()> {
    let (card, elicitation_id, declined) = match *answer {
        AccessAnswer::Settled {
            elicitation_id,
            statement_bytes,
            declined,
        } => {
            let card = tx
                .query_row(
                    concat!(
                        "SELECT request_id, ",
                        live_access_request!(),
                        ", elicitation_id \
                         FROM access_requests WHERE statement_sha256 = ?2",
                    ),
                    params![now, sha256_hex(statement_bytes)],
                    RequestCard::read,
                )
                .optional()?;
            (card, elicitation_id, declined)
        }
        AccessAnswer::Tombstone { elicitation_id } => {
            let card = tx
                .query_row(
                    concat!(
                        "SELECT request_id, ",
                        live_access_request!(),
                        ", elicitation_id \
                         FROM access_requests AS r WHERE elicitation_id = ?2 OR EXISTS (\
                         SELECT 1 FROM access_request_extra_cards AS c \
                         WHERE c.request_id = r.request_id AND c.elicitation_id = ?2)",
                    ),
                    params![now, elicitation_id],
                    RequestCard::read,
                )
                .optional()?;
            (card, elicitation_id, false)
        }
    };
    if let Some(card) = card {
        card.record(tx, elicitation_id, CardSource::Feed)?;
        if declined && card.live {
            end_access_request(tx, &card.request_id, "refused", now)?;
        }
    }
    Ok(())
}

impl EncryptedStore {
    /// Poll while a request is live or a main or extra card still needs filing,
    /// settlement tracking, or withdrawal. Closed cards on ended requests do not
    /// keep the daemon's feed timer running.
    pub fn access_feed_needed(&self, clock: impl FnOnce() -> i64) -> Result<bool, SecretError> {
        self.store
            .with_conn(|conn| {
                let now = clock();
                if super::store_agent_secrets::fleet_agent_cards::feed_needed(conn, now)?
                    || super::fleet_records::secret_switch::card::feed_needed(conn, now)?
                    || super::fleet_records::join::feed_needed(conn, now)?
                {
                    return Ok(true);
                }
                conn.query_row(
                    concat!(
                        "SELECT EXISTS(SELECT 1 FROM access_requests WHERE ",
                        live_access_request!(),
                        " OR card_state IN ('unfiled', 'open', 'withdraw_owed')) ",
                        "OR EXISTS(SELECT 1 FROM access_request_extra_cards ",
                        "WHERE card_state = 'withdraw_owed') ",
                        "OR EXISTS(SELECT 1 FROM agent_policy_migration_withdrawals AS w ",
                        "JOIN bot_grant_proposals AS p ON p.grant_id = w.grant_id) ",
                        "OR EXISTS(SELECT 1 FROM bot_grant_proposals ",
                        "WHERE state IN ('pending', 'filed') AND deliver_until_ms >= ?1)",
                    ),
                    [now],
                    |row| row.get(0),
                )
            })
            .map_err(|_| SecretError::StoreError)
    }

    /// Begin the daemon's feed step at the last committed cursor (initially zero), before
    /// sweeping expiry, filing and withdrawing cards.
    pub fn access_answers_cursor(&self) -> Result<i64, SecretError> {
        self.store
            .with_conn(answers_cursor)
            .map_err(|_| SecretError::StoreError)
    }

    /// During the feed step, commit this page's outcomes and exact cursor before the daemon
    /// acknowledges it or reads another page. After the final page (`is_final`), the pass sweeps,
    /// files and withdraws without polling again.
    pub fn apply_access_answers_page(
        &self,
        since: i64,
        cursor: i64,
        is_final: bool,
        records: &[AccessAnswer<'_>],
        clock: impl FnOnce() -> i64,
    ) -> Result<(), SecretError> {
        self.apply_consent_answers_page(since, cursor, is_final, records, &[], clock)
    }

    pub fn apply_consent_answers_page(
        &self,
        since: i64,
        cursor: i64,
        is_final: bool,
        records: &[AccessAnswer<'_>],
        grant_cards: &[GrantCardAnswer<'_>],
        clock: impl FnOnce() -> i64,
    ) -> Result<(), SecretError> {
        self.apply_consent_answers_page_with_agent_cards(
            since,
            cursor,
            is_final,
            (records, grant_cards),
            &[],
            clock,
        )
    }

    pub fn apply_consent_answers_page_with_agent_cards(
        &self,
        since: i64,
        cursor: i64,
        is_final: bool,
        (records, grant_cards): (&[AccessAnswer<'_>], &[GrantCardAnswer<'_>]),
        agent_cards: &[serde_json::Value],
        clock: impl FnOnce() -> i64,
    ) -> Result<(), SecretError> {
        // A cursor behind `since` comes from an Approvals that went back to an earlier copy of
        // its store. It counts on from there, so keeping the old position would skip its next
        // answers. Records that come a second time change nothing.
        let is_empty = records.is_empty() && grant_cards.is_empty() && agent_cards.is_empty();
        let is_a_step = match cursor.cmp(&since) {
            Ordering::Greater => true,
            Ordering::Equal => is_final && is_empty,
            Ordering::Less => cursor >= 0 && (is_final || !is_empty),
        };
        if !is_a_step {
            return Err(SecretError::StoreError);
        }
        self.fenced_write(|tx| {
            if answers_cursor(tx)? != since {
                return Err(rusqlite_err("stale access answers page"));
            }
            let now = clock();
            for record in records {
                record_answer(tx, record, now)?;
            }
            for answer in grant_cards {
                grant_card_answer(tx, answer, now)?;
            }
            for record in agent_cards {
                super::store_agent_secrets::fleet_agent_cards::observe_feed_record(
                    tx, record, now,
                )?;
                super::fleet_records::secret_switch::card::observe_feed_record(tx, record)?;
                super::fleet_records::join::observe_feed_record(tx, record, now)?;
            }
            if cursor != since {
                let changed = tx.execute(
                    "UPDATE settings SET value = ?2, updated_at_ms = ?3 WHERE name = ?1",
                    params![ANSWERS_CURSOR_SETTING, cursor.to_string(), now],
                )?;
                if changed != 1 {
                    return Err(rusqlite_err("access answers cursor was not stored"));
                }
            }
            Ok(())
        })
        .map_err(|_| SecretError::StoreError)
    }

    /// After the feed step and before filing or withdrawing, expire and prune requests and queue
    /// withdrawal of open cards on non-approving vaults. Enrollment expiry is left untouched.
    pub fn sweep_access_requests(&self, clock: impl FnOnce() -> i64) -> Result<(), SecretError> {
        self.fenced_write(|tx| {
            let now = clock();
            prune_grant_cards(tx, now)?;
            expire_bot_grant_proposals(tx, now)?;
            tx.execute(
                concat!(
                    "UPDATE access_requests SET state = 'expired', decided_at_ms = ?1, card_state = ",
                    card_state_on_end!(),
                    " WHERE state = 'pending' AND NOT (", live_access_request!(), ")",
                ),
                [now],
            )?;
            // An unreadable role is not a reason to withdraw a live card. Expiry and retention
            // depend only on request age, so they still run.
            if matches!(approving_role(tx), Ok(false)) {
                tx.execute(
                    concat!(
                        "UPDATE access_requests SET card_state = 'withdraw_owed' \
                         WHERE card_state = 'open' AND ", live_access_request!(),
                    ),
                    [now],
                )?;
            }
            if let Some(cutoff) = now.checked_sub(ACCESS_REQUEST_RETENTION_LIMIT_MS) {
                // The extra-card foreign key deletes the request's extra cards as well.
                tx.execute(
                    "DELETE FROM access_requests WHERE state <> 'pending' AND decided_at_ms <= ?1",
                    [cutoff],
                )?;
            }
            Ok(())
        })
        .map_err(|_| SecretError::StoreError)
    }

    /// After the feed and sweep steps, list live unfiled cards if this vault can approve them.
    /// The daemon files them outside the store, before the withdrawal step.
    pub fn access_filing_candidates(
        &self,
        clock: impl FnOnce() -> i64,
    ) -> Result<Vec<AccessRequestFiling>, SecretError> {
        // Use one read snapshot for the role and requests, like filing reply recording does.
        self.store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                if !approving_role(&tx)? {
                    return Ok(Vec::new());
                }
                let mut stmt = tx.prepare(concat!(
                    "SELECT request_id, statement_bytes, expires_at_ms FROM access_requests \
                     WHERE card_state = 'unfiled' AND ",
                    live_access_request!(),
                    " ORDER BY created_at_ms, request_id",
                ))?;
                let rows = stmt.query_map([clock()], |row| {
                    let statement: Vec<u8> = row.get(1)?;
                    Ok(AccessRequestFiling::new(
                        row.get(0)?,
                        &statement,
                        row.get(2)?,
                    ))
                })?;
                rows.collect()
            })
            .map_err(|_| SecretError::StoreError)
    }

    /// Record a successful response during the filing step (or after a desktop request files
    /// directly). Recheck liveness and role before the daemon proceeds to withdrawals.
    pub fn record_access_filing(
        &self,
        request_id: &str,
        elicitation_id: &str,
        clock: impl FnOnce() -> i64,
    ) -> Result<(), SecretError> {
        self.fenced_write(|tx| {
            let card = tx
                .query_row(
                    concat!(
                        "SELECT request_id, ", live_access_request!(), ", elicitation_id \
                         FROM access_requests WHERE request_id = ?2 AND statement_bytes IS NOT NULL",
                    ),
                    params![clock(), request_id],
                    RequestCard::read,
                )
                .optional()?;
            if let Some(card) = card {
                card.record(tx, elicitation_id, CardSource::FilingReply)?;
            }
            Ok(())
        })
        .map_err(|_| SecretError::StoreError)
    }

    /// After reading the feed, sweeping and filing, list all recorded cards still owed withdrawal.
    pub fn access_withdrawals(&self) -> Result<Vec<AccessWithdrawal>, SecretError> {
        self.store
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT request_id, elicitation_id FROM access_requests WHERE card_state = 'withdraw_owed' \
                     UNION ALL SELECT request_id, elicitation_id FROM access_request_extra_cards \
                     WHERE card_state = 'withdraw_owed' ORDER BY request_id, elicitation_id",
                )?;
                let rows = stmt.query_map([], |row| {
                    Ok(AccessWithdrawal {
                        request_id: row.get(0)?,
                        elicitation_id: row.get(1)?,
                    })
                })?;
                rows.collect()
            })
            .map_err(|_| SecretError::StoreError)
    }

    /// During withdrawals, close only the card for which the daemon received a result. A delayed
    /// result must not close another card for the same request.
    pub fn close_access_withdrawal(
        &self,
        request_id: &str,
        elicitation_id: &str,
    ) -> Result<(), SecretError> {
        self.fenced_write(|tx| {
            close_main_card(tx, request_id, elicitation_id, false)?;
            tx.execute(
                "UPDATE access_request_extra_cards SET card_state = 'closed' WHERE request_id = ?1 \
                 AND elicitation_id = ?2 AND card_state = 'withdraw_owed'",
                params![request_id, elicitation_id],
            )?;
            Ok(())
        })
        .map_err(|_| SecretError::StoreError)
    }
}

#[cfg(test)]
#[path = "store_access_card_tests.rs"]
mod tests;
