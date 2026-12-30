//! Filing the switch's re-approval card after the commit, and reading its settlement.
//!
//! The card body is fixed at preparation: one ordinary grant card for one record, or one
//! batch grant card (`grant.records`) for two to 32. Filing is retried until Approvals
//! returns a card id. A filing whose reply was lost is retried only after the answer feed
//! has been read, because Approvals deduplicates open cards only. A settled card grants
//! nothing here: each record still applies only when its signed container passes the guard.

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::Value;

use crate::agent_secret::SecretError;
use crate::store::fleet_records::JoinWithdrawal;
use crate::store::{
    fleet_records::computer_was_removed, lost_cards::CardTable, EncryptedStore,
    GrantCardFilingOutcome,
};
use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::Record;

/// Written at preparation when the run has a card; filing starts once the run commits.
pub(super) const UNFILED: &str = "unfiled";

/// The earliest `deliver_until_ms` of the run's prepared records: the card's deadline.
macro_rules! deadline {
    () => {
        "(SELECT MIN(p.deliver_until_ms) FROM secret_switch_run_records r
     JOIN secret_prepared_records p ON p.record_id = r.record_id
    WHERE r.run_id = secret_switch_runs.run_id)"
    };
}
const DEADLINE: &str = deadline!();

/// A withdrawn card of this kind is sent again, because Approvals withdraws it when it shows
/// changed names on a new one. A card whose end nobody knows any more counts as expired
/// instead and is never sent again.
pub(in crate::store) const CARDS: CardTable = CardTable {
    table: "secret_switch_runs",
    request: "run_id",
    card_id: "card_id",
    open: concat!(
        "committed_at_ms IS NOT NULL AND card_filing_state = 'filed' AND ",
        deadline!(),
        " > ?1"
    ),
    records: Some(
        "SELECT n.record_id FROM secret_switch_run_records n
          WHERE n.run_id = secret_switch_runs.run_id",
    ),
    // The value of `UNFILED`.
    set_unsent: "card_filing_state = 'unfiled'",
    end: |tx, run_id, _, _| {
        tx.execute(
            "UPDATE secret_switch_runs SET card_filing_state = 'expired' WHERE run_id = ?1",
            [run_id],
        )?;
        Ok(())
    },
};

/// One filing attempt of a committed run's card.
pub struct SecretSwitchCardAttempt {
    pub run_id: String,
    pub card_key: String,
    pub body: Value,
    /// An earlier attempt's reply was lost; the feed has been read since.
    pub retry: bool,
}

/// The filing state of a committed run's card, for the switch command and its reruns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretSwitchCardStatus {
    pub run_id: String,
    /// `unfiled`, `attempted`, `filed`, `answered`, `declined`, `expired` or `failed`.
    pub state: String,
    pub card_id: Option<String>,
    pub deadline_ms: i64,
    /// A batch grant card rather than an ordinary one.
    pub batch: bool,
}

fn store_error(_: impl std::error::Error) -> SecretError {
    SecretError::StoreError
}

fn is_batch(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .ok()
        .is_some_and(|body| body.pointer("/grant/records").is_some())
}

/// The states, as an SQL list, in which a card still goes to Approvals. A computer that was
/// removed from the person's account sends no new card. A request whose reply was lost goes
/// again, because Approvals may already show that card.
fn open_filing_states(conn: &Connection) -> rusqlite::Result<&'static str> {
    Ok(if computer_was_removed(conn)? {
        "'attempted'"
    } else {
        "'unfiled','attempted'"
    })
}

impl EncryptedStore {
    /// End filing for a card whose earliest record deadline has passed: such a card counts
    /// as expired, filed or not, and is never refiled.
    pub fn sweep_secret_switch_cards(&self, now: i64) -> Result<(), SecretError> {
        self.fenced_write(|tx| {
            tx.execute("DELETE FROM secret_switch_card_withdrawals WHERE deliver_until_ms <= ?1", [now])?;
            tx.execute(
                &format!(
                    "UPDATE secret_switch_runs SET card_filing_state = 'expired'
                      WHERE committed_at_ms IS NOT NULL AND card_filing_state IN ('unfiled','attempted','filed')
                        AND {DEADLINE} <= ?1"
                ),
                [now],
            )?;
            Ok(())
        })
        .map_err(store_error)
    }

    /// Whether a committed run has a card to file now, and if so whether it is a batch card,
    /// so the caller can check Approvals' capabilities before claiming it.
    pub fn secret_switch_card_pending(&self, now: i64) -> Result<Option<bool>, SecretError> {
        self.store
            .with_conn(|conn| {
                let states = open_filing_states(conn)?;
                conn.query_row(
                    &format!(
                        "SELECT card_request FROM secret_switch_runs
                          WHERE committed_at_ms IS NOT NULL AND card_request IS NOT NULL
                            AND card_filing_state IN ({states}) AND {DEADLINE} > ?1
                          ORDER BY committed_at_ms LIMIT 1"
                    ),
                    [now],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .optional()
            })
            .map(|body| body.map(|body| is_batch(&body)))
            .map_err(store_error)
    }

    /// Claim the next filing. A run whose earlier attempt got no reply is claimed again only
    /// once the feed has been read since (`feed_read`), so a card that settled meanwhile is
    /// recorded first and not filed twice.
    pub fn claim_secret_switch_card_filing(
        &self,
        now: i64,
        feed_read: bool,
    ) -> Result<Option<SecretSwitchCardAttempt>, SecretError> {
        self.fenced_write(|tx| {
            let states = open_filing_states(tx)?;
            let claimed: Option<(String, String, Vec<u8>, bool)> = tx
                .query_row(
                    &format!(
                        "SELECT run_id, COALESCE(card_key, run_id), card_request, card_filing_state = 'attempted' FROM secret_switch_runs
                          WHERE committed_at_ms IS NOT NULL AND card_request IS NOT NULL
                            AND card_filing_state IN ({states}) AND (card_filing_state = 'unfiled' OR ?2)
                            AND {DEADLINE} > ?1
                            AND NOT EXISTS (SELECT 1 FROM secret_switch_card_withdrawals
                                            WHERE deliver_until_ms > ?1)
                          ORDER BY committed_at_ms LIMIT 1"
                    ),
                    params![now, feed_read],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((run_id, card_key, body, retry)) = claimed else {
                return Ok(None);
            };
            tx.execute(
                "UPDATE secret_switch_runs SET card_filing_state = 'attempted' WHERE run_id = ?1",
                [&run_id],
            )?;
            let body = serde_json::from_slice(&body)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
            Ok(Some(SecretSwitchCardAttempt {
                run_id,
                card_key,
                body,
                retry,
            }))
        })
        .map_err(store_error)
    }

    /// Record Approvals' reply to a filing. A lost reply leaves the run `attempted`; a
    /// definitive refusal ends filing for good.
    pub fn record_secret_switch_card_filing(
        &self,
        card_key: &str,
        outcome: GrantCardFilingOutcome<'_>,
    ) -> Result<(), SecretError> {
        self.fenced_write(|tx| {
            match outcome {
                GrantCardFilingOutcome::Filed(card_id) => {
                    tx.execute(
                        "UPDATE secret_switch_runs SET card_filing_state='filed', card_id=?2
                          WHERE COALESCE(card_key, run_id)=?1 AND card_filing_state='attempted'",
                        params![card_key, card_id],
                    )?;
                    // This reply may belong to a card the edit already replaced.
                    tx.execute(
                        "UPDATE secret_switch_card_withdrawals SET card_id=?2 WHERE card_key=?1",
                        params![card_key, card_id],
                    )?
                }
                GrantCardFilingOutcome::Unknown => 0,
                GrantCardFilingOutcome::Failed => {
                    tx.execute(
                        "UPDATE secret_switch_runs SET card_filing_state='failed'
                         WHERE COALESCE(card_key, run_id)=?1 AND card_filing_state='attempted'",
                        [card_key],
                    )?;
                    tx.execute(
                        "DELETE FROM secret_switch_card_withdrawals WHERE card_key=?1",
                        [card_key],
                    )?
                }
            };
            Ok(())
        })
        .map_err(store_error)
    }

    pub fn secret_switch_card_withdrawals(
        &self,
        now: i64,
    ) -> Result<Vec<JoinWithdrawal>, SecretError> {
        self.store
            .with_conn(|conn| {
                conn.prepare(
                    "SELECT card_key, card_id, request FROM secret_switch_card_withdrawals
                          WHERE deliver_until_ms > ?1 ORDER BY card_key",
                )?
                .query_map([now], |r| {
                    let request: Vec<u8> = r.get(2)?;
                    let body = serde_json::from_slice(&request).map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            2,
                            rusqlite::types::Type::Blob,
                            Box::new(error),
                        )
                    })?;
                    Ok(JoinWithdrawal {
                        card_key: r.get(0)?,
                        card_id: r.get(1)?,
                        body,
                    })
                })?
                .collect()
            })
            .map_err(store_error)
    }

    pub fn confirm_secret_switch_card_withdrawal(&self, card_key: &str) -> Result<(), SecretError> {
        self.fenced_write(|tx| {
            tx.execute(
                "DELETE FROM secret_switch_card_withdrawals WHERE card_key=?1",
                [card_key],
            )?;
            Ok(())
        })
        .map_err(store_error)
    }

    /// The card of the most recently committed run, if that run has one.
    pub fn secret_switch_card_status(&self) -> Result<Option<SecretSwitchCardStatus>, SecretError> {
        self.store
            .with_conn(|conn| {
                conn.query_row(
                    &format!(
                        "SELECT run_id, card_filing_state, card_id, {DEADLINE}, card_request
                           FROM secret_switch_runs
                          WHERE committed_at_ms IS NOT NULL AND card_request IS NOT NULL
                          ORDER BY committed_at_ms DESC LIMIT 1"
                    ),
                    [],
                    |r| {
                        Ok(SecretSwitchCardStatus {
                            run_id: r.get(0)?,
                            state: r.get(1)?,
                            card_id: r.get(2)?,
                            deadline_ms: r.get(3)?,
                            batch: is_batch(&r.get::<_, Vec<u8>>(4)?),
                        })
                    },
                )
                .optional()
            })
            .map_err(store_error)
    }
}

/// Whether the feed must still be read for a committed run's card.
pub(in crate::store) fn feed_needed(conn: &Connection, now: i64) -> rusqlite::Result<bool> {
    conn.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM secret_switch_runs
              WHERE committed_at_ms IS NOT NULL AND card_filing_state IN ('unfiled','attempted','filed')
                 AND {DEADLINE} > ?1) OR EXISTS (
                    SELECT 1 FROM secret_switch_card_withdrawals WHERE deliver_until_ms > ?1)"
        ),
        [now],
        |r| r.get(0),
    )
}

/// The record ids a grant card's feed record carries, ordinary or batch.
pub(in crate::store) fn card_record_ids(record: &Value) -> Vec<String> {
    let grant = &record["grant"];
    let encoded: Vec<&str> = match grant["records"].as_array() {
        Some(entries) => entries
            .iter()
            .filter_map(|entry| entry["record_b64url"].as_str())
            .collect(),
        None => grant["record_b64url"].as_str().into_iter().collect(),
    };
    encoded
        .into_iter()
        .filter_map(|text| BASE64_URL_SAFE_NO_PAD.decode(text).ok())
        .filter_map(|bytes| match Record::decode(&bytes) {
            Ok(Record::Grant(grant)) => Some(grant.id),
            _ => None,
        })
        .collect()
}

/// Track the settlement of a committed run's card in the transaction that applies the feed
/// page. A card is matched by its id or by carrying one of the run's prepared records, so a
/// card filed by an attempt whose reply was lost is recognised too. A decline signs nothing
/// and makes the run's prepared records inactive; an approval grants nothing here, since
/// each record applies only through the guard. A declined, expired or answered card is
/// never filed again. A withdrawn card is filed again while its deadline allows, unless the
/// withdrawn card is not the one this run last recorded.
pub(in crate::store) fn observe_feed_record(
    tx: &Transaction<'_>,
    record: &Value,
) -> rusqlite::Result<()> {
    let Some(card_id) = record["elicitation_id"]
        .as_str()
        .filter(|id| !id.is_empty())
    else {
        return Ok(());
    };
    let ids = if record["kind"] == "grant" {
        serde_json::to_string(&card_record_ids(record))
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?
    } else {
        "[]".to_owned()
    };
    let run: Option<(String, Option<String>)> = tx
        .query_row(
            "SELECT run_id, card_id FROM secret_switch_runs
              WHERE committed_at_ms IS NOT NULL AND card_filing_state IN ('attempted','filed')
                AND (card_id = ?1 OR EXISTS (
                     SELECT 1 FROM secret_switch_run_records r, json_each(?2) j
                      WHERE r.run_id = secret_switch_runs.run_id AND r.record_id = j.value))",
            params![card_id, ids],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((run_id, recorded)) = run else {
        return Ok(());
    };
    let state = match (
        record["state"].as_str(),
        record["answered_choice_id"].as_str(),
    ) {
        (Some("answered"), Some("decline")) => {
            tx.execute(
                "UPDATE secret_prepared_records SET active = 0 WHERE record_id IN
                   (SELECT record_id FROM secret_switch_run_records WHERE run_id = ?1)",
                [&run_id],
            )?;
            "declined"
        }
        (Some("answered"), _) => "answered",
        (Some("expired"), _) => "expired",
        (Some("withdrawn"), _) => {
            if recorded
                .as_deref()
                .is_some_and(|recorded| recorded != card_id)
            {
                return Ok(());
            }
            tx.execute(
                "UPDATE secret_switch_runs SET card_filing_state = ?2, card_id = NULL
                  WHERE run_id = ?1",
                params![run_id, UNFILED],
            )?;
            return Ok(());
        }
        _ => return Ok(()),
    };
    tx.execute(
        "UPDATE secret_switch_runs SET card_filing_state = ?2, card_id = ?3 WHERE run_id = ?1",
        params![run_id, state, card_id],
    )?;
    Ok(())
}
