//! The permissions of a former fleet, from a join until the person has answered about them.
//!
//! `fleet.adopt` writes the rows in effect here into `fleet_join_keep`, in its own
//! transaction. From then on rows only leave the list. One card at a time carries the rows
//! that still fit, each in a new record of the new fleet; `fleet_record_guard::join_keep`
//! chooses and builds them. A card without an answer gives its rows back to the list.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::Value;

use super::{
    computer_was_removed, decode, encode, get_sql_uint, secret_switch::card::card_record_ids,
    EncryptedStore, FleetRecordTransaction, StoreOpError,
};
use crate::store::{
    federation_store::{read_setting, write_setting_tx},
    fleet_store::CURRENT_FLEET_SETTING,
    lost_cards::CardTable,
    read_schema_version, GrantCardFilingOutcome, OpenCard, FLEET_JOIN_SCHEMA_VERSION,
};

/// How long the vault asks. Then the list is deleted. It counts from the first card that
/// Approvals took, see [`list_ends_at`].
pub const MAX_JOIN_KEEP_AGE_MS: i64 = 14 * 24 * 60 * 60 * 1_000;
/// The pause after a card that ended without an answer.
pub const MIN_JOIN_CARD_PAUSE_MS: i64 = 60 * 60 * 1_000;

/// One settings row: the key of a card, and the repositories on it, each with its App, that
/// were missing from a complete list of their bot while the card was open. A new card starts
/// without any, because the note then names another card. The permissions that the person
/// signs don't change.
const LEFT_OUT_SETTING: &str = "fleet.join_left_out_repos";

/// An App's id and a lower-case `owner/name`.
type BotRepo = (i64, String);

/// A card that Approvals may show or is about to get.
macro_rules! open_states {
    () => {
        "('unfiled', 'attempted', 'filed')"
    };
}

/// A row counts as asked for while its card is open, and after the answer until the signed
/// record has arrived or can't arrive any more. `?1` is the time.
macro_rules! asked_rows {
    () => {
        "fleet_join_keep k JOIN fleet_join_card_records n ON n.record_id = k.record_id
           JOIN fleet_join_cards c ON c.card_key = n.card_key
           JOIN fleet_grant_rows r ON r.grant_id = k.grant_id AND r.row_key = k.row_key
          WHERE c.state IN ('unfiled', 'attempted', 'filed', 'answered')
            AND c.deliver_until_ms > ?1
            AND NOT EXISTS (SELECT 1 FROM fleet_accepted_grants g WHERE g.grant_id = k.record_id)"
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum KeptKind {
    Bot,
    Secret,
}

impl KeptKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Bot => "bot",
            Self::Secret => "secret",
        }
    }
}

/// One row of the list: the former record's row, and for a bot which of its actions counted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeptRow {
    pub grant_id: String,
    pub row_key: String,
    pub fleet_id: String,
    pub kind: KeptKind,
    /// The id and definition digest of each action. Empty for a secret.
    pub actions: BTreeSet<(String, String)>,
    pub refused: bool,
}

/// How many permissions of each kind a step was about.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JoinCounts {
    pub bots: usize,
    pub keys: usize,
}

impl JoinCounts {
    pub(crate) fn of<'a>(rows: impl IntoIterator<Item = &'a KeptRow>) -> Self {
        rows.into_iter().fold(Self::default(), |mut counts, row| {
            match row.kind {
                KeptKind::Bot => counts.bots += 1,
                KeptKind::Secret => counts.keys += 1,
            }
            counts
        })
    }
}

/// What the vault did about the join, for its log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinEvent {
    /// A card changed to this state: `filed`, `answered`, `declined`, `expired`, `failed` or
    /// `withdrawn`.
    Card { state: String, counts: JoinCounts },
    /// The time to ask passed without an answer.
    ListDeleted { counts: JoinCounts },
}

/// What the vault has to do next about the join.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinStep {
    /// No list, or its card waits for the person.
    Nothing,
    /// The new fleet's records or the removals from before haven't arrived yet, or this
    /// computer was removed from the person's account. A store write tells when that changes.
    AwaitingRecords,
    /// Nothing before this time.
    At(i64),
    /// A card to make, send or take back, or a step to log.
    Due,
}

/// One attempt to send a card, or to send it again to learn its id.
pub struct JoinCardAttempt {
    pub card_key: String,
    pub body: Value,
    /// The reply to an earlier attempt was lost.
    pub retry: bool,
}

/// A card the vault ended and still has to take back.
pub struct JoinWithdrawal {
    pub card_key: String,
    /// `None` when the reply to its filing was lost.
    pub card_id: Option<String>,
    pub body: Value,
}

pub(crate) struct NewJoinCard<'a> {
    pub card_key: &'a str,
    pub fleet_id: &'a str,
    pub request: &'a Value,
    pub deliver_until_ms: i64,
    pub counts: JoinCounts,
    /// Each record's id and digest.
    pub records: Vec<(&'a str, &'a str)>,
}

/// The open or just answered card that asks for a bot's permissions.
pub(in crate::store) struct AskedBot {
    pub card_key: String,
    pub record_id: String,
    pub card_id: Option<String>,
}

fn schema_present(conn: &Connection) -> rusqlite::Result<bool> {
    Ok(read_schema_version(conn)? >= FLEET_JOIN_SCHEMA_VERSION)
}

/// When the list of permissions ends, or `None` while nobody can have been asked yet.
///
/// The time to ask counts from the first card of this join that Approvals took: before that,
/// the fleet's records may be missing, removals may be unsettled, or the computer may be out of
/// the person's account, and the list must not run out unseen. Once this computer isn't in the
/// joined fleet any more, no card can follow, so the time counts from the join.
fn list_ends_at(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    let since: Option<i64> = conn
        .query_row(
            "SELECT CASE WHEN fleet_id IS (SELECT value FROM settings WHERE name = ?1)
                         THEN asked_at_ms ELSE joined_at_ms END FROM fleet_join",
            [CURRENT_FLEET_SETTING],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(since.map(|since| since.saturating_add(MAX_JOIN_KEEP_AGE_MS)))
}

fn list_is_over(conn: &Connection, now: i64) -> rusqlite::Result<bool> {
    Ok(list_ends_at(conn)?.is_some_and(|end| now >= end))
}

/// Approvals has taken this card, so the person can be asked from now on. A card that the vault
/// has already ended has no records left and doesn't count.
fn note_asked(tx: &Transaction<'_>, card_key: &str, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE fleet_join SET asked_at_ms = ?2 WHERE asked_at_ms IS NULL
           AND EXISTS (SELECT 1 FROM fleet_join_card_records WHERE card_key = ?1)",
        params![card_key, now],
    )?;
    Ok(())
}

fn sql_count(count: usize) -> rusqlite::Result<i64> {
    i64::try_from(count).map_err(|_| rusqlite::Error::InvalidQuery)
}

fn json_error(error: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(error))
}

/// End the records of a card: none may arrive any more, and its prepared secrets stop
/// waiting for a signature.
fn cancel_records(tx: &Transaction<'_>, card_key: &str, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO secret_prepared_cancellations (record_id, cancelled_at_ms)
         SELECT record_id, ?2 FROM secret_prepared_records WHERE active = 1 AND record_id IN
           (SELECT record_id FROM fleet_join_card_records WHERE card_key = ?1)",
        params![card_key, now],
    )?;
    tx.execute(
        "UPDATE secret_prepared_records SET active = 0 WHERE active = 1 AND record_id IN
           (SELECT record_id FROM fleet_join_card_records WHERE card_key = ?1)",
        [card_key],
    )?;
    Ok(())
}

/// Give the rows of a card back to the list, unless their new record already counts.
fn release_rows(tx: &Transaction<'_>, card_key: &str) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM fleet_join_keep WHERE record_id IN
           (SELECT record_id FROM fleet_join_card_records WHERE card_key = ?1)
           AND record_id IN (SELECT grant_id FROM fleet_accepted_grants)",
        [card_key],
    )?;
    tx.execute(
        "UPDATE fleet_join_keep SET record_id = NULL WHERE record_id IN
           (SELECT record_id FROM fleet_join_card_records WHERE card_key = ?1)",
        [card_key],
    )?;
    Ok(())
}

/// A card ended without an answer. Its rows wait on the list for the next one.
fn expire(tx: &Transaction<'_>, card_key: &str, state: &str, now: i64) -> rusqlite::Result<()> {
    cancel_records(tx, card_key, now)?;
    release_rows(tx, card_key)?;
    tx.execute(
        "UPDATE fleet_join_cards SET state = ?2 WHERE card_key = ?1",
        [card_key, state],
    )?;
    tx.execute(
        "UPDATE fleet_join SET next_card_at_ms = ?1",
        [now.saturating_add(MIN_JOIN_CARD_PAUSE_MS)],
    )?;
    Ok(())
}

/// A withdrawn card of this kind is sent again, because Approvals withdraws it when it shows
/// changed names on a new one. A card whose end nobody knows any more counts as expired
/// instead: its rows wait for the next card.
pub(in crate::store) const CARDS: CardTable = CardTable {
    table: "fleet_join_cards",
    request: "card_key",
    card_id: "card_id",
    open: "state = 'filed' AND deliver_until_ms > ?1",
    records: Some(
        "SELECT n.record_id FROM fleet_join_card_records n
          WHERE n.card_key = fleet_join_cards.card_key",
    ),
    set_unsent: "state = 'unfiled'",
    end: |tx, card_key, _, now| expire(tx, card_key, "expired", now),
};

/// End a card for good, whether or not the person sees it. Late approvals are refused.
pub(in crate::store) fn end(
    tx: &Transaction<'_>,
    card_key: &str,
    now: i64,
) -> rusqlite::Result<()> {
    cancel_records(tx, card_key, now)?;
    release_rows(tx, card_key)?;
    tx.execute(
        "DELETE FROM fleet_join_card_records WHERE card_key = ?1",
        [card_key],
    )?;
    tx.execute(
        "UPDATE fleet_join_cards SET state = CASE
           WHEN state IN ('attempted', 'filed') AND deliver_until_ms > ?2 THEN 'withdrawing'
           WHEN state IN ('unfiled', 'attempted', 'filed') THEN 'withdrawn'
           ELSE state END WHERE card_key = ?1",
        params![card_key, now],
    )?;
    Ok(())
}

/// The repositories that a card asks for.
fn card_repos(conn: &Connection, card_key: &str) -> rusqlite::Result<BTreeSet<BotRepo>> {
    conn.prepare(
        "SELECT CAST(substr(json_extract(r.subject, '$.id'), length('github_app:') + 1) AS INTEGER),
                lower(substr(json_extract(r.resource, '$.key'), length('github:') + 1))
           FROM fleet_join_keep k JOIN fleet_join_card_records n USING (record_id)
           JOIN fleet_grant_rows r ON r.grant_id = k.grant_id AND r.row_key = k.row_key
          WHERE n.card_key = ?1 AND k.kind = 'bot'",
    )?
    .query_map([card_key], |r| Ok((r.get(0)?, r.get(1)?)))?
    .collect()
}

/// The repositories of this card that a list has left out.
fn left_out(conn: &Connection, card_key: &str) -> rusqlite::Result<BTreeSet<BotRepo>> {
    let Some(note) = read_setting(conn, LEFT_OUT_SETTING)? else {
        return Ok(BTreeSet::new());
    };
    let (noted, repos): (String, BTreeSet<BotRepo>) =
        serde_json::from_str(&note).map_err(json_error)?;
    Ok(if noted == card_key {
        repos
    } else {
        BTreeSet::new()
    })
}

/// Note the repositories of an App on the open card that are missing from its bot's complete
/// list. A list without a repository clears a no to it, and the person may have said no before
/// that list came, although the vault reads the answer only later.
pub(in crate::store) fn note_left_out(
    tx: &Transaction<'_>,
    app_id: i64,
    is_listed: impl Fn(&str) -> bool,
) -> rusqlite::Result<()> {
    let card: Option<String> = tx
        .query_row(
            concat!(
                "SELECT card_key FROM fleet_join_cards WHERE state IN ",
                open_states!()
            ),
            [],
            |r| r.get(0),
        )
        .optional()?;
    let Some(card) = card else {
        return Ok(());
    };
    let mut repos = left_out(tx, &card)?;
    let noted = repos.len();
    repos.extend(
        card_repos(tx, &card)?
            .into_iter()
            .filter(|(app, repo)| *app == app_id && !is_listed(repo)),
    );
    if repos.len() > noted {
        write_setting_tx(tx, LEFT_OUT_SETTING, &encode(&(card, repos))?)?;
    }
    Ok(())
}

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<KeptRow> {
    Ok(KeptRow {
        grant_id: row.get(0)?,
        row_key: row.get(1)?,
        fleet_id: row.get(2)?,
        kind: match row.get_ref(3)?.as_str()? {
            "bot" => KeptKind::Bot,
            "secret" => KeptKind::Secret,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        actions: decode(row, 4)?,
        refused: row.get(5)?,
    })
}

const ROW_COLUMNS: &str = "k.grant_id, k.row_key, k.fleet_id, k.kind, k.actions, k.refused";

impl FleetRecordTransaction<'_, '_> {
    /// Start over for a join of `new_fleet`: end the card of the join before, and make a list
    /// of what the person hasn't answered yet and what is `in_effect` under the fleet the
    /// computer leaves. Permissions signed for `new_fleet` itself count again by themselves.
    pub(crate) fn restart_join(
        &self,
        new_fleet: &str,
        in_effect: &[KeptRow],
        now: i64,
    ) -> rusqlite::Result<JoinCounts> {
        let cards: Vec<String> = self
            .tx
            .prepare(
                "SELECT DISTINCT card_key FROM fleet_join_cards JOIN fleet_join_card_records USING (card_key)",
            )?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for card in cards {
            end(self.tx, &card, now)?;
        }
        self.tx.execute(
            "DELETE FROM fleet_join_keep WHERE fleet_id = ?1 OR refused = 1",
            [new_fleet],
        )?;
        let mut insert = self.tx.prepare(
            "INSERT INTO fleet_join_keep (grant_id, row_key, fleet_id, kind, actions, covered)
             VALUES (?1, ?2, ?3, ?4, ?5,
                 (SELECT covered FROM fleet_secret_covered WHERE grant_id = ?1 AND row_key = ?2 AND ?4 = 'secret'))
             ON CONFLICT (grant_id, row_key) DO NOTHING",
        )?;
        for row in in_effect {
            insert.execute(params![
                row.grant_id,
                row.row_key,
                row.fleet_id,
                row.kind.as_str(),
                encode(&row.actions)?
            ])?;
        }
        self.tx.execute("DELETE FROM fleet_join", [])?;
        let counts = JoinCounts::of(&self.waiting_join_rows()?);
        if counts != JoinCounts::default() {
            self.tx.execute(
                "INSERT INTO fleet_join (singleton, fleet_id, joined_at_ms) VALUES (1, ?1, ?2)",
                params![new_fleet, now],
            )?;
        }
        Ok(counts)
    }

    pub(crate) fn join_tables_present(&self) -> rusqlite::Result<bool> {
        schema_present(self.tx)
    }

    pub(crate) fn join_secret_covered(&self, row: &KeptRow) -> rusqlite::Result<Option<String>> {
        self.tx.query_row(
            "SELECT covered FROM fleet_join_keep WHERE grant_id = ?1 AND row_key = ?2 AND kind = 'secret'",
            params![row.grant_id, row.row_key], |r| crate::store::secret_coverage::covered_column(r, 0),
        ).optional().map(Option::flatten)
    }

    /// A different account must not inherit the previous person's join list, open cards or
    /// temporary approvals. These approvals have no fleet id, so unlike signed grants they
    /// would otherwise start serving again when Connected Devices clears the removal mark.
    pub(crate) fn forget_previous_owner_permissions(&self) -> rusqlite::Result<()> {
        self.tx.execute("DELETE FROM fleet_join_keep", [])?;
        if self.permission_mode_is_fleet()? {
            self.tx.execute(
                "UPDATE secret_agent_cards SET active = 0 WHERE active = 1",
                [],
            )?;
            let mut stmt = self.tx.prepare(
                "SELECT grant_id, granted_at_ms FROM secret_grants
                 WHERE asking_member_id = '' AND duration IN ('once', 'session') ORDER BY grant_id",
            )?;
            let approvals = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (id, granted_at) in approvals {
                crate::store::store_agent_secrets::revoke_local_permission(
                    self.tx,
                    self.audit_key,
                    &id,
                    "vault",
                    crate::store::grant_revoke::LocalRevoke::Durable(granted_at),
                )?;
            }
        }
        Ok(())
    }

    /// Whether the vault may make a card now: the join is current, its records have arrived,
    /// its list isn't over, no card is open and no pause runs. On a computer that was removed from the person's
    /// account the list waits as it is, so that the card can follow if the computer returns.
    pub(crate) fn join_card_due(&self, fleet: &str, now: i64) -> rusqlite::Result<bool> {
        if self.computer_was_removed()? || list_is_over(self.tx, now)? {
            return Ok(false);
        }
        self.tx.query_row(
            concat!(
                "SELECT EXISTS(SELECT 1 FROM fleet_join WHERE fleet_id = ?1
                     AND next_card_at_ms <= ?2)
                 AND NOT EXISTS(SELECT 1 FROM fleet_paused_fleets WHERE fleet_id = ?1 AND paused = 1)
                 AND NOT EXISTS(SELECT 1 FROM fleet_join_cards WHERE state IN ",
                open_states!(),
                ")"
            ),
            params![fleet, now],
            |r| r.get(0),
        )
    }

    /// The rows no card carries.
    pub(crate) fn waiting_join_rows(&self) -> rusqlite::Result<Vec<KeptRow>> {
        self.tx
            .prepare(&format!(
                "SELECT {ROW_COLUMNS} FROM fleet_join_keep k WHERE k.record_id IS NULL
                 ORDER BY k.kind, k.row_key, k.grant_id"
            ))?
            .query_map([], read_row)?
            .collect()
    }

    /// The card Approvals may still show unanswered, with its rows.
    pub(crate) fn open_join_card(&self) -> rusqlite::Result<Option<(String, Vec<KeptRow>)>> {
        let card: Option<String> = self
            .tx
            .query_row(
                concat!(
                    "SELECT card_key FROM fleet_join_cards WHERE state IN ",
                    open_states!()
                ),
                [],
                |r| r.get(0),
            )
            .optional()?;
        card.map(|card| {
            let rows = self
                .tx
                .prepare(&format!(
                    "SELECT {ROW_COLUMNS} FROM fleet_join_keep k
                     JOIN fleet_join_card_records n USING (record_id) WHERE n.card_key = ?1"
                ))?
                .query_map([&card], read_row)?
                .collect::<rusqlite::Result<_>>()?;
            Ok((card, rows))
        })
        .transpose()
    }

    /// Whether one of a card's records already counts, which shows that the person said yes.
    pub(crate) fn join_card_accepted(&self, card_key: &str) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM fleet_join_card_records JOIN fleet_accepted_grants
               ON grant_id = record_id WHERE card_key = ?1)",
            [card_key],
            |r| r.get(0),
        )
    }

    pub(crate) fn end_join_card(&self, card_key: &str, now: i64) -> rusqlite::Result<()> {
        end(self.tx, card_key, now)
    }

    pub(crate) fn drop_join_row(&self, row: &KeptRow) -> rusqlite::Result<()> {
        self.tx.execute(
            "DELETE FROM fleet_join_keep WHERE grant_id = ?1 AND row_key = ?2",
            [&row.grant_id, &row.row_key],
        )?;
        Ok(())
    }

    pub(crate) fn ask_join_row(&self, row: &KeptRow, record_id: &str) -> rusqlite::Result<()> {
        self.tx.execute(
            "UPDATE fleet_join_keep SET record_id = ?3 WHERE grant_id = ?1 AND row_key = ?2",
            [row.grant_id.as_str(), row.row_key.as_str(), record_id],
        )?;
        Ok(())
    }

    pub(crate) fn insert_join_card(&self, card: &NewJoinCard<'_>) -> rusqlite::Result<()> {
        self.tx.execute(
            "INSERT INTO fleet_join_cards
                (card_key, fleet_id, request, deliver_until_ms, state, bots, keys)
             VALUES (?1, ?2, ?3, ?4, 'unfiled', ?5, ?6)",
            params![
                card.card_key,
                card.fleet_id,
                serde_json::to_vec(card.request).map_err(json_error)?,
                card.deliver_until_ms,
                sql_count(card.counts.bots)?,
                sql_count(card.counts.keys)?
            ],
        )?;
        for (id, digest) in &card.records {
            self.tx.execute(
                "INSERT INTO fleet_join_card_records (record_id, record_digest, card_key)
                 VALUES (?1, ?2, ?3)",
                [*id, *digest, card.card_key],
            )?;
        }
        Ok(())
    }

    /// The records that ask to keep a permission of a former fleet, by id with their digest.
    pub(crate) fn join_card_records(&self) -> rusqlite::Result<BTreeMap<String, String>> {
        if !schema_present(self.tx)? {
            return Ok(BTreeMap::new());
        }
        self.tx
            .prepare_cached("SELECT record_id, record_digest FROM fleet_join_card_records")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect()
    }

    /// Whether a list waits for the records of `fleet`, the current one.
    pub(crate) fn join_awaits_records(&self, fleet: &str) -> rusqlite::Result<bool> {
        Ok(schema_present(self.tx)?
            && self.tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_join WHERE fleet_id = ?1)
                    AND EXISTS(SELECT 1 FROM fleet_paused_fleets WHERE fleet_id = ?1 AND paused = 1)",
                [fleet],
                |r| r.get(0),
            )?)
    }

    /// The former records' rows for the secret `name` that a card asks for now, each with
    /// that card.
    pub(crate) fn asked_secret_rows(
        &self,
        name: &str,
        incarnation: &str,
        now: i64,
        scope: &crate::agent_secret::SecretScope,
        target: &crate::agent_secret::UseTarget,
    ) -> rusqlite::Result<Vec<(OpenCard, super::GrantRow)>> {
        if !schema_present(self.tx)? {
            return Ok(Vec::new());
        }
        let rows = self.tx
            .prepare(concat!(
                "SELECT r.row_key, r.holder, r.subject, r.resource, r.actions, r.groups,
                        c.card_key, c.deliver_until_ms, k.covered,
                        (SELECT u.destination FROM fleet_secret_grant_use u WHERE u.grant_id = k.grant_id AND u.row_key = k.row_key)
                        FROM ",
                asked_rows!(),
                " AND k.kind = 'secret' AND json_extract(r.subject, '$.kind') = 'secret'
                  AND json_extract(r.subject, '$.id') = ?2
                  AND EXISTS (SELECT 1 FROM fleet_secret_grant_use u WHERE u.grant_id = k.grant_id
                                AND u.row_key = k.row_key AND u.incarnation = ?3)"
            ))?
            .query_map(params![now, name, incarnation], |r| {
                Ok((
                    OpenCard {
                        request_id: r.get(6)?,
                        expires_at_ms: r.get(7)?,
                    },
                    super::GrantRow {
                        row_key: r.get(0)?,
                        holder: decode(r, 1)?,
                        subject: decode(r, 2)?,
                        resource: decode(r, 3)?,
                        actions: decode(r, 4)?,
                        groups: decode(r, 5)?,
                    },
                    crate::store::secret_coverage::covered_column(r, 8)?,
                    super::secrets::decode_destination(r, 9)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut covered_rows = Vec::new();
        for (card, row, covered, destination) in rows {
            if self
                .secret_coverage(
                    incarnation,
                    scope,
                    &destination,
                    covered.as_deref(),
                    Some(target),
                )?
                .allows_use()
            {
                covered_rows.push((card, row));
            }
        }
        Ok(covered_rows)
    }

    /// Close cards that ended by themselves, forget the rows whose answer has come, and
    /// delete a list that is too old. Returns how many rows the deleted list still had.
    pub(crate) fn sweep_join(&self, now: i64) -> rusqlite::Result<Option<JoinCounts>> {
        // A signed record of the card is here and waits for its check: the person has answered,
        // also if the vault hasn't read that yet.
        self.tx.execute(
            concat!(
                "UPDATE fleet_join_cards SET state = 'answered' WHERE deliver_until_ms <= ?1
                   AND EXISTS (SELECT 1 FROM fleet_join_card_records n JOIN fleet_held_records h
                                 ON h.record_id = n.record_id AND h.record_digest = n.record_digest
                                WHERE n.card_key = fleet_join_cards.card_key AND h.phase = 'held')
                   AND state IN ",
                open_states!()
            ),
            [now],
        )?;
        let ended: Vec<String> = self
            .tx
            .prepare(concat!(
                "SELECT card_key FROM fleet_join_cards WHERE deliver_until_ms <= ?1 AND state IN ",
                open_states!()
            ))?
            .query_map([now], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for card in ended {
            expire(self.tx, &card, "expired", now)?;
        }
        self.tx.execute(
            "UPDATE fleet_join_cards SET state = 'withdrawn'
              WHERE state = 'withdrawing' AND deliver_until_ms <= ?1",
            [now],
        )?;
        self.tx.execute(
            "DELETE FROM fleet_join_keep WHERE record_id IN (
               SELECT n.record_id FROM fleet_join_card_records n JOIN fleet_join_cards c USING (card_key)
                WHERE c.state = 'answered' AND (c.deliver_until_ms <= ?1
                   OR EXISTS (SELECT 1 FROM fleet_accepted_grants g WHERE g.grant_id = n.record_id)
                   OR EXISTS (SELECT 1 FROM fleet_held_records h WHERE h.record_id = n.record_id
                                AND h.record_digest = n.record_digest AND h.phase = 'final')))",
            [now],
        )?;
        let over = list_is_over(self.tx, now)?
            && self.tx.query_row(
                concat!(
                    "SELECT NOT EXISTS(SELECT 1 FROM fleet_join_cards WHERE state IN ",
                    open_states!(),
                    ")"
                ),
                [],
                |r| r.get(0),
            )?;
        let left = JoinCounts::of(&self.waiting_join_rows()?);
        if over {
            self.tx
                .execute("DELETE FROM fleet_join_keep WHERE record_id IS NULL", [])?;
        }
        // A list ends when nothing is left that a card could still ask for.
        self.tx.execute(
            concat!(
                "DELETE FROM fleet_join WHERE NOT EXISTS (
                   SELECT 1 FROM fleet_join_keep WHERE record_id IS NULL)
                 AND NOT EXISTS(SELECT 1 FROM fleet_join_cards WHERE state IN ",
                open_states!(),
                ")"
            ),
            [],
        )?;
        Ok((over && left != JoinCounts::default()).then_some(left))
    }
}

fn step(conn: &Connection, removals_pending: bool, now: i64) -> rusqlite::Result<JoinStep> {
    if !schema_present(conn)? {
        return Ok(JoinStep::Nothing);
    }
    let due: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_join_cards WHERE state IN ('unfiled', 'attempted', 'withdrawing')
            OR (state = 'filed' AND deliver_until_ms <= ?1) OR state <> logged_state)",
        [now],
        |r| r.get(0),
    )?;
    if due {
        return Ok(JoinStep::Due);
    }
    let join: Option<(i64, bool, bool)> = conn
        .query_row(
            concat!(
                "SELECT next_card_at_ms,
                    EXISTS(SELECT 1 FROM fleet_paused_fleets p WHERE p.fleet_id = j.fleet_id AND paused = 1),
                    EXISTS(SELECT 1 FROM fleet_join_cards WHERE state IN ",
                open_states!(),
                ") FROM fleet_join j"
            ),
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((next, paused, open)) = join else {
        return Ok(JoinStep::Nothing);
    };
    Ok(if open {
        JoinStep::Nothing
    } else if list_is_over(conn, now)? {
        JoinStep::Due
    } else if paused || removals_pending || computer_was_removed(conn)? {
        JoinStep::AwaitingRecords
    } else if now < next {
        JoinStep::At(list_ends_at(conn)?.map_or(next, |end| next.min(end)))
    } else {
        JoinStep::Due
    })
}

impl EncryptedStore {
    pub fn fleet_join_step(&self, now: i64) -> Result<JoinStep, StoreOpError> {
        let removals_pending = self.grant_revoke_barrier().is_closed();
        self.store
            .with_conn(|conn| step(conn, removals_pending, now))
            .map_err(Into::into)
    }

    /// Whether a new card may be made now.
    pub fn fleet_join_card_due(&self, now: i64) -> Result<bool, StoreOpError> {
        if self.grant_revoke_barrier().is_closed() {
            return Ok(false);
        }
        self.with_fleet_record_read(|tx| {
            Ok(schema_present(tx.tx)? && tx.join_card_due(&tx.current_fleet()?, now)?)
        })
    }

    /// Whether a card of the join has yet to be sent, or sent again.
    pub fn fleet_join_card_unfiled(&self) -> Result<bool, StoreOpError> {
        self.store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM fleet_join_cards WHERE state IN ('unfiled', 'attempted'))",
                    [],
                    |r| r.get(0),
                )
            })
            .map_err(Into::into)
    }

    /// Claim the card for sending. After a lost reply the caller must have read the answer
    /// feed since (`feed_read`), because Approvals recognizes a repeated request only while
    /// its card is open.
    pub fn claim_fleet_join_card(
        &self,
        now: i64,
        feed_read: bool,
    ) -> Result<Option<JoinCardAttempt>, StoreOpError> {
        self.fenced_write(|tx| {
            if computer_was_removed(tx)? {
                return Ok(None);
            }
            let claimed: Option<(String, Vec<u8>, bool)> = tx
                .query_row(
                    "SELECT card_key, request, state = 'attempted' FROM fleet_join_cards c
                      WHERE (state = 'unfiled' OR (state = 'attempted' AND ?2)) AND deliver_until_ms > ?1
                        AND NOT EXISTS (SELECT 1 FROM fleet_join_cards old WHERE old.card_key=c.replaces_card
                                        AND old.state='withdrawing' AND old.deliver_until_ms > ?1)",
                    params![now, feed_read],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((card_key, body, retry)) = claimed else {
                return Ok(None);
            };
            tx.execute(
                "UPDATE fleet_join_cards SET state = 'attempted' WHERE card_key = ?1",
                [&card_key],
            )?;
            Ok(Some(JoinCardAttempt {
                card_key,
                body: serde_json::from_slice(&body).map_err(json_error)?,
                retry,
            }))
        })
        .map_err(Into::into)
    }

    /// Record Approvals' reply. A card it refused is made anew after the usual pause.
    pub fn record_fleet_join_card(
        &self,
        card_key: &str,
        outcome: GrantCardFilingOutcome<'_>,
        now: i64,
    ) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            match outcome {
                GrantCardFilingOutcome::Filed(card_id) => {
                    note_asked(tx, card_key, now)?;
                    tx.execute(
                        "UPDATE fleet_join_cards SET card_id = ?2,
                           state = CASE state WHEN 'attempted' THEN 'filed' ELSE state END
                          WHERE card_key = ?1 AND state IN ('attempted', 'withdrawing')",
                        [card_key, card_id],
                    )?;
                }
                GrantCardFilingOutcome::Unknown => {}
                GrantCardFilingOutcome::Failed => {
                    let open: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM fleet_join_cards WHERE card_key = ?1 AND state = 'attempted')",
                        [card_key],
                        |r| r.get(0),
                    )?;
                    if open {
                        expire(tx, card_key, "failed", now)?;
                    } else {
                        tx.execute(
                            "UPDATE fleet_join_cards SET state = 'withdrawn'
                              WHERE card_key = ?1 AND state = 'withdrawing'",
                            [card_key],
                        )?;
                    }
                }
            }
            Ok(())
        })
        .map_err(Into::into)
    }

    /// The cards the vault still has to take back.
    pub fn fleet_join_withdrawals(&self, now: i64) -> Result<Vec<JoinWithdrawal>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                conn.prepare(
                    "SELECT card_key, card_id, request FROM fleet_join_cards
                      WHERE state = 'withdrawing' AND deliver_until_ms > ?1 ORDER BY card_key",
                )?
                .query_map([now], |r| {
                    Ok(JoinWithdrawal {
                        card_key: r.get(0)?,
                        card_id: r.get(1)?,
                        body: serde_json::from_slice(r.get_ref(2)?.as_blob()?)
                            .map_err(json_error)?,
                    })
                })?
                .collect()
            })
            .map_err(Into::into)
    }

    pub fn confirm_fleet_join_withdrawal(&self, card_key: &str) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            tx.execute(
                "UPDATE fleet_join_cards SET state = 'withdrawn'
                  WHERE card_key = ?1 AND state = 'withdrawing'",
                [card_key],
            )?;
            Ok(())
        })
        .map_err(Into::into)
    }

    /// Clean up what has ended, and return each step that the log hasn't told about yet.
    pub fn sweep_fleet_join(&self, now: i64) -> Result<Vec<JoinEvent>, StoreOpError> {
        self.fenced_write(|raw| {
            let tx = FleetRecordTransaction::for_read(raw, self);
            let deleted = tx.sweep_join(now)?;
            // What was never sent or is only on its way isn't a step for the log.
            let mut events: Vec<JoinEvent> = raw
                .prepare(
                    "UPDATE fleet_join_cards SET logged_state = state WHERE state <> logged_state
                     RETURNING state, bots, keys",
                )?
                .query_map([], |r| {
                    Ok(JoinEvent::Card {
                        state: r.get(0)?,
                        counts: JoinCounts {
                            bots: get_sql_uint(r, 1)?,
                            keys: get_sql_uint(r, 2)?,
                        },
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            events.retain(|event| {
                !matches!(event, JoinEvent::Card { state, .. }
                    if matches!(state.as_str(), "unfiled" | "attempted" | "withdrawing"))
            });
            events.extend(deleted.map(|counts| JoinEvent::ListDeleted { counts }));
            Ok(events)
        })
        .map_err(Into::into)
    }
}

/// Whether the answer feed must still be read for a card of the join.
pub(in crate::store) fn feed_needed(conn: &Connection, now: i64) -> rusqlite::Result<bool> {
    if !schema_present(conn)? {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_join_cards WHERE deliver_until_ms > ?1
            AND state IN ('unfiled', 'attempted', 'filed', 'withdrawing'))",
        [now],
        |r| r.get(0),
    )
}

/// Follow the card in the transaction that applies the feed page. A yes grants nothing here:
/// each record counts only when its signed container passes the guard. A no is remembered
/// for the bots' repositories that no list has left out since the card was made, like any
/// other no; a key is asked for at its next use.
pub(in crate::store) fn observe_feed_record(
    tx: &Transaction<'_>,
    record: &Value,
    now: i64,
) -> rusqlite::Result<()> {
    let Some(card_id) = record["elicitation_id"]
        .as_str()
        .filter(|id| !id.is_empty())
    else {
        return Ok(());
    };
    let ids = if record["kind"] == "grant" {
        serde_json::to_string(&card_record_ids(record)).map_err(json_error)?
    } else {
        "[]".to_owned()
    };
    let card: Option<(String, String, Option<String>)> = tx
        .query_row(
            "SELECT card_key, state, card_id FROM fleet_join_cards c
              WHERE state IN ('attempted', 'filed', 'withdrawing')
                AND (card_id = ?1 OR EXISTS (
                     SELECT 1 FROM fleet_join_card_records r, json_each(?2) j
                      WHERE r.card_key = c.card_key AND r.record_id = j.value))",
            params![card_id, ids],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((card_key, state, recorded)) = card else {
        return Ok(());
    };
    let settled = match (
        record["state"].as_str(),
        record["answered_choice_id"].as_str(),
    ) {
        (Some("answered"), Some("decline")) => "declined",
        (Some("answered"), _) => "answered",
        (Some("expired"), _) => "expired",
        (Some("withdrawn"), _) => "withdrawn",
        _ => return Ok(()),
    };
    if state == "withdrawing" {
        tx.execute(
            "UPDATE fleet_join_cards SET state = 'withdrawn' WHERE card_key = ?1",
            [&card_key],
        )?;
        return Ok(());
    }
    // The reply to the filing may have been lost, but Approvals had the card.
    note_asked(tx, &card_key, now)?;
    match settled {
        // Approvals shows changed names on a new card and withdraws the one before.
        "withdrawn" => {
            if recorded.is_none_or(|recorded| recorded == card_id) {
                tx.execute(
                    "UPDATE fleet_join_cards SET state = 'unfiled', card_id = NULL WHERE card_key = ?1",
                    [&card_key],
                )?;
            }
            return Ok(());
        }
        "expired" => expire(tx, &card_key, "expired", now)?,
        "declined" => {
            let left_out = left_out(tx, &card_key)?;
            for (app_id, repo) in card_repos(tx, &card_key)?.difference(&left_out) {
                tx.execute(
                    "INSERT OR IGNORE INTO bot_grant_declined_repos (app_id, repo) VALUES (?1, ?2)",
                    params![app_id, repo],
                )?;
            }
            cancel_records(tx, &card_key, now)?;
            tx.execute(
                "DELETE FROM fleet_join_keep WHERE record_id IN
                   (SELECT record_id FROM fleet_join_card_records WHERE card_key = ?1)",
                [&card_key],
            )?;
        }
        _ => {}
    }
    tx.execute(
        "UPDATE fleet_join_cards SET state = ?2, card_id = ?3 WHERE card_key = ?1",
        [card_key.as_str(), settled, card_id],
    )?;
    Ok(())
}

/// The card that asks for this bot's permissions, if one does.
pub(in crate::store) fn asked_bot(
    conn: &Connection,
    app_id: i64,
    agent_id: &str,
    now: i64,
) -> rusqlite::Result<Option<AskedBot>> {
    conn.query_row(
        concat!(
            "SELECT c.card_key, k.record_id, c.card_id FROM ",
            asked_rows!(),
            " AND k.kind = 'bot' AND json_extract(r.subject, '$.id') = ?2
              AND json_extract(r.holder, '$.agent_id') = ?3 ORDER BY k.record_id LIMIT 1"
        ),
        params![now, format!("github_app:{app_id}"), agent_id],
        |r| {
            Ok(AskedBot {
                card_key: r.get(0)?,
                record_id: r.get(1)?,
                card_id: r.get(2)?,
            })
        },
    )
    .optional()
}

/// Whether the card asks for this repository for another Fonso's bot.
pub(in crate::store) fn asked_for_another_bot(
    conn: &Connection,
    app_id: i64,
    agent_id: &str,
    repo: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    conn.query_row(
        concat!(
            "SELECT EXISTS(SELECT 1 FROM ",
            asked_rows!(),
            " AND k.kind = 'bot' AND lower(json_extract(r.resource, '$.key')) = ?4
              AND json_extract(r.subject, '$.id') <> ?2
              AND json_extract(r.holder, '$.agent_id') <> ?3)"
        ),
        params![
            now,
            format!("github_app:{app_id}"),
            agent_id,
            format!("github:{repo}")
        ],
        |r| r.get(0),
    )
}

/// Whether a card for this bot has to wait: the records of the joined fleet are still on
/// their way, and the bot has permissions that the join's own card will ask for.
pub(in crate::store) fn bot_awaits_join_card(
    conn: &Connection,
    grant_id: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_join j JOIN fleet_paused_fleets p USING (fleet_id)
            WHERE p.paused = 1)
          AND EXISTS(SELECT 1 FROM bot_grant_proposals b, fleet_join_keep k
              JOIN fleet_grant_rows r ON r.grant_id = k.grant_id AND r.row_key = k.row_key
            WHERE b.grant_id = ?1 AND k.kind = 'bot' AND k.refused = 0 AND k.record_id IS NULL
              AND json_extract(r.subject, '$.id') = 'github_app:' || b.app_id
              AND json_extract(r.holder, '$.agent_id') = b.agent_id)",
        [grant_id],
        |r| r.get(0),
    )
}

/// The person said no to a request of this Fonso for this secret after the join.
pub(in crate::store) fn refuse_agent_secret(
    conn: &Connection,
    agent_id: &str,
    name: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE fleet_join_keep AS k SET refused = 1 WHERE kind = 'secret' AND EXISTS (
           SELECT 1 FROM fleet_grant_rows r WHERE r.grant_id = k.grant_id AND r.row_key = k.row_key
             AND json_extract(r.holder, '$.agent_id') = ?1
             AND json_extract(r.subject, '$.kind') = 'secret' AND json_extract(r.subject, '$.id') = ?2)",
        [agent_id, name],
    )?;
    Ok(())
}

/// Automations gave up the permissions of an installed automation, all or of one version.
pub(in crate::store) fn end_flow(
    conn: &Connection,
    install_id: &str,
    version: Option<i64>,
) -> rusqlite::Result<()> {
    if !schema_present(conn)? {
        return Ok(());
    }
    conn.execute(
        "UPDATE fleet_join_keep AS k SET refused = 1 WHERE kind = 'secret' AND EXISTS (
           SELECT 1 FROM fleet_grant_rows r WHERE r.grant_id = k.grant_id AND r.row_key = k.row_key
             AND json_extract(r.holder, '$.install_id') = ?1
             AND (?2 IS NULL OR json_extract(r.holder, '$.version') = ?2))",
        params![install_id, version],
    )?;
    Ok(())
}
