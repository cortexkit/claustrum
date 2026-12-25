use cortexkit_fleet_records::{self as records, Computers, Grant, Record};
use rusqlite::params;

use super::super::fleet_records::{computer_was_removed, held, RecordKey, RecordPhase};
use super::*;

#[path = "apply.rs"]
mod apply;
pub(in crate::store) use apply::{check_migration_batch, switch_migration_batch};

pub const MIGRATION_DELIVERY_WINDOW_MS: i64 = 24 * 60 * 60 * 1_000;
const MIN_REFILE_WINDOW_MS: i64 = 60 * 60 * 1_000;
pub(in crate::store) const TOMBSTONE_RETENTION_MS: i64 = 25 * 60 * 60 * 1_000;

#[derive(Debug, Serialize)]
pub struct MigrationStart {
    pub grant_id: String,
    pub payload_digest: String,
    pub policy_version: i64,
    pub policy_sha256: String,
    pub filing: String,
    pub card_state: String,
    #[serde(skip)]
    pub needs_filing: bool,
    #[serde(skip)]
    pub attempted: bool,
}

pub struct MigrationFiling {
    pub record_bytes: Vec<u8>,
    pub payload_bytes: Vec<u8>,
    pub deliver_until_ms: i64,
    pub retry: bool,
}

pub enum MigrationFilingOutcome<'a> {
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
pub struct MigrationWithdrawal {
    pub grant_id: String,
    pub card_id: Option<String>,
    pub drop_after_ms: i64,
}

#[path = "status.rs"]
mod status;
pub use status::{MigrationStatus, MigrationWithdrawalRetry, MigrationWithdrawalStatus};

pub enum MigrationCardAnswer<'a> {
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

struct Batch {
    phase: String,
    policy_version: i64,
    policy_sha256: String,
    grant_id: String,
    record_bytes: Vec<u8>,
    payload_bytes: Vec<u8>,
    deliver_until_ms: i64,
    filing: String,
    card_state: String,
    attempted: bool,
}

fn active_batch(conn: &Connection) -> rusqlite::Result<Option<Batch>> {
    conn.query_row(
        "SELECT phase, policy_version, policy_sha256, grant_id, record_bytes, payload_bytes,
                deliver_until_ms, filing, card_state, last_attempt_ms IS NOT NULL
         FROM agent_policy_migration WHERE singleton = 1",
        [],
        |r| {
            Ok(Batch {
                phase: r.get(0)?,
                policy_version: r.get(1)?,
                policy_sha256: r.get(2)?,
                grant_id: r.get(3)?,
                record_bytes: r.get(4)?,
                payload_bytes: r.get(5)?,
                deliver_until_ms: r.get(6)?,
                filing: r.get(7)?,
                card_state: r.get(8)?,
                attempted: r.get(9)?,
            })
        },
    )
    .optional()
}

fn refusal(code: &'static str) -> StoreOpError {
    StoreOpError::PolicyMigrationRefused { code, reason: None }
}

impl Batch {
    fn start(&self, tx: &Transaction<'_>, now: i64) -> Result<bool, StoreOpError> {
        if self.phase == "switched" {
            return Err(refusal("already_switched"));
        }
        let expected = RecordKey {
            id: self.grant_id.clone(),
            digest: records::fingerprint(&self.record_bytes),
        };
        if now > self.deliver_until_ms
            || held(tx, &expected).map_err(sql)?.is_some_and(|record| {
                record.phase == RecordPhase::Final
                    && record.answer.state != records::result::State::Applied
            })
        {
            return Err(refusal("migration_batch_closed"));
        }
        if self.card_state == "answered" || (self.filing == "filed" && self.card_state == "open") {
            return Ok(false);
        }
        if matches!(self.filing.as_str(), "pending" | "unknown" | "failed")
            && matches!(self.card_state.as_str(), "none" | "open")
            && self.deliver_until_ms.saturating_sub(now) >= MIN_REFILE_WINDOW_MS
        {
            return Ok(true);
        }
        Err(refusal("migration_batch_closed"))
    }

    fn summary(self, needs_filing: bool) -> MigrationStart {
        MigrationStart {
            grant_id: self.grant_id,
            payload_digest: records::fingerprint(&self.payload_bytes),
            policy_version: self.policy_version,
            policy_sha256: self.policy_sha256,
            filing: self.filing,
            card_state: self.card_state,
            needs_filing,
            attempted: self.attempted,
        }
    }
}

impl EncryptedStore {
    /// Begin or resume a migration after the authenticated operator has checked
    /// the advertised grant-card capability. The batch is durable before filing.
    pub fn start_policy_migration(
        &self,
        advertised: bool,
        machine: Option<&str>,
        clock: impl FnOnce() -> i64,
    ) -> Result<MigrationStart, StoreOpError> {
        if !advertised {
            return Err(refusal("grant_cards_unavailable"));
        }
        self.fenced_write_or_refuse(|tx| {
            Ok((|| {
                let now = clock();
                if let Some(batch) = active_batch(tx).map_err(sql)? {
                    let needs_filing = batch.start(tx, now)?;
                    // Filing the card again would ask the person on a removed computer.
                    if needs_filing && computer_was_removed(tx).map_err(sql)? {
                        let reason = Reason::NoCurrentFleet;
                        return Err(StoreOpError::PolicyMigrationRefused {
                            code: reason.code(),
                            reason: Some(json!(reason)),
                        });
                    }
                    return Ok(batch.summary(needs_filing));
                }
                refuse_in_grants_mode(tx)?;
                let mut random = [0; 16];
                getrandom::getrandom(&mut random)
                    .map_err(|_| StoreOpError::PolicyMigrationStoreUnavailable)?;
                let grant_id = format!("{:032x}", u128::from_be_bytes(random));
                let preview = build_report(self, tx, machine, now, &grant_id)?;
                if let Some(reason) = preview.failure {
                    return Err(StoreOpError::PolicyMigrationRefused {
                        code: reason.code(),
                        reason: Some(json!(reason)),
                    });
                }
                let payload = preview
                    .payload
                    .ok_or(StoreOpError::PolicyMigrationStoreUnavailable)?;
                let deliver_until_ms = now
                    .checked_add(MIGRATION_DELIVERY_WINDOW_MS)
                    .ok_or(StoreOpError::PolicyMigrationStoreUnavailable)?;
                let record = Record::Grant(Grant {
                    id: grant_id.clone(),
                    fleet_id: preview.fleet,
                    issuer: "claustrum".into(),
                    computers: Computers::Listed(vec![machine
                        .ok_or(StoreOpError::PolicyMigrationStoreUnavailable)?
                        .into()]),
                    payload_digest: payload.payload_digest(),
                    issued_at_ms: u64::try_from(now)
                        .map_err(|_| StoreOpError::PolicyMigrationStoreUnavailable)?,
                    deliver_until_ms: u64::try_from(deliver_until_ms)
                        .map_err(|_| StoreOpError::PolicyMigrationStoreUnavailable)?,
                });
                let record_bytes = record
                    .canonical_bytes()
                    .map_err(|_| StoreOpError::PolicyMigrationStoreUnavailable)?;
                tx.execute(
                    "INSERT INTO agent_policy_migration
                 (singleton, phase, policy_version, policy_sha256, grant_id, record_bytes,
                  payload_bytes, deliver_until_ms, filing, card_state, frozen_at_ms)
                 VALUES (1, 'frozen', ?1, ?2, ?3, ?4, ?5, ?6, 'pending', 'none', ?7)",
                    params![
                        preview.policy.version,
                        preview.policy.policy_sha256,
                        grant_id,
                        record_bytes,
                        payload.canonical_bytes(),
                        deliver_until_ms,
                        now
                    ],
                )
                .map_err(sql)?;
                for id in preview.credential_ids {
                    let count = tx
                        .execute(
                            "INSERT INTO agent_policy_migration_bots
                     SELECT ?1, credential_id, incarnation, github_app_id, github_app_agent
                     FROM credentials WHERE credential_id = ?2",
                            params![grant_id, id],
                        )
                        .map_err(sql)?;
                    if count != 1 {
                        return Err(StoreOpError::PolicyMigrationStoreUnavailable);
                    }
                }
                Ok(MigrationStart {
                    grant_id,
                    payload_digest: payload.payload_digest(),
                    policy_version: preview.policy.version,
                    policy_sha256: preview.policy.policy_sha256,
                    filing: "pending".into(),
                    card_state: "none".into(),
                    needs_filing: true,
                    attempted: false,
                })
            })())
        })
    }

    /// The caller must not send a card request unless this claim committed.
    pub fn claim_migration_filing(
        &self,
        grant_id: &str,
        clock: impl FnOnce() -> i64,
    ) -> Result<Option<MigrationFiling>, StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            let now = clock();
            let Some(batch) =
                active_batch(tx)?.filter(|b| b.grant_id == grant_id && b.phase == "frozen")
            else {
                return Ok(Ok(None));
            };
            match batch.start(tx, now) {
                Ok(false) => return Ok(Ok(None)),
                Err(error) => return Ok(Err(error)),
                Ok(true) => {}
            }
            tx.execute(
                "UPDATE agent_policy_migration SET last_attempt_ms = ?2 WHERE grant_id = ?1",
                params![grant_id, now],
            )?;
            Ok(Ok(Some(MigrationFiling {
                record_bytes: batch.record_bytes,
                payload_bytes: batch.payload_bytes,
                deliver_until_ms: batch.deliver_until_ms,
                retry: batch.attempted,
            })))
        })
    }

    pub fn record_migration_filing(
        &self,
        grant_id: &str,
        outcome: MigrationFilingOutcome<'_>,
        clock: impl FnOnce() -> i64,
    ) -> Result<Option<MigrationStart>, StoreOpError> {
        self.fenced_write(|tx| {
            let now = clock();
            if let MigrationFilingOutcome::Filed(id) = outcome {
                tx.execute(
                    "UPDATE agent_policy_migration SET filing = 'filed', last_filing_error = NULL,
                       card_id = COALESCE(card_id, ?2), card_state = CASE
                         WHEN card_state IN ('none', 'open') AND EXISTS (
                           SELECT 1 FROM grant_card_tombstones WHERE card_id = ?2 AND seen_at_ms >= ?3
                         ) THEN 'expired'
                         WHEN card_state = 'none' THEN 'open' ELSE card_state END
                     WHERE grant_id = ?1 AND last_attempt_ms IS NOT NULL
                       AND (card_id IS NULL OR card_id = ?2)",
                    params![grant_id, id, now.saturating_sub(TOMBSTONE_RETENTION_MS)],
                )?;
            } else {
                let filing = if matches!(outcome, MigrationFilingOutcome::Failed) { "failed" } else { "unknown" };
                tx.execute(
                    "UPDATE agent_policy_migration SET filing = ?2, last_filing_error = 'grant_cards_unavailable'
                     WHERE grant_id = ?1 AND last_attempt_ms IS NOT NULL AND filing <> 'filed'", params![grant_id, filing],
                )?;
            }
            Ok(active_batch(tx)?.filter(|b| b.grant_id == grant_id).map(|b| b.summary(false)))
        }).map_err(Into::into)
    }

    pub fn migration_start_result(
        &self,
        grant_id: &str,
    ) -> Result<Option<MigrationStart>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                Ok(active_batch(conn)?
                    .filter(|b| b.grant_id == grant_id)
                    .map(|b| b.summary(false)))
            })
            .map_err(Into::into)
    }

    /// Cancel retires the batch and remembers every filing that might have reached
    /// Cingulate, even if the vault never got its card id back.
    pub fn cancel_policy_migration(&self) -> Result<String, StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            let Some(batch) = active_batch(tx)? else {
                return Ok(Err(refusal("not_frozen")));
            };
            if batch.phase == "switched" {
                return Ok(Err(refusal("already_switched")));
            }
            tx.execute(
                "INSERT INTO agent_policy_migration_withdrawals (grant_id, card_id, drop_after_ms)
                 SELECT grant_id, card_id, deliver_until_ms FROM agent_policy_migration
                 WHERE grant_id = ?1 AND last_attempt_ms IS NOT NULL",
                [&batch.grant_id],
            )?;
            tx.execute(
                "DELETE FROM agent_policy_migration WHERE grant_id = ?1",
                [&batch.grant_id],
            )?;
            Ok(Ok(batch.grant_id))
        })
    }

    pub fn migration_withdrawals(
        &self,
        now: i64,
    ) -> Result<Vec<MigrationWithdrawal>, StoreOpError> {
        self.store
            .with_conn(|conn| withdrawals(conn, now))
            .map_err(Into::into)
    }

    pub fn confirm_migration_withdrawal(
        &self,
        grant_id: &str,
        card_id: &str,
    ) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            tx.execute(
                "DELETE FROM agent_policy_migration_withdrawals WHERE grant_id = ?1 AND card_id = ?2",
                params![grant_id, card_id],
            )?;
            Ok(())
        }).map_err(Into::into)
    }
}

fn withdrawals(conn: &Connection, now: i64) -> rusqlite::Result<Vec<MigrationWithdrawal>> {
    let mut query = conn.prepare(
        "SELECT grant_id, card_id, drop_after_ms FROM agent_policy_migration_withdrawals
         WHERE drop_after_ms >= ?1 ORDER BY drop_after_ms, grant_id",
    )?;
    let rows = query.query_map([now], |r| {
        Ok(MigrationWithdrawal {
            grant_id: r.get(0)?,
            card_id: r.get(1)?,
            drop_after_ms: r.get(2)?,
        })
    })?;
    rows.collect()
}

pub(in crate::store) fn migration_card_answer(
    tx: &Transaction<'_>,
    answer: &MigrationCardAnswer<'_>,
    now: i64,
) -> rusqlite::Result<()> {
    let (card, grant, state, tombstone) = match *answer {
        MigrationCardAnswer::Answered {
            card_id,
            grant_id,
            declined,
        } => (
            card_id,
            grant_id,
            if declined { "declined" } else { "answered" },
            false,
        ),
        MigrationCardAnswer::Expired { card_id, grant_id } => (card_id, grant_id, "expired", false),
        MigrationCardAnswer::Withdrawn { card_id, grant_id } => {
            (card_id, grant_id, "withdrawn", false)
        }
        MigrationCardAnswer::Tombstone { card_id } => (card_id, None, "expired", true),
    };
    if card.is_empty() {
        return Ok(());
    }
    let active = tx.execute(
        "UPDATE agent_policy_migration
         SET card_id = COALESCE(card_id, ?1), card_state = CASE
           WHEN card_state IN ('none', 'open') THEN ?3 ELSE card_state END
         WHERE card_id = ?1 OR grant_id = ?2",
        params![card, grant, state],
    )?;
    let cancelled = tx.execute(
        "DELETE FROM agent_policy_migration_withdrawals WHERE card_id = ?1 OR grant_id = ?2",
        params![card, grant],
    )?;
    let proposal =
        super::super::bot_grant_proposals::bot_grant_card_answer(tx, card, grant, state)?;
    if tombstone && active == 0 && cancelled == 0 && proposal == 0 {
        tx.execute(
            "INSERT INTO grant_card_tombstones (card_id, seen_at_ms) VALUES (?1, ?2)
             ON CONFLICT(card_id) DO NOTHING",
            params![card, now],
        )?;
    }
    Ok(())
}

pub(in crate::store) fn prune_migration_cards(
    tx: &Transaction<'_>,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM agent_policy_migration_withdrawals WHERE drop_after_ms < ?1",
        [now],
    )?;
    tx.execute(
        "DELETE FROM grant_card_tombstones WHERE seen_at_ms < ?1",
        [now.saturating_sub(TOMBSTONE_RETENTION_MS)],
    )?;
    Ok(())
}

pub(in crate::store) fn policy_edit_refusal(
    conn: &Connection,
) -> rusqlite::Result<Option<&'static str>> {
    use super::super::policy_token::{authorization_mode, AuthorizationMode};
    let frozen = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_policy_migration WHERE phase = 'frozen')",
        [],
        |r| r.get(0),
    )?;
    if frozen {
        return Ok(Some("policy_frozen"));
    }
    Ok((authorization_mode(conn)? == Some(AuthorizationMode::Grants)).then_some("grants_mode"))
}

/// A vault with approval cards signs no list and no policy, whether it was moved to cards
/// or began with them.
pub(in crate::store) fn refuse_in_grants_mode(conn: &Connection) -> Result<(), StoreOpError> {
    use super::super::policy_token::{authorization_mode, AuthorizationMode};
    if authorization_mode(conn).map_err(sql)? == Some(AuthorizationMode::Grants) {
        return Err(refusal("grants_mode"));
    }
    Ok(())
}

impl EncryptedStore {
    /// Refuse an operation of the signing ceremony before the person is asked to confirm
    /// it and before the vault asks another module about it. The operations check again
    /// in their own transactions.
    pub fn check_bot_signing_op(
        &self,
        op: &crate::admin_ops::AdminOpBody,
    ) -> Result<(), StoreOpError> {
        use crate::admin_ops::AdminOpBody as Op;
        if !matches!(
            op,
            Op::ManifestImport { .. }
                | Op::ManifestSign { .. }
                | Op::ManifestOneTapSet { enabled: true, .. }
                | Op::AgentPolicySign { .. }
                | Op::AgentPolicyDerive { .. }
                | Op::AgentPolicyMigrateDryRun(_)
                | Op::AgentPolicyMigrateStart(_)
        ) {
            return Ok(());
        }
        self.store.with_read(|conn| {
            // After a move, `start` has always answered `already_switched`. Keep that code.
            if matches!(op, Op::AgentPolicyMigrateStart(_))
                && active_batch(conn)?.is_some_and(|batch| batch.phase == "switched")
            {
                return Ok(Err(refusal("already_switched")));
            }
            Ok(refuse_in_grants_mode(conn))
        })?
    }
}

pub(in crate::store) fn require_policy_editable(conn: &Connection) -> Result<(), StoreOpError> {
    match policy_edit_refusal(conn).map_err(sql)? {
        Some(code) => Err(refusal(code)),
        None => Ok(()),
    }
}
