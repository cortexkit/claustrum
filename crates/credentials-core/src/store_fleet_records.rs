//! Durable state for the fleet guard. Evaluation, verification and report dispatch
//! belong to the caller. The store commits related changes together after checking
//! that the writer still owns its lease.

use std::cell::Cell;

use cortexkit_fleet_records::{result::State, Kind};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::{
    get_sql_optional_uint, get_sql_uint, sha256_hex_of_bytes, sql_i64, EncryptedStore, StoreOpError,
};

#[path = "store_fleet_flow_bindings.rs"]
pub(crate) mod flow_bindings;
#[path = "store_flow_install_status.rs"]
mod flow_install_status;
#[path = "store_fleet_record_grants.rs"]
mod grants;
#[path = "store_fleet_join.rs"]
pub(crate) mod join;
#[path = "store_fleet_record_keys.rs"]
mod keys;
#[path = "store_fleet_local_revokes.rs"]
mod local_revokes;
pub(super) use local_revokes::{more_grants, Intent};
#[path = "store_fleet_off_target.rs"]
mod off_target;
#[path = "store_fleet_recovered_grants.rs"]
mod recovered_grants;
#[path = "store_secret_catch_up.rs"]
mod secret_catch_up;
#[path = "store_secret_grant_states.rs"]
mod secret_grant_states;
#[path = "store_secret_head_stamps.rs"]
mod secret_head_stamps;
#[path = "store_secret_switch.rs"]
pub(crate) mod secret_switch;
#[path = "store_fleet_record_secrets.rs"]
pub(crate) mod secrets;
#[path = "store_fleet_record_suppression.rs"]
mod suppression;
pub use grants::{AcceptedGrant, GrantRow, RecordRemoval, StoredAction, StoredGroup};
pub use join::{
    JoinCardAttempt, JoinCounts, JoinEvent, JoinStep, JoinWithdrawal, MAX_JOIN_KEEP_AGE_MS,
    MIN_JOIN_CARD_PAUSE_MS,
};
pub(crate) use keys::{computer_was_removed, desktop_key, discard_for_recovery};
pub use keys::{
    DesktopKeyChange, DeviceObservation, DeviceSnapshot, LocalDeviceObservation, PeerKey,
    RemovedKey,
};
pub use local_revokes::{LocalRevokeSubmission, PendingLocalRevoke};
pub use off_target::InertSecretListing;
pub use secret_catch_up::SecretCatchUpStatus;
pub use secret_grant_states::{
    CopyKey, GrantStateReport, GrantStateReports, ReportedGrantState, GRANT_STATE_FRESH_MS,
    MAX_GRANT_STATE_RECORDS,
};
pub use secret_switch::{
    automatic::{AutomaticSwitchHold, AutomaticSwitchState},
    card::{SecretSwitchCardAttempt, SecretSwitchCardStatus},
    commit::SecretSwitchDataStep,
    LegacyTable, SecretSwitchRefusal, SecretSwitchRetireSet, SwitchInventoryEntry, SwitchOutcome,
    SwitchRole, VerifiedHead,
};

#[cfg(test)]
#[path = "store_fleet_record_tests.rs"]
mod tests;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RecordKey {
    pub id: String,
    pub digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordHeader {
    pub key: RecordKey,
    pub kind: Kind,
    pub fleet_id: String,
    pub deliver_until_ms: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecordAnswer {
    pub state: State,
    pub reason: Option<String>,
    pub superseded_by: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportedAnswer {
    /// Absent only for the report after dropping the current fleet.
    pub fleet_id: Option<String>,
    pub answer: RecordAnswer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordPhase {
    Held,
    Final,
    Accepted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeldRecord {
    pub header: RecordHeader,
    pub phase: RecordPhase,
    pub answer: RecordAnswer,
    pub last_reported: Option<ReportedAnswer>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeldContainer {
    pub hash: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HoldOutcome {
    Conflict,
    Replay(RecordAnswer),
    Held { container_hash: String },
}

pub struct FleetRecordTransaction<'tx, 'conn> {
    tx: &'tx Transaction<'conn>,
    store: &'tx EncryptedStore,
    audit_key: &'tx [u8; 32],
    rolled_back_changes: Cell<u64>,
    revoke_evidence_changed: Cell<bool>,
}

fn pause_fleet(tx: &Transaction<'_>, fleet_id: &str) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO fleet_paused_fleets (fleet_id, paused, last_through) \
         VALUES (?1, 1, NULL) \
         ON CONFLICT(fleet_id) DO UPDATE SET paused = 1",
        [fleet_id],
    )?;
    Ok(())
}

/// Apply the store-side effects of a current-fleet change in its caller's transaction.
pub(super) fn pause_adopted_fleet(
    tx: &Transaction<'_>,
    previous_fleet: &str,
    new_fleet: &str,
) -> rusqlite::Result<()> {
    let update = if super::read_schema_version(tx)? < super::GRANT_REVOCATION_SCHEMA_VERSION {
        // Before reviewed revocations were introduced, every intent was machine-only.
        "UPDATE fleet_local_revoke_intents SET state = 'refused'
         WHERE fleet_id = ?1 AND state IN ('unbuilt', 'unsent', 'accepted')"
    } else {
        "UPDATE fleet_local_revoke_intents AS i SET state = 'refused',
           refusal_cause = CASE WHEN kind = 'reviewed' THEN 'fleet_changed' ELSE refusal_cause END
         WHERE fleet_id = ?1 AND (
           (kind = 'local' AND state IN ('unbuilt', 'unsent', 'accepted'))
           OR (kind = 'reviewed' AND state = 'unsent'
             AND accepted_record_digest IS NULL AND refusal_cause IS NULL
             AND NOT EXISTS (SELECT 1 FROM fleet_secret_off_target_revokes p
               WHERE p.fleet_id = i.fleet_id AND p.record_id = i.record_id
                 AND p.record_digest = i.record_digest AND p.record = i.record)))"
    };
    tx.execute(update, [previous_fleet])?;
    pause_fleet(tx, new_fleet)
}

impl EncryptedStore {
    pub fn with_fleet_record_transaction<T>(
        &self,
        f: impl FnOnce(&FleetRecordTransaction<'_, '_>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreOpError> {
        self.with_fleet_record_transaction_at(
            || u64::try_from(super::now_ms()).unwrap_or_default(),
            |tx, _| f(tx),
        )
    }

    pub(crate) fn with_fleet_record_transaction_at<T>(
        &self,
        clock: impl FnOnce() -> u64,
        f: impl FnOnce(&FleetRecordTransaction<'_, '_>, u64) -> rusqlite::Result<T>,
    ) -> Result<T, StoreOpError> {
        self.fenced_write_with_change_count(
            |tx| {
                let before = tx.total_changes();
                let tx = FleetRecordTransaction::for_read(tx, self);
                let now = clock();
                let value = f(&tx, now)?;
                // SQLite counts even the writes rolled back by the inventory savepoint.
                let changed = tx.tx.total_changes() - before > tx.rolled_back_changes.get();
                if changed {
                    self.refresh_dirty_bot_grants(tx.tx, || now)?;
                }
                Ok(((value, tx.revoke_evidence_changed.get()), changed))
            },
            |(_, revoke_evidence_changed)| {
                if *revoke_evidence_changed {
                    self.grant_revoke_finalization_ready.notify_one();
                }
            },
        )
        .map(|(value, _)| value)
        .map_err(StoreOpError::from)
    }

    /// Run `f` in a transaction that is never committed: whatever it reads is one
    /// snapshot, and nothing it could write is kept.
    pub(crate) fn with_fleet_record_read<T>(
        &self,
        f: impl FnOnce(&FleetRecordTransaction<'_, '_>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                f(&FleetRecordTransaction::for_read(&read, self))
            })
            .map_err(Into::into)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fleet_last_caught_up(&self, fleet_id: &str) -> Result<Option<u64>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let last: Option<String> = conn
                    .query_row(
                        "SELECT last_through FROM fleet_paused_fleets WHERE fleet_id = ?1",
                        [fleet_id],
                        |row| row.get(0),
                    )
                    .optional()?
                    .flatten();
                last.map(|text| {
                    text.parse::<u64>()
                        .ok()
                        .filter(|value| value.to_string() == text)
                        .ok_or(rusqlite::Error::InvalidQuery)
                })
                .transpose()
            })
            .map_err(Into::into)
    }

    pub fn fleet_held_record(&self, key: &RecordKey) -> Result<Option<HeldRecord>, StoreOpError> {
        self.store
            .with_conn(|conn| held(conn, key))
            .map_err(Into::into)
    }

    /// Page committed containers in insertion order. The cursor survives a
    /// restart and never depends on which other records still occupy the page.
    pub fn fleet_held_container_page(
        &self,
        after: i64,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<(i64, Vec<u8>)>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let mut query = conn.prepare(
                    "SELECT c.delivery_order, c.container FROM fleet_record_containers c
                 JOIN fleet_held_records r USING (record_id, record_digest)
                 WHERE c.delivery_order > ?1
                   AND (r.deliver_until_ms IS NULL OR r.deliver_until_ms >= ?2)
                 ORDER BY c.delivery_order LIMIT ?3",
                )?;
                let rows = query.query_map(params![after, sql_i64(now_ms)?, limit], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?;
                rows.collect()
            })
            .map_err(Into::into)
    }
}

const HELD_SELECT: &str = "SELECT record_id, record_digest, kind, fleet_id, deliver_until_ms, \
                           phase, answer, reported_answer, reported_fleet_id FROM fleet_held_records";

fn encode<T: Serialize>(value: &T) -> rusqlite::Result<String> {
    serde_json::to_string(value)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

fn decode<T: DeserializeOwned>(row: &Row<'_>, column: usize) -> rusqlite::Result<T> {
    serde_json::from_str(row.get_ref(column)?.as_str()?).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })
}

fn read_held(row: &Row<'_>) -> rusqlite::Result<HeldRecord> {
    let phase = match row.get_ref(5)?.as_str()? {
        "held" => RecordPhase::Held,
        "final" => RecordPhase::Final,
        "accepted" => RecordPhase::Accepted,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    let last_reported = if row.get_ref(7)? == rusqlite::types::ValueRef::Null {
        None
    } else {
        Some(ReportedAnswer {
            fleet_id: row.get(8)?,
            answer: decode(row, 7)?,
        })
    };
    Ok(HeldRecord {
        header: RecordHeader {
            key: RecordKey {
                id: row.get(0)?,
                digest: row.get(1)?,
            },
            kind: decode(row, 2)?,
            fleet_id: row.get(3)?,
            deliver_until_ms: get_sql_optional_uint(row, 4)?,
        },
        phase,
        answer: decode(row, 6)?,
        last_reported,
    })
}

pub(super) fn held(conn: &Connection, key: &RecordKey) -> rusqlite::Result<Option<HeldRecord>> {
    conn.query_row(
        &format!("{HELD_SELECT} WHERE record_id = ?1 AND record_digest = ?2"),
        params![key.id, key.digest],
        read_held,
    )
    .optional()
}

pub(super) fn records_for_id(conn: &Connection, id: &str) -> rusqlite::Result<Vec<HeldRecord>> {
    let mut query = conn.prepare(&format!(
        "{HELD_SELECT} WHERE record_id = ?1 ORDER BY record_digest"
    ))?;
    let rows = query.query_map([id], read_held)?;
    rows.collect()
}

fn answer_json(answer: &RecordAnswer) -> rusqlite::Result<String> {
    // A bad signature belongs to a container's reply, never to the held record.
    if answer.reason.as_deref() == Some("signature_invalid") {
        return Err(rusqlite::Error::InvalidQuery);
    }
    encode(answer)
}

impl FleetRecordTransaction<'_, '_> {
    /// Reads share the caller's snapshot and do not need to verify the writer's lease.
    pub(crate) fn for_read<'tx, 'conn>(
        tx: &'tx Transaction<'conn>,
        store: &'tx EncryptedStore,
    ) -> FleetRecordTransaction<'tx, 'conn> {
        FleetRecordTransaction {
            tx,
            store,
            audit_key: &store.audit_key,
            rolled_back_changes: Cell::new(0),
            revoke_evidence_changed: Cell::new(false),
        }
    }

    pub(crate) fn frozen_migration_id(&self) -> rusqlite::Result<Option<String>> {
        self.tx.query_row(
            "SELECT grant_id FROM agent_policy_migration WHERE singleton = 1 AND phase = 'frozen'",
            [],
            |row| row.get(0),
        ).optional()
    }

    pub(crate) fn proposal_record_superseded(&self, key: &RecordKey) -> rusqlite::Result<bool> {
        super::bot_grant_proposals::proposal_record_superseded(self.tx, &key.id)
    }

    pub(crate) fn refuse_proposal_record(&self, key: &RecordKey, now: u64) -> rusqlite::Result<()> {
        super::bot_grant_proposals::settle_proposal_record(self.tx, key, false, sql_i64(now)?)
    }

    pub(crate) fn check_migration_batch(
        &self,
        key: &RecordKey,
        raw: &[u8],
        payload: &cingulate_grant::GrantPayload,
        machine: &str,
        vocabulary: &crate::agent_policy::github_vocabulary::CarriedGithubVocabulary,
    ) -> rusqlite::Result<Option<&'static str>> {
        super::agent_policy_migration::check_migration_batch(
            self.tx, key, raw, payload, machine, vocabulary,
        )
    }

    pub(crate) fn record_migration_refusal(
        &self,
        key: &RecordKey,
        reason: &str,
        now: u64,
        redelivered: bool,
    ) -> rusqlite::Result<()> {
        // An unchanged result on a background recheck must not wake that recheck again.
        self.tx.execute(
            "INSERT INTO agent_policy_migration_refusals
                (grant_id, record_digest, code, reason, refused_at_ms)
             VALUES (?1, ?2, 'migration_held', ?3, ?4)
             ON CONFLICT(grant_id, record_digest) DO UPDATE
                SET reason = excluded.reason, refused_at_ms = excluded.refused_at_ms
             WHERE reason <> excluded.reason OR (?5 AND refused_at_ms <> excluded.refused_at_ms)",
            params![key.id, key.digest, reason, sql_i64(now)?, redelivered],
        )?;
        Ok(())
    }

    pub(crate) fn try_migration_inventory(
        &self,
        accept_and_check: impl FnOnce() -> rusqlite::Result<bool>,
    ) -> rusqlite::Result<bool> {
        let before = self.tx.total_changes();
        self.tx.execute_batch("SAVEPOINT migration_inventory")?;
        let matches = accept_and_check()?;
        if !matches {
            self.tx.execute_batch("ROLLBACK TO migration_inventory")?;
            self.rolled_back_changes
                .set(self.rolled_back_changes.get() + (self.tx.total_changes() - before));
        }
        self.tx.execute_batch("RELEASE migration_inventory")?;
        Ok(matches)
    }

    pub(crate) fn switch_migration_batch(&self, grant: &AcceptedGrant) -> rusqlite::Result<()> {
        super::agent_policy_migration::switch_migration_batch(
            self.tx,
            self.audit_key,
            &grant.key.id,
            grant.rows.len(),
            sql_i64(grant.accepted_at_ms)?,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_execute(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> rusqlite::Result<usize> {
        self.tx.execute(sql, params)
    }

    #[cfg(test)]
    pub(crate) fn test_query<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        read: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> rusqlite::Result<T> {
        self.tx.query_row(sql, params, read)
    }

    #[cfg(test)]
    pub(crate) fn test_query_rows<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        read: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> rusqlite::Result<Vec<T>> {
        let mut stmt = self.tx.prepare(sql)?;
        let rows = stmt.query_map(params, read)?;
        rows.collect()
    }

    #[cfg(test)]
    pub(crate) fn test_preparation_active(&self, id: &str) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT active FROM secret_prepared_records WHERE record_id = ?1",
            [id],
            |row| row.get(0),
        )
    }

    pub(crate) fn current_fleet(&self) -> rusqlite::Result<String> {
        Ok(self
            .tx
            .query_row(
                "SELECT value FROM settings WHERE name = ?1",
                [super::fleet_store::CURRENT_FLEET_SETTING],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_default())
    }

    pub(crate) fn grants_mode(&self) -> rusqlite::Result<bool> {
        use super::policy_token::{authorization_mode, AuthorizationMode};
        Ok(
            authorization_mode(self.tx)?.ok_or(rusqlite::Error::InvalidQuery)?
                == AuthorizationMode::Grants,
        )
    }

    pub(crate) fn fleet_is_paused(&self, fleet: &str) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM fleet_paused_fleets WHERE fleet_id = ?1 AND paused = 1)",
            [fleet],
            |row| row.get(0),
        )
    }

    pub(crate) fn local_removals(&self, fleet: &str) -> rusqlite::Result<Vec<(String, String)>> {
        let mut stmt = self.tx.prepare(
            "SELECT r.grant_id, r.row_key FROM fleet_local_removals r
             JOIN fleet_accepted_grants g USING (grant_id) WHERE g.fleet_id = ?1",
        )?;
        let rows = stmt.query_map([fleet], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect()
    }

    /// Single actions taken out of accepted rows here, as grant id, row key and action id.
    pub(crate) fn local_action_removals(
        &self,
        fleet: &str,
    ) -> rusqlite::Result<Vec<(String, String, String)>> {
        // A command-line tool may write to a store that the daemon hasn't migrated yet.
        if super::read_schema_version(self.tx)? < super::FLEET_ACTION_REMOVALS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut stmt = self.tx.prepare(
            "SELECT r.grant_id, r.row_key, r.action_id FROM fleet_local_action_removals r
             JOIN fleet_accepted_grants g USING (grant_id) WHERE g.fleet_id = ?1",
        )?;
        let rows = stmt.query_map([fleet], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        rows.collect()
    }

    pub(super) fn connection(&self) -> &rusqlite::Connection {
        self.tx
    }

    pub(super) fn transaction(&self) -> &Transaction<'_> {
        self.tx
    }

    pub(crate) fn active_app_agent(
        &self,
        app_id: &str,
    ) -> rusqlite::Result<Option<Option<String>>> {
        let mut stmt = self.tx.prepare(
            "SELECT github_app_agent FROM credentials WHERE state = 'active' AND github_app_id = ?1",
        )?;
        let mut rows = stmt.query([app_id])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let agent = row.get(0)?;
        Ok(rows.next()?.is_none().then_some(agent))
    }

    /// Ask before reading signing keys or checking a signature. A different digest
    /// conflicts; the reserved digest can replay its stored answer without verification.
    pub fn reserved_digest(&self, id: &str) -> rusqlite::Result<Option<String>> {
        self.tx
            .query_row(
                "SELECT record_digest FROM fleet_accepted_grants WHERE grant_id = ?1 \
             UNION ALL SELECT record_digest FROM fleet_record_removals WHERE revoke_id = ?1",
                [id],
                |row| row.get(0),
            )
            .optional()
    }

    pub fn held(&self, key: &RecordKey) -> rusqlite::Result<Option<HeldRecord>> {
        held(self.tx, key)
    }

    pub fn held_records(&self) -> rusqlite::Result<Vec<HeldRecord>> {
        let mut stmt = self
            .tx
            .prepare(&format!("{HELD_SELECT} ORDER BY record_id, record_digest"))?;
        let rows = stmt.query_map([], read_held)?;
        rows.collect()
    }

    pub(crate) fn held_in_delivery_order(&self) -> rusqlite::Result<Vec<HeldRecord>> {
        // The first retained container already records receipt order durably,
        // including deliveries with the same clock reading.
        let mut stmt = self.tx.prepare(&format!(
            "{HELD_SELECT} WHERE phase = 'held' ORDER BY (\
                SELECT MIN(c.delivery_order) FROM fleet_record_containers c \
                WHERE c.record_id = fleet_held_records.record_id \
                  AND c.record_digest = fleet_held_records.record_digest\
             )"
        ))?;
        let rows = stmt.query_map([], read_held)?;
        rows.collect()
    }

    /// Hold a delivery after checking its record shape and scope, without overwriting
    /// an earlier container or answer. Signature verification can follow the hold.
    pub fn hold(
        &self,
        header: &RecordHeader,
        container: &[u8],
        first_answer: &RecordAnswer,
    ) -> rusqlite::Result<HoldOutcome> {
        let key = &header.key;
        if self
            .reserved_digest(&key.id)?
            .is_some_and(|digest| digest != key.digest)
        {
            return Ok(HoldOutcome::Conflict);
        }
        if let Some(record) = self.held(key)? {
            if record.phase != RecordPhase::Held {
                return Ok(HoldOutcome::Replay(record.answer));
            }
        } else {
            self.tx.execute(
                "INSERT INTO fleet_held_records (record_id, record_digest, kind, fleet_id, \
                                                deliver_until_ms, phase, answer) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'held', ?6)",
                params![
                    key.id,
                    key.digest,
                    encode(&header.kind)?,
                    header.fleet_id,
                    header.deliver_until_ms.map(sql_i64).transpose()?,
                    answer_json(first_answer)?
                ],
            )?;
        }
        let hash = sha256_hex_of_bytes(container);
        self.tx.execute(
            "INSERT INTO fleet_record_containers (record_id, record_digest, container_hash, container) \
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT (record_id, record_digest, container_hash) DO NOTHING",
            params![key.id, key.digest, hash, container],
        )?;
        Ok(HoldOutcome::Held {
            container_hash: hash,
        })
    }

    pub fn containers(&self, key: &RecordKey) -> rusqlite::Result<Vec<HeldContainer>> {
        let mut stmt = self.tx.prepare(
            "SELECT container_hash, container FROM fleet_record_containers \
             WHERE record_id = ?1 AND record_digest = ?2 ORDER BY delivery_order",
        )?;
        let rows = stmt.query_map(params![key.id, key.digest], |row| {
            Ok(HeldContainer {
                hash: row.get(0)?,
                bytes: row.get(1)?,
            })
        })?;
        rows.collect()
    }

    pub(crate) fn has_container(&self, key: &RecordKey, bytes: &[u8]) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM fleet_record_containers
             WHERE record_id = ?1 AND record_digest = ?2 AND container_hash = ?3)",
            params![key.id, key.digest, sha256_hex_of_bytes(bytes)],
            |row| row.get(0),
        )
    }

    /// Delete only the failed signature's container. If none remain, the record
    /// and its report authorization disappear together, without a new report.
    pub fn drop_invalid_signature(&self, key: &RecordKey, hash: &str) -> rusqlite::Result<()> {
        self.tx.execute(
            "DELETE FROM fleet_record_containers WHERE record_id = ?1 AND record_digest = ?2 \
             AND container_hash = ?3 AND EXISTS (SELECT 1 FROM fleet_held_records \
               WHERE record_id = ?1 AND record_digest = ?2 AND phase = 'held')",
            params![key.id, key.digest, hash],
        )?;
        self.tx.execute(
            "DELETE FROM fleet_held_records WHERE record_id = ?1 AND record_digest = ?2 AND phase = 'held' \
             AND NOT EXISTS (SELECT 1 FROM fleet_record_containers WHERE record_id = ?1 AND record_digest = ?2)",
            params![key.id, key.digest],
        )?;
        Ok(())
    }

    pub fn update_answer(&self, key: &RecordKey, answer: &RecordAnswer) -> rusqlite::Result<bool> {
        Ok(self.tx.execute(
            "UPDATE fleet_held_records SET answer = ?3 WHERE record_id = ?1 AND record_digest = ?2 \
             AND phase != 'final' AND answer != ?3",
            params![key.id, key.digest, answer_json(answer)?],
        )? != 0)
    }

    /// Record the answer at dispatch, not at completion. The caller checks
    /// report eligibility and holds its report lock across the commit and dispatch.
    pub fn note_reported(
        &self,
        key: &RecordKey,
        report: &ReportedAnswer,
    ) -> rusqlite::Result<bool> {
        self.note_projected_report(key, &report.answer, report)
    }

    pub(crate) fn note_projected_report(
        &self,
        key: &RecordKey,
        current: &RecordAnswer,
        report: &ReportedAnswer,
    ) -> rusqlite::Result<bool> {
        Ok(self.tx.execute(
            "UPDATE fleet_held_records SET reported_answer = ?3, reported_fleet_id = ?4 \
             WHERE record_id = ?1 AND record_digest = ?2 AND answer = ?5 AND (fleet_id = ?4 OR ?4 IS NULL)",
            params![key.id, key.digest, answer_json(&report.answer)?, report.fleet_id, answer_json(current)?],
        )? != 0)
    }

    /// Freeze a final refusal and keep only the container selected by evaluation.
    pub fn finalize(
        &self,
        key: &RecordKey,
        hash: &str,
        answer: &RecordAnswer,
    ) -> rusqlite::Result<bool> {
        self.settle(key, hash, "final", answer)
    }

    fn settle(
        &self,
        key: &RecordKey,
        hash: &str,
        phase: &str,
        answer: &RecordAnswer,
    ) -> rusqlite::Result<bool> {
        let changed = self.tx.execute(
            "UPDATE fleet_held_records SET answer = ?4, phase = ?5 \
             WHERE record_id = ?1 AND record_digest = ?2 AND phase = 'held' AND EXISTS ( \
                 SELECT 1 FROM fleet_record_containers \
                 WHERE record_id = ?1 AND record_digest = ?2 AND container_hash = ?3)",
            params![key.id, key.digest, hash, answer_json(answer)?, phase],
        )?;
        if changed != 0 {
            self.tx.execute(
                "DELETE FROM fleet_record_containers WHERE record_id = ?1 AND record_digest = ?2 AND container_hash != ?3",
                params![key.id, key.digest, hash],
            )?;
        }
        Ok(changed != 0)
    }

    fn discard_other_digests(&self, key: &RecordKey) -> rusqlite::Result<()> {
        self.tx.execute(
            "DELETE FROM fleet_held_records WHERE record_id = ?1 AND record_digest != ?2",
            params![key.id, key.digest],
        )?;
        Ok(())
    }
}
