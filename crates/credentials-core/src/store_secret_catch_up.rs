use rusqlite::params;
use serde_json::{json, Value};

use super::{
    left_out::KeptBackNotice, sql_i64, EncryptedStore, FleetRecordTransaction, StoreOpError,
};
use crate::store::fleet_guard_state::{invalidate_for_guard_pause, retire_question, PauseCause};
use crate::sync_seal::SecretsMode;

/// Shared state for the switch command, its reruns, and the Secrets page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretCatchUpStatus {
    /// The vault has not committed the switch.
    Forwarded,
    /// No receipt for the current fleet has qualified since the switch committed.
    Pending,
    /// A qualifying receipt has arrived since the switch committed. Individual records
    /// still have to pass the guard.
    Complete,
}

impl SecretCatchUpStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Forwarded => "forwarded",
            Self::Pending => "pending",
            Self::Complete => "complete",
        }
    }
}

impl EncryptedStore {
    /// This vault's secret permission mode: `Forwarded` until its switch commits, then
    /// `Fleet` for good.
    pub fn secrets_mode(&self) -> Result<SecretsMode, StoreOpError> {
        Ok(match self.secret_catch_up_status()? {
            SecretCatchUpStatus::Forwarded => SecretsMode::Forwarded,
            SecretCatchUpStatus::Pending | SecretCatchUpStatus::Complete => SecretsMode::Fleet,
        })
    }

    /// The `admin.secret_switch_status` reply: this vault's mode and catch-up state, the
    /// re-approval card of its committed switch, and each paired vault's mode as its last
    /// verified key entry states it in sync status. Reads only this vault's store.
    pub(crate) fn secret_switch_status_admin(&self) -> Result<Value, StoreOpError> {
        let catch_up = self.secret_catch_up_status()?;
        let card = self
            .secret_switch_card_status()
            .map_err(|_| StoreOpError::Store("secret switch card unreadable".into()))?;
        let peers: Vec<Value> = self
            .sync_status()?
            .peer_secrets_modes()
            .into_iter()
            .map(|(fingerprint, mode)| {
                json!({
                    "member_id": format!("{}{fingerprint}", crate::federation::MEMBER_ID_PREFIX),
                    "mode": mode.map_or("unknown", SecretsMode::as_str),
                })
            })
            .collect();
        let mode = match catch_up {
            SecretCatchUpStatus::Forwarded => SecretsMode::Forwarded,
            SecretCatchUpStatus::Pending | SecretCatchUpStatus::Complete => SecretsMode::Fleet,
        };
        Ok(json!({
            "mode": mode.as_str(),
            "catch_up": catch_up.as_str(),
            "card": card.map(|card| json!({
                "run_id": card.run_id,
                "state": card.state,
                "card_id": card.card_id,
                "deadline_ms": card.deadline_ms,
                "batch": card.batch,
            })),
            "peers": peers,
        }))
    }

    /// Read the catch-up state for the switch command, including after a restart.
    pub fn secret_catch_up_status(&self) -> Result<SecretCatchUpStatus, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                FleetRecordTransaction::for_read(&read, self).secret_catch_up_status()
            })
            .map_err(Into::into)
    }

    /// Simulate a matching watch book and an answer to the current catch-up question.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fleet_records_caught_up(
        &self,
        fleet_id: &str,
        through: u64,
    ) -> Result<(), StoreOpError> {
        self.test_answer_fleet_catch_up(fleet_id, through)
            .map(|_| ())
    }
}

/// A historical receipt alone does not qualify the current fleet for the switch.
pub(super) fn caught_up_in(
    vault: &EncryptedStore,
    tx: &rusqlite::Transaction<'_>,
    fleet: &str,
) -> rusqlite::Result<bool> {
    vault.shared_fleet_allowed_in(tx, fleet)
}

impl FleetRecordTransaction<'_, '_> {
    pub(in crate::store) fn record_caught_up_history(
        &self,
        fleet: &str,
        through: u64,
    ) -> rusqlite::Result<i64> {
        // SQLite INTEGER is signed; decimal text preserves the full unsigned revision.
        self.tx.execute(
            "INSERT INTO fleet_records_caught_up_receipts
             (fleet_id, through_revision, received_at_ms) VALUES (?1, ?2, ?3)",
            params![fleet, through.to_string(), crate::store::now_ms()],
        )?;
        Ok(self.tx.last_insert_rowid())
    }

    /// End the pause of the notice's fleet and, after a secrets switch, the wait for its records.
    /// Returns whether the second happened.
    pub(in crate::store) fn count_caught_up(
        &self,
        notice: &KeptBackNotice,
        membership: Option<&str>,
    ) -> rusqlite::Result<bool> {
        if self.tx.execute(
            "INSERT INTO fleet_paused_fleets (fleet_id, paused, last_through, membership, mark_number)
             SELECT ?1, 0, ?2, ?3, mark_number FROM fleet_guard_state WHERE singleton = 1
             ON CONFLICT(fleet_id) DO UPDATE SET paused = 0, last_through = excluded.last_through,
               membership = excluded.membership, mark_number = excluded.mark_number, invalidation_cause = NULL",
            params![notice.fleet_id, notice.through, membership],
        )? != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        retire_question(self.tx)?;
        Ok(self.permission_mode_is_fleet()?
            && self.tx.execute(
                "UPDATE secret_switch_runs SET caught_up_receipt_id = ?1
                 WHERE committed_at_ms IS NOT NULL AND caught_up_receipt_id IS NULL
                   AND catch_up_after_receipt_id < ?1",
                [notice.receipt_id],
            )? > 0)
    }

    /// Call inside the switch commit, after setting the mode to `fleet`. This marks
    /// the specified run committed and captures the receipt watermark in the same
    /// transaction, so neither an older receipt nor a reused timestamp qualifies.
    /// A rerun of an already committed switch reads the status instead of calling this.
    pub fn commit_secret_catch_up(&self, run_id: &str, now_ms: u64) -> rusqlite::Result<()> {
        if !self.permission_mode_is_fleet()?
            || self.tx.execute(
                "UPDATE secret_switch_runs SET committed_at_ms = ?2,
                     catch_up_after_receipt_id =
                         (SELECT COALESCE(MAX(receipt_id), 0) FROM fleet_records_caught_up_receipts)
                 WHERE run_id = ?1 AND committed_at_ms IS NULL",
                params![run_id, sql_i64(now_ms)?],
            )? != 1
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let fleet = self.current_fleet()?;
        if fleet.is_empty() {
            retire_question(self.tx)
        } else {
            invalidate_for_guard_pause(self.tx, &fleet, PauseCause::SecretSwitch)
        }
    }

    /// Without a current fleet there is nothing to receive, and the switch refuses with
    /// its own `no_current_fleet`.
    pub(crate) fn caught_up_in_current_fleet(&self) -> rusqlite::Result<bool> {
        let fleet = self.current_fleet()?;
        if fleet.is_empty() {
            return Ok(true);
        }
        caught_up_in(self.vault(), self.tx, &fleet)
    }

    pub(crate) fn secret_catch_up_status(&self) -> rusqlite::Result<SecretCatchUpStatus> {
        if !self.permission_mode_is_fleet()? {
            return Ok(SecretCatchUpStatus::Forwarded);
        }
        let complete: bool = self.tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM secret_switch_runs
                 WHERE committed_at_ms IS NOT NULL AND caught_up_receipt_id IS NOT NULL)",
            [],
            |row| row.get(0),
        )?;
        Ok(if complete {
            SecretCatchUpStatus::Complete
        } else {
            SecretCatchUpStatus::Pending
        })
    }
}
