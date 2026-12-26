//! When a signed grant first arrived at this vault.
//!
//! A grant names the time until which it may be delivered. Whether it came in time is judged by
//! its first arrival, because the vault can need long to check it: the key book may be missing,
//! or only a newer version knows the action. The time is this vault's own; no sender names it.
//!
//! A row goes when its record is judged for good or its container is deleted (both triggers of
//! `fleet_record_arrivals.sql`). A grant that came before this computer had an id has a row and
//! no container. That row goes at the next delivery of the same bytes, or 30 days after the
//! delivery window.

use cortexkit_fleet_records::Grant;
use rusqlite::{params, Connection, OptionalExtension, Transaction};

use super::{
    get_sql_uint, grants::TIMED_START_GRACE_MS, sql_i64, FleetRecordTransaction, RecordKey,
};
use crate::store::{read_schema_version, FLEET_RECORD_ARRIVALS_SCHEMA_VERSION};

fn schema_present(conn: &Connection) -> rusqlite::Result<bool> {
    Ok(read_schema_version(conn)? >= FLEET_RECORD_ARRIVALS_SCHEMA_VERSION)
}

/// Forget every arrival. A recovery deletes the records that waited to be checked, and a grant
/// that this vault hadn't accepted before must arrive in time again.
pub(super) fn discard_for_recovery(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    if schema_present(tx)? {
        tx.execute("DELETE FROM fleet_record_arrivals", [])?;
    }
    Ok(())
}

impl FleetRecordTransaction<'_, '_> {
    /// When these bytes first arrived, if the vault wrote it down.
    pub(crate) fn record_arrival(&self, container_hash: &str) -> rusqlite::Result<Option<u64>> {
        if !schema_present(self.tx)? {
            return Ok(None);
        }
        self.tx
            .query_row(
                "SELECT arrived_at_ms FROM fleet_record_arrivals WHERE container_hash = ?1",
                [container_hash],
                |row| get_sql_uint(row, 0),
            )
            .optional()
    }

    /// The first arrival of a grant's container: the one written down, or else `seen_at`, which
    /// is written down now.
    ///
    /// Nothing can arrive before it was signed. A time more than [`TIMED_START_GRACE_MS`] before
    /// that shows that the clock was behind, and by such a clock a late grant could look timely.
    /// It isn't kept, and a later look, when the clock is right again, sets the time. That is
    /// also how a grant that an older vault held gets one.
    pub(crate) fn note_record_arrival(
        &self,
        container_hash: &str,
        grant: &Grant,
        seen_at: u64,
    ) -> rusqlite::Result<u64> {
        if let Some(arrived) = self.record_arrival(container_hash)? {
            return Ok(arrived);
        }
        let clock_behind =
            grant.issued_at_ms > seen_at.saturating_add(TIMED_START_GRACE_MS.unsigned_abs());
        if !clock_behind && schema_present(self.tx)? {
            self.tx.execute(
                "INSERT INTO fleet_record_arrivals (container_hash, deliver_until_ms, arrived_at_ms)
                 VALUES (?1, ?2, ?3)",
                params![
                    container_hash,
                    sql_i64(grant.deliver_until_ms)?,
                    sql_i64(seen_at)?
                ],
            )?;
        }
        Ok(seen_at)
    }

    /// Forget the arrival of a delivery that the vault has judged without holding it.
    pub(crate) fn forget_unheld_arrival(
        &self,
        key: &RecordKey,
        container_hash: &str,
    ) -> rusqlite::Result<()> {
        if self.record_arrival(container_hash)?.is_some() {
            self.tx.execute(
                "DELETE FROM fleet_record_arrivals WHERE container_hash = ?3
                   AND NOT EXISTS (SELECT 1 FROM fleet_record_containers
                                    WHERE record_id = ?1 AND record_digest = ?2 AND container_hash = ?3)",
                params![key.id, key.digest, container_hash],
            )?;
        }
        Ok(())
    }
}
