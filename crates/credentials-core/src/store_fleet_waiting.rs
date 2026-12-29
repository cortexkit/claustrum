use cortexkit_fleet_records::Signer;
use rusqlite::{params, OptionalExtension};

use super::{FleetRecordTransaction, RecordKey};
use crate::store::{fleet_guard_state::StandingHold, sql_i64};

const MAX_WAITING_PER_RECORD: i64 = 16;
const MAX_WAITING_PER_SIGNER: i64 = 256;
const MAX_WAITING_CONTAINERS: i64 = 1_024;
const MAX_WAITING_BYTES: i64 = 8 * 1024 * 1024;
const UNKNOWN_SIGNER_MAX_AGE_MS: u64 = 90 * 24 * 60 * 60 * 1_000;

fn signer_id(signer: &Signer) -> Option<String> {
    match signer {
        Signer::Device { fingerprint } => Some(format!("device:{fingerprint}")),
        Signer::Computer { box_id } => Some(format!("computer:{box_id}")),
        _ => None,
    }
}

impl FleetRecordTransaction<'_, '_> {
    pub(crate) fn waiting_usage(&self) -> rusqlite::Result<(i64, i64)> {
        self.tx.query_row(
            "SELECT count(*), coalesce(sum(bytes), 0) FROM fleet_waiting_containers",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    }

    /// False means the incoming container must not be acknowledged or committed. Older
    /// containers are grandfathered when first rechecked, even if they exceed a bound.
    pub(crate) fn track_waiting_container(
        &self,
        key: &RecordKey,
        hash: &str,
        signer: &Signer,
        bytes: usize,
        received_at: u64,
        incoming: bool,
    ) -> rusqlite::Result<bool> {
        let Some(signer) = signer_id(signer) else {
            return Err(rusqlite::Error::InvalidQuery);
        };
        let already_tracked = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM fleet_waiting_containers WHERE container_hash = ?1)
                 OR EXISTS(SELECT 1 FROM fleet_record_containers WHERE record_id = ?2
                      AND record_digest = ?3 AND container_hash = ?1 AND key_checked = 1)",
            params![hash, key.id, key.digest],
            |row| row.get::<_, bool>(0),
        )?;
        if already_tracked {
            return Ok(true);
        }
        let bytes = i64::try_from(bytes).map_err(|_| rusqlite::Error::InvalidQuery)?;
        if incoming {
            let (total, size, record, signer): (i64, i64, i64, i64) = self.tx.query_row(
                "SELECT count(*), coalesce(sum(bytes), 0),
                        (SELECT count(*) FROM fleet_waiting_containers WHERE record_id = ?1 AND record_digest = ?2),
                        (SELECT count(*) FROM fleet_waiting_containers WHERE signer = ?3)
                 FROM fleet_waiting_containers",
                params![key.id, key.digest, signer],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
            if total >= MAX_WAITING_CONTAINERS
                || size.saturating_add(bytes) > MAX_WAITING_BYTES
                || record >= MAX_WAITING_PER_RECORD
                || signer >= MAX_WAITING_PER_SIGNER
            {
                return Ok(false);
            }
        }
        self.tx.execute(
            "INSERT INTO fleet_waiting_containers (container_hash, record_id, record_digest, signer, bytes, received_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![hash, key.id, key.digest, signer, bytes, sql_i64(received_at)?],
        )?;
        Ok(true)
    }

    pub(crate) fn note_container_key_checked(
        &self,
        key: &RecordKey,
        hash: &str,
    ) -> rusqlite::Result<()> {
        self.tx.execute(
            "UPDATE fleet_record_containers SET key_checked = 1 WHERE record_id = ?1
             AND record_digest = ?2 AND container_hash = ?3 AND key_checked = 0",
            params![key.id, key.digest, hash],
        )?;
        self.tx.execute(
            "DELETE FROM fleet_waiting_containers WHERE container_hash = ?1",
            [hash],
        )?;
        Ok(())
    }

    pub(crate) fn waiting_container_expired(&self, hash: &str, now: u64) -> rusqlite::Result<bool> {
        let Some(cutoff) = now.checked_sub(UNKNOWN_SIGNER_MAX_AGE_MS) else {
            return Ok(false);
        };
        let arrived: Option<i64> = self
            .tx
            .query_row(
                "SELECT received_at_ms FROM fleet_waiting_containers WHERE container_hash = ?1",
                [hash],
                |row| row.get(0),
            )
            .optional()?;
        Ok(
            arrived.is_some_and(|at| u64::try_from(at).is_ok_and(|at| at <= cutoff))
                && StandingHold::read(self.tx)?.is_none(),
        )
    }
}
