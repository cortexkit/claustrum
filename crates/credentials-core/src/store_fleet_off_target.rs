use cortexkit_fleet_records::{fingerprint, Cancel, Computers, Record, Revoke};
use rusqlite::params;

use super::{
    sql_i64, EncryptedStore, FleetRecordTransaction, HeldContainer, RecordHeader, RecordKey,
    SecretCatchUpStatus,
};
use crate::{fleet_record_guard::InertSecretCopy, StoreOpError};

/// Catch-up state and inert copies from the same Secrets-page read snapshot.
pub struct InertSecretListing {
    pub catch_up: SecretCatchUpStatus,
    pub copies: Vec<InertSecretCopy>,
}

pub(crate) struct StoredCopy {
    pub target_computer_id: String,
    pub key: RecordKey,
    pub record: Vec<u8>,
    pub payload: Vec<u8>,
}

impl EncryptedStore {
    /// Metadata for the Secrets page's inert-copy listing. A vault keeps verified copies
    /// before the switch but lists them only for the current fleet and only after the first
    /// qualifying `fleet.records_caught_up` receipt following the switch commit.
    /// This read does not consult the live-grant inventory or emit any wire fields.
    pub fn fleet_secret_inert_listing(&self) -> Result<InertSecretListing, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                let tx = FleetRecordTransaction::for_read(&read, self);
                let fleet = tx.current_fleet()?;
                let catch_up = tx.secret_catch_up_status()?;
                let copies = if fleet.is_empty() || catch_up != SecretCatchUpStatus::Complete {
                    Vec::new()
                } else {
                    crate::fleet_record_guard::list_inert_secret_copies(&tx, &fleet)?
                };
                Ok(InertSecretListing { catch_up, copies })
            })
            .map_err(Into::into)
    }
}

impl FleetRecordTransaction<'_, '_> {
    pub(crate) fn hold_off_target_container(
        &self,
        fleet: &str,
        hash: &str,
        bytes: &[u8],
    ) -> rusqlite::Result<()> {
        self.tx.execute(
            "INSERT INTO fleet_secret_off_target_containers (fleet_id, container_hash, container)
             VALUES (?1, ?2, ?3) ON CONFLICT (fleet_id, container_hash) DO NOTHING",
            params![fleet, hash, bytes],
        )?;
        Ok(())
    }

    pub(crate) fn drop_off_target_container(
        &self,
        fleet: &str,
        hash: &str,
    ) -> rusqlite::Result<()> {
        self.tx.execute(
            "DELETE FROM fleet_secret_off_target_containers WHERE fleet_id = ?1 AND container_hash = ?2",
            params![fleet, hash],
        )?;
        Ok(())
    }

    pub(crate) fn has_off_target_containers(&self, fleet: &str) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM fleet_secret_off_target_containers WHERE fleet_id = ?1)",
            [fleet],
            |r| r.get(0),
        )
    }

    pub(crate) fn off_target_containers(
        &self,
        fleet: &str,
    ) -> rusqlite::Result<Vec<HeldContainer>> {
        let mut stmt = self.tx.prepare(
            "SELECT container_hash, container FROM fleet_secret_off_target_containers WHERE fleet_id = ?1",
        )?;
        let rows = stmt.query_map([fleet], |r| {
            Ok(HeldContainer {
                hash: r.get(0)?,
                bytes: r.get(1)?,
            })
        })?;
        rows.collect()
    }

    pub(crate) fn keep_inert_copy(
        &self,
        header: &RecordHeader,
        target: &str,
        record: &[u8],
        payload: &[u8],
    ) -> rusqlite::Result<()> {
        self.tx.execute(
            "INSERT INTO fleet_secret_inert_copies
                 (fleet_id, target_computer_id, record_id, record_digest, record, payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (fleet_id, target_computer_id, record_id, record_digest) DO NOTHING",
            params![
                header.fleet_id,
                target,
                header.key.id,
                header.key.digest,
                record,
                payload
            ],
        )?;
        Ok(())
    }

    pub(crate) fn keep_off_target_revoke(
        &self,
        header: &RecordHeader,
        record: &[u8],
        now: u64,
    ) -> rusqlite::Result<()> {
        let RecordHeader { fleet_id, key, .. } = header;
        let inserted = self.tx.execute(
            "INSERT INTO fleet_secret_off_target_revokes (fleet_id, record_id, record_digest, record)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT (fleet_id, record_id, record_digest) DO NOTHING",
            params![fleet_id, key.id, key.digest, record],
        )?;
        if inserted != 0 {
            self.revoke_evidence_changed.set(true);
        }
        self.tx.execute(
            "UPDATE fleet_secret_off_target_removal_intents SET completed_at_ms = ?5
             WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND record = ?4
                 AND completed_at_ms IS NULL",
            params![fleet_id, key.id, key.digest, record, sql_i64(now)?],
        )?;
        Ok(())
    }

    pub(crate) fn inert_copies(&self, fleet: &str) -> rusqlite::Result<Vec<StoredCopy>> {
        let mut stmt = self.tx.prepare(
            "SELECT target_computer_id, record_id, record_digest, record, payload
             FROM fleet_secret_inert_copies WHERE fleet_id = ?1
             ORDER BY target_computer_id, record_id, record_digest",
        )?;
        let rows = stmt.query_map([fleet], |r| {
            Ok(StoredCopy {
                target_computer_id: r.get(0)?,
                key: RecordKey {
                    id: r.get(1)?,
                    digest: r.get(2)?,
                },
                record: r.get(3)?,
                payload: r.get(4)?,
            })
        })?;
        rows.collect()
    }

    pub(crate) fn off_target_revokes(&self, fleet: &str) -> rusqlite::Result<Vec<Vec<u8>>> {
        let mut stmt = self
            .tx
            .prepare("SELECT record FROM fleet_secret_off_target_revokes WHERE fleet_id = ?1")?;
        let rows = stmt.query_map([fleet], |r| r.get(0))?;
        rows.collect()
    }

    /// Queue this vault's removal of another computer's secret grant: one claustrum revoke
    /// listing exactly `target`, cancelling `grant_id` (one row when `row_key` is set).
    /// Connected Devices signs it with this vault's key and delivers it to the target; it
    /// is completed when the signed revoke comes back through the off-target branch.
    pub(crate) fn queue_off_target_removal(
        &self,
        fleet: &str,
        target: &str,
        grant_id: &str,
        row_key: Option<&str>,
        record_id: &str,
        issued_at_ms: u64,
    ) -> rusqlite::Result<()> {
        let record = Record::Revoke(Revoke {
            id: record_id.into(),
            fleet_id: fleet.into(),
            issuer: "claustrum".into(),
            computers: Computers::Listed(vec![target.into()]),
            issued_at_ms,
            cancels: vec![Cancel::Grant {
                grant_id: grant_id.into(),
                row_key: row_key.map(str::to_owned),
                action_id: None,
            }],
        });
        let bytes = record
            .canonical_bytes()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        self.tx.execute(
            "INSERT INTO fleet_secret_off_target_removal_intents
                 (fleet_id, target_computer_id, record_id, record_digest, record, grant_id, row_key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                fleet,
                target,
                record_id,
                fingerprint(&bytes),
                bytes,
                grant_id,
                row_key
            ],
        )?;
        Ok(())
    }

    /// Every removal this vault started for another computer's grant in `fleet`, as
    /// (target computer, grant id, row key), whether or not its signed revoke has returned.
    pub(crate) fn off_target_removal_intents(
        &self,
        fleet: &str,
    ) -> rusqlite::Result<Vec<(String, String, Option<String>)>> {
        let mut stmt = self.tx.prepare(
            "SELECT target_computer_id, grant_id, row_key
             FROM fleet_secret_off_target_removal_intents WHERE fleet_id = ?1",
        )?;
        let rows = stmt.query_map([fleet], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect()
    }
}
