use cortexkit_fleet_records::{fingerprint, Cancel, Computers, Record, Revoke};
use rusqlite::{params, OptionalExtension, Transaction};

use super::{EncryptedStore, FleetRecordTransaction, StoreOpError};
use crate::{
    fleet_record_guard::{fleet_inventory, fleet_permission_id},
    store::{get_sql_uint, sql_i64},
};

pub struct PendingLocalRevoke {
    pub record_id: String,
    pub record: Vec<u8>,
}

pub enum LocalRevokeSubmission {
    Accepted,
    Refused,
}

impl EncryptedStore {
    /// Build records for intents saved before the machine ID was known.
    /// Delete local removals for revokes requested on another machine.
    pub fn prepare_local_fleet_revokes(&self, machine: &str) -> Result<(), StoreOpError> {
        self.with_fleet_record_transaction(|tx| tx.prepare_local_revokes(machine))
    }

    /// The next revoke to hand to Connected Devices for signing, after `after` in record id
    /// order. Besides this computer's own queue, this includes every removal this vault
    /// started for another computer's secret grant. Such a removal has no queue state: it is
    /// handed over again on each pass until its signed revoke comes back and completes it.
    pub fn next_local_fleet_revoke(
        &self,
        machine: &str,
        after: &str,
    ) -> Result<Option<PendingLocalRevoke>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let off_target = if crate::store::read_schema_version(conn)?
                    >= crate::store::SECRET_PERMISSION_SCHEMA_VERSION
                {
                    "UNION ALL SELECT record_id, record FROM fleet_secret_off_target_removal_intents
                     WHERE fleet_id = (SELECT value FROM settings WHERE name = ?1)
                     AND completed_at_ms IS NULL"
                } else {
                    ""
                };
                conn.query_row(
                    &format!(
                        "SELECT record_id, record FROM (
                         SELECT record_id, record FROM fleet_local_revoke_intents
                         WHERE fleet_id = (SELECT value FROM settings WHERE name = ?1)
                         AND machine_id = ?2 AND state = 'unsent' {off_target})
                     WHERE record_id > ?3 ORDER BY record_id LIMIT 1"
                    ),
                    params![
                        super::super::fleet_store::CURRENT_FLEET_SETTING,
                        machine,
                        after
                    ],
                    |row| {
                        Ok(PendingLocalRevoke {
                            record_id: row.get(0)?,
                            record: row.get(1)?,
                        })
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }

    /// A late queue reply must not overwrite a signed delivery or a fleet-change refusal.
    pub fn finish_local_fleet_revoke(
        &self,
        record_id: &str,
        result: LocalRevokeSubmission,
    ) -> Result<(), StoreOpError> {
        let state = match result {
            LocalRevokeSubmission::Accepted => "accepted",
            LocalRevokeSubmission::Refused => "refused",
        };
        self.fenced_write(|tx| {
            tx.execute(
                "UPDATE fleet_local_revoke_intents SET state = ?2
                 WHERE record_id = ?1 AND state = 'unsent'",
                params![record_id, state],
            )?;
            Ok(())
        })
        .map_err(Into::into)
    }
}

struct Intent {
    record_id: String,
    grant_id: String,
    /// `None` cancels the whole grant, every row and every digest variant of its id.
    row_key: Option<String>,
    issued_at_ms: u64,
}

impl Intent {
    fn build(&self, fleet: &str, machine: &str) -> rusqlite::Result<(Vec<u8>, String)> {
        let record = Record::Revoke(Revoke {
            id: self.record_id.clone(),
            fleet_id: fleet.into(),
            issuer: "claustrum".into(),
            computers: Computers::Listed(vec![machine.into()]),
            issued_at_ms: self.issued_at_ms,
            cancels: vec![Cancel::Grant {
                grant_id: self.grant_id.clone(),
                row_key: self.row_key.clone(),
                action_id: None,
            }],
        });
        let bytes = record
            .canonical_bytes()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        let digest = fingerprint(&bytes);
        Ok((bytes, digest))
    }

    /// Queue the intent and narrow `rows` of its grant here at once, in the caller's
    /// transaction.
    fn insert(
        &self,
        tx: &Transaction<'_>,
        fleet: &str,
        machine: Option<&str>,
        rows: &[String],
    ) -> rusqlite::Result<()> {
        let (state, record, digest) = match machine {
            Some(machine) => {
                let (record, digest) = self.build(fleet, machine)?;
                ("unsent", Some(record), Some(digest))
            }
            None => ("unbuilt", None, None),
        };
        tx.execute(
            "INSERT INTO fleet_local_revoke_intents
             (record_id, grant_id, row_key, fleet_id, machine_id, issued_at_ms, state, record,
              record_digest, computers)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                     CASE WHEN ?5 IS NOT NULL THEN json_array(?5) END)",
            params![
                self.record_id,
                self.grant_id,
                self.row_key,
                fleet,
                machine,
                sql_i64(self.issued_at_ms)?,
                state,
                record,
                digest
            ],
        )?;
        for row_key in rows {
            tx.execute(
                "INSERT OR IGNORE INTO fleet_local_removals (grant_id, row_key) VALUES (?1, ?2)",
                params![self.grant_id, row_key],
            )?;
        }
        Ok(())
    }
}

impl FleetRecordTransaction<'_, '_> {
    pub(crate) fn matches_signable_local_revoke(
        &self,
        record_id: &str,
        canonical: &[u8],
    ) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM fleet_local_revoke_intents
             WHERE record_id = ?1 AND state IN ('unsent', 'accepted', 'refused') AND record = ?2)",
            params![record_id, canonical],
            |row| row.get(0),
        )
    }

    pub(crate) fn complete_local_revoke(
        &self,
        record_id: &str,
        canonical: &[u8],
    ) -> rusqlite::Result<()> {
        let pair = self
            .tx
            .query_row(
                "UPDATE fleet_local_revoke_intents SET state = 'signed'
             WHERE record_id = ?1 AND record = ?2 AND state IN ('unsent', 'accepted')
             RETURNING grant_id, row_key",
                params![record_id, canonical],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()?;
        match pair {
            Some((grant_id, Some(row_key))) => {
                self.tx.execute(
                    "DELETE FROM fleet_local_removals WHERE grant_id = ?1 AND row_key = ?2",
                    params![grant_id, row_key],
                )?;
            }
            // The signed whole-grant revoke now cancels every row, so the local narrowing
            // of each row is no longer needed.
            Some((grant_id, None)) => {
                self.tx.execute(
                    "DELETE FROM fleet_local_removals WHERE grant_id = ?1",
                    [grant_id],
                )?;
            }
            None => {}
        }
        Ok(())
    }

    /// Cancel this computer's accepted grant `grant_id` as a whole: narrow `rows` here at
    /// once and queue one whole-grant revoke for Connected Devices to sign, in the caller's
    /// transaction. An open whole-grant intent for the grant is reused, so a repeated
    /// removal queues nothing new.
    pub(crate) fn queue_local_grant_revoke(
        &self,
        fleet: &str,
        grant_id: &str,
        rows: &[String],
        record_id: String,
        machine: Option<&str>,
        now: u64,
    ) -> rusqlite::Result<()> {
        let open: bool = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM fleet_local_revoke_intents
             WHERE fleet_id = ?1 AND grant_id = ?2 AND row_key IS NULL
               AND kind = 'local' AND state != 'refused')",
            params![fleet, grant_id],
            |row| row.get(0),
        )?;
        let intent = Intent {
            record_id,
            grant_id: grant_id.into(),
            row_key: None,
            issued_at_ms: now,
        };
        if open {
            for row_key in rows {
                self.tx.execute(
                    "INSERT OR IGNORE INTO fleet_local_removals (grant_id, row_key) VALUES (?1, ?2)",
                    params![grant_id, row_key],
                )?;
            }
            return Ok(());
        }
        intent.insert(self.tx, fleet, machine, rows)
    }

    pub(crate) fn revoke_local_fleet_row(
        &self,
        id: &str,
        machine: Option<&str>,
        now: u64,
    ) -> rusqlite::Result<bool> {
        let fleet = self.current_fleet()?;
        let mut removed = false;
        for pair in fleet_inventory(self, now)? {
            if fleet_permission_id(&pair.row.row_key) != id {
                continue;
            }
            let mut random = [0; 16];
            getrandom::getrandom(&mut random).map_err(|_| rusqlite::Error::InvalidQuery)?;
            let intent = Intent {
                record_id: format!("{:032x}", u128::from_be_bytes(random)),
                grant_id: pair.key.id,
                row_key: Some(pair.row.row_key.clone()),
                issued_at_ms: now,
            };
            intent.insert(self.tx, &fleet, machine, &[pair.row.row_key])?;
            removed = true;
        }
        Ok(removed)
    }

    fn prepare_local_revokes(&self, machine: &str) -> rusqlite::Result<()> {
        let fleet = self.current_fleet()?;
        let mut stmt = self.tx.prepare(
            "SELECT record_id, grant_id, row_key, issued_at_ms FROM fleet_local_revoke_intents
             WHERE fleet_id = ?1 AND state = 'unbuilt'",
        )?;
        let unbuilt = stmt
            .query_map([&fleet], |row| {
                Ok(Intent {
                    record_id: row.get(0)?,
                    grant_id: row.get(1)?,
                    row_key: row.get(2)?,
                    issued_at_ms: get_sql_uint(row, 3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for intent in unbuilt {
            let (record, digest) = intent.build(&fleet, machine)?;
            self.tx.execute(
                "UPDATE fleet_local_revoke_intents SET machine_id = ?2, record = ?3,
                 record_digest = ?4, computers = json_array(?2), state = 'unsent'
                 WHERE record_id = ?1",
                params![intent.record_id, machine, record, digest],
            )?;
        }
        // A refused intent can outlive its removal. If the person revoked the pair
        // again, its newest intent owns the new removal.
        self.tx.execute(
            "DELETE FROM fleet_local_removals WHERE (grant_id, row_key) IN (
                 SELECT i.grant_id, i.row_key FROM fleet_local_revoke_intents i
                 WHERE i.machine_id != ?1 AND i.state != 'signed'
                 AND NOT EXISTS (SELECT 1 FROM fleet_local_revoke_intents newer
                     WHERE newer.grant_id = i.grant_id AND newer.row_key = i.row_key
                     AND newer.rowid > i.rowid)
             )",
            [machine],
        )?;
        self.tx.execute(
            "UPDATE fleet_local_revoke_intents SET state = 'refused'
             WHERE machine_id != ?1 AND state IN ('unsent', 'accepted')",
            [machine],
        )?;
        Ok(())
    }
}
