use cortexkit_fleet_records::{Cancel, Computers, Kind};
use rusqlite::{named_params, params, OptionalExtension};

use super::{
    sql_i64, EncryptedStore, FleetRecordTransaction, HeldContainer, Intent, RecordHeader,
    RecordKey, SecretCatchUpStatus, OWN_REMOVAL_UNRESOLVED,
};
use crate::{
    fleet_record_guard::InertSecretCopy,
    store::{
        fleet_guard_state::StandingHold,
        grant_revoke::{invalid_stored_value, is_invalid_stored_value, record_matches},
    },
    StoreOpError,
};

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
    pub(crate) fn has_retained_signed_return(
        &self,
        header: &RecordHeader,
        bytes: &[u8],
    ) -> rusqlite::Result<bool> {
        let RecordHeader { fleet_id, key, .. } = header;
        self.tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM fleet_retained_signed_returns
              WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND container = ?4)",
            params![fleet_id, key.id, key.digest, bytes],
            |row| row.get(0),
        )
    }

    pub(crate) fn is_unresolved_held_return(
        &self,
        header: &RecordHeader,
        record: &[u8],
    ) -> rusqlite::Result<bool> {
        let RecordHeader { fleet_id, key, .. } = header;
        if header.kind != Kind::Revoke
            || StandingHold::read(self.tx)?
                .and_then(|hold| hold.fleet)
                .as_ref()
                != Some(fleet_id)
        {
            return Ok(false);
        }
        self.tx.query_row(
            &format!(
                "SELECT EXISTS (
                    SELECT 1 FROM fleet_local_revoke_intents AS i
                    WHERE fleet_id = :fleet AND record_id = :id AND record_digest = :digest
                      AND record = :record AND {OWN_REMOVAL_UNRESOLVED}
                    UNION ALL
                    SELECT 1 FROM fleet_secret_off_target_removal_intents AS i
                    WHERE fleet_id = :fleet AND record_id = :id AND record_digest = :digest
                      AND record = :record AND {OWN_REMOVAL_UNRESOLVED})"
            ),
            named_params! {
                ":fleet": fleet_id, ":id": key.id, ":digest": key.digest, ":record": record,
                ":revoke_kind": super::encode(&Kind::Revoke)?,
            },
            |row| row.get(0),
        )
    }

    /// Called only after verification, in the same writer transaction that checks the hold.
    pub(crate) fn retain_verified_signed_return(
        &self,
        header: &RecordHeader,
        record: &[u8],
        hash: &str,
        bytes: &[u8],
    ) -> rusqlite::Result<bool> {
        if !self.is_unresolved_held_return(header, record)? {
            return Ok(false);
        }
        let RecordHeader { fleet_id, key, .. } = header;
        self.tx.execute(
            "INSERT INTO fleet_retained_signed_returns
                (fleet_id, record_id, record_digest, container_hash, container)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![fleet_id, key.id, key.digest, hash, bytes],
        )?;
        // A return addressed elsewhere does not apply the removal here. Keep any local
        // narrowing and the refusal fact; only record that the signed bytes came back.
        self.tx.execute(
            "UPDATE fleet_local_revoke_intents SET signed_container_hash = ?5,
                 state = CASE WHEN state = 'refused' THEN state ELSE 'signed' END
             WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND record = ?4",
            params![fleet_id, key.id, key.digest, record, hash],
        )?;
        self.tx.execute(
            "UPDATE fleet_secret_off_target_removal_intents SET signed_container_hash = ?5
             WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND record = ?4",
            params![fleet_id, key.id, key.digest, record, hash],
        )?;
        Ok(true)
    }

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

    pub(crate) fn has_off_target_container(
        &self,
        fleet: &str,
        hash: &str,
    ) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM fleet_secret_off_target_containers WHERE fleet_id = ?1 AND container_hash = ?2)",
            params![fleet, hash],
            |row| row.get(0),
        )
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
        self.complete_off_target_removal(header, record, now)
    }

    /// The exact signed revoke of a removal this vault started has come back.
    pub(crate) fn complete_off_target_removal(
        &self,
        header: &RecordHeader,
        record: &[u8],
        now: u64,
    ) -> rusqlite::Result<()> {
        let RecordHeader { fleet_id, key, .. } = header;
        self.tx.execute(
            "UPDATE fleet_secret_off_target_removal_intents
             SET completed_at_ms = COALESCE(completed_at_ms, ?5), open_request = NULL
             WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND record = ?4
                  AND (completed_at_ms IS NULL OR open_request IS NOT NULL)",
            params![fleet_id, key.id, key.digest, record, sql_i64(now)?],
        )?;
        self.tx.execute(
            "DELETE FROM fleet_pending_shown_revokes AS kept
                 WHERE kept.fleet_id = ?1 AND kept.confirmed_at_ms IS NOT NULL AND EXISTS (
                     SELECT 1 FROM fleet_secret_off_target_removal_intents AS intent
                     WHERE intent.fleet_id = kept.fleet_id AND intent.grant_id = kept.grant_id
                       AND intent.target_computer_id = kept.target_computer_id
                       AND intent.record_id = ?2 AND intent.record_digest = ?3 AND intent.record = ?4
                 )",
            params![fleet_id, key.id, key.digest, record],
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
    /// addressed to the whole fleet, cancelling `grant_id` (one row when `row_key` is set).
    /// The target is for the outbox; the fleet-scope revoke covers all versions of the
    /// grant ID. The intent completes when the signed revoke comes back here.
    pub(crate) fn queue_off_target_removal(
        &self,
        fleet: &str,
        target: &str,
        grant_id: &str,
        row_key: Option<&str>,
        record_id: &str,
        issued_at_ms: u64,
    ) -> rusqlite::Result<RecordKey> {
        let existing: Option<(i64, RecordKey, Option<String>, bool)> = self
            .tx
            .query_row(
                &format!(
                    "SELECT rowid, record_id, record_digest, open_request, {OWN_REMOVAL_UNRESOLVED}
             FROM fleet_secret_off_target_removal_intents AS i
             WHERE fleet_id = :fleet AND target_computer_id = :target AND grant_id = :grant
               AND row_key IS :row AND (refused = 1 OR open_request IS NOT NULL)
             ORDER BY rowid DESC LIMIT 1"
                ),
                rusqlite::named_params! {
                    ":revoke_kind": super::encode(&cortexkit_fleet_records::Kind::Revoke)?,
                    ":fleet": fleet, ":target": target, ":grant": grant_id, ":row": row_key,
                },
                |r| {
                    let key = RecordKey {
                        id: r.get(1)?,
                        digest: r.get(2)?,
                    };
                    Ok((r.get(0)?, key, r.get(3)?, r.get(4)?))
                },
            )
            .optional()?;
        if let Some((rowid, key, request, unresolved)) = existing {
            if request.is_none() && unresolved {
                // The caller's new id identifies the request, not the removal. The stored
                // record and its signing identity do not change when the operator retries.
                self.tx.execute(
                    "UPDATE fleet_secret_off_target_removal_intents SET open_request = ?2 WHERE rowid = ?1",
                    params![rowid, record_id],
                )?;
                self.store.note_fleet_revoke_queued();
            }
            return Ok(key);
        }
        let intent = Intent::with_id(record_id, grant_id, row_key, issued_at_ms);
        let (bytes, digest) = intent.build_with_scope(fleet, Computers::Fleet)?;
        self.tx.execute(
            "INSERT INTO fleet_secret_off_target_removal_intents
                 (fleet_id, target_computer_id, record_id, record_digest, record, grant_id, row_key, open_request)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?3)",
            params![fleet, target, record_id, digest, bytes, grant_id, row_key],
        )?;
        self.store.note_fleet_revoke_queued();
        Ok(RecordKey {
            id: record_id.to_owned(),
            digest,
        })
    }

    pub(in crate::store) fn has_open_off_target_removal(
        &self,
        fleet: &str,
        grant_id: &str,
        row_key: &str,
    ) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM fleet_secret_off_target_removal_intents
             WHERE fleet_id = ?1 AND grant_id = ?2 AND open_request IS NOT NULL
             AND (row_key IS NULL OR row_key = ?3))",
            params![fleet, grant_id, row_key],
            |r| r.get(0),
        )
    }

    /// Address older open removals (and, during a hold, all unresolved removals) to the fleet.
    /// A target-only record gets a new id for the new bytes and keeps the original issue time.
    pub(super) fn readdress_off_target_removals(
        &self,
        fleet: &str,
        held: bool,
    ) -> rusqlite::Result<()> {
        struct Open {
            record_id: String,
            digest: String,
            record: Vec<u8>,
            target: String,
            grant_id: String,
            row_key: Option<String>,
        }
        let mut stmt = self.tx.prepare(&format!(
            "SELECT record_id, record_digest, record, target_computer_id, grant_id, row_key, rowid
             FROM fleet_secret_off_target_removal_intents AS i WHERE fleet_id = :fleet
                AND (:held OR (open_request IS NOT NULL AND completed_at_ms IS NULL))
                AND {OWN_REMOVAL_UNRESOLVED}"
        ))?;
        let open = stmt
            .query_map(named_params!{":fleet": fleet, ":held": held, ":revoke_kind": super::encode(&Kind::Revoke)?}, |r| {
                let id = r.get::<_, String>(0);
                let data = (|| Ok(Open {
                    record_id: id.as_ref().map_err(|_| invalid_stored_value())?.clone(),
                    digest: r.get(1)?,
                    record: r.get(2)?,
                    target: r.get(3)?,
                    grant_id: r.get(4)?,
                    row_key: r.get(5)?,
                }))();
                Ok((r.get::<_, i64>(6)?, id.ok(), data))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (rowid, id, row) in open {
            let row = match row {
                Ok(row) => row,
                Err(error) if is_invalid_stored_value(&error) => {
                    self.store
                        .warn_bad_revoke_intent(true, rowid, id.as_deref());
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut issued_at_ms = 0;
            let cancel = Cancel::Grant {
                grant_id: row.grant_id.clone(),
                row_key: row.row_key.clone(),
                action_id: None,
            };
            if !record_matches(&row.record, &row.digest, |revoke| {
                issued_at_ms = revoke.issued_at_ms;
                revoke.id == row.record_id
                    && revoke.fleet_id == fleet
                    && revoke.computers == Computers::Listed(vec![row.target])
                    && revoke.cancels == [cancel]
            }) {
                continue;
            }
            let intent = Intent::new(&row.grant_id, row.row_key.as_deref(), issued_at_ms)?;
            let (bytes, digest) = match intent.build_with_scope(fleet, Computers::Fleet) {
                Ok(built) => built,
                Err(rusqlite::Error::InvalidQuery) => {
                    self.store
                        .warn_bad_revoke_intent(true, rowid, Some(&row.record_id));
                    continue;
                }
                Err(error) => return Err(error),
            };
            self.tx.execute(
                "UPDATE fleet_secret_off_target_removal_intents
                 SET record_id = ?3, record_digest = ?4, record = ?5
                 WHERE fleet_id = ?1 AND record_id = ?2",
                params![fleet, row.record_id, intent.record_id, digest, bytes],
            )?;
            self.tx.execute(
                "UPDATE fleet_pending_shown_revokes SET revoke_id = ?4, revoke_digest = ?5
                 WHERE fleet_id = ?1 AND revoke_id = ?2 AND revoke_digest = ?3",
                params![fleet, row.record_id, row.digest, intent.record_id, digest],
            )?;
        }
        Ok(())
    }

    /// Removals that still narrow another computer's displayed grant: open requests and
    /// previously completed requests that were not refused. A refused, closed request
    /// leaves the display to the other computer's report and any verified revocation.
    pub(crate) fn off_target_removal_intents(
        &self,
        fleet: &str,
    ) -> rusqlite::Result<Vec<(String, String, Option<String>)>> {
        let mut stmt = self.tx.prepare(
            "SELECT target_computer_id, grant_id, row_key
             FROM fleet_secret_off_target_removal_intents
             WHERE fleet_id = ?1 AND (open_request IS NOT NULL OR (refused = 0 AND completed_at_ms IS NOT NULL))",
        )?;
        let rows = stmt.query_map([fleet], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect()
    }
}
