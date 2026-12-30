use cortexkit_fleet_records::{fingerprint, Cancel, Computers, Record, Revoke};
use rusqlite::{params, types::ValueRef, OptionalExtension, Transaction};
use std::sync::atomic::Ordering;

use super::{EncryptedStore, FleetRecordTransaction, RecordHeader, StoreOpError};
use crate::{
    fleet_record_guard::{
        fleet_inventory, fleet_permission_target, permission_cancel_actions, FleetPermissionTarget,
        SplitPermissionGroup,
    },
    store::{
        bot_grant_proposals::remember_removed_group,
        fleet_guard_state::StandingHold,
        get_sql_uint,
        grant_revoke::{
            invalid_stored_value, is_invalid_stored_value, record_matches,
            validate_reviewed_submission, StoredIntent,
        },
        sql_i64,
    },
};

pub struct PendingLocalRevoke {
    pub record_id: String,
    pub record: Vec<u8>,
    pub record_json: serde_json::Value,
    fleet: String,
    intent: OfferedIntent,
}

impl PendingLocalRevoke {
    pub fn request(&self) -> Option<&str> {
        self.intent.request()
    }
}

enum OfferedIntent {
    Local,
    OffTarget { request: Option<String> },
}

impl OfferedIntent {
    fn request(&self) -> Option<&str> {
        match self {
            Self::Local => None,
            Self::OffTarget { request } => request.as_deref(),
        }
    }

    fn from_row(
        row: &rusqlite::Row<'_>,
        off_target: usize,
        request: usize,
    ) -> rusqlite::Result<Self> {
        Ok(if row.get(off_target)? {
            Self::OffTarget {
                request: row.get(request)?,
            }
        } else {
            Self::Local
        })
    }
}

pub enum LocalRevokeSubmission {
    Accepted,
    Refused,
}

impl EncryptedStore {
    /// Resolves once a commit has queued a fleet revoke since the last call returned.
    pub async fn local_fleet_revoke_ready(&self) {
        self.local_fleet_revoke_ready.notified().await;
    }

    /// Have the commit of the current write transaction wake the sender. The functions that
    /// queue a removal call this, so the caller of a removal doesn't have to.
    pub(in crate::store) fn note_fleet_revoke_queued(&self) {
        self.fleet_revoke_queued.store(true, Ordering::Relaxed);
    }

    /// After a commit: wake the sender if a revoke was queued. An earlier write that finishes
    /// late may take the flag of a transaction still open. That loses nothing, because the
    /// sender starts with a write of its own, which waits for the open transaction. A
    /// transaction that rolls back leaves the flag for one needless wake.
    pub(in crate::store) fn signal_queued_fleet_revoke(&self) {
        if self.fleet_revoke_queued.swap(false, Ordering::Relaxed) {
            self.local_fleet_revoke_ready.notify_one();
        }
    }

    /// Build records for intents saved before the machine ID was known.
    /// Delete local removals for revokes requested on another machine.
    pub fn prepare_local_fleet_revokes(&self, machine: &str) -> Result<(), StoreOpError> {
        self.with_fleet_record_transaction(|tx| tx.prepare_local_revokes(machine))?;
        self.grant_revoke_finalization_ready.notify_one();
        Ok(())
    }

    /// The next revoke to hand to Connected Devices for signing, after `after` in record id
    /// order. Besides this computer's own queue, this includes open requests to remove
    /// another computer's secret grant. Capture the request along with the bytes so a reply
    /// to an earlier offer cannot close a new request for the same record.
    pub fn next_local_fleet_revoke(
        &self,
        machine: &str,
        after: &str,
    ) -> Result<Option<PendingLocalRevoke>, StoreOpError> {
        self.next_revoke_offer(machine, after, None, |_, _| true)
    }

    pub fn fleet_revoke_scope(&self) -> Result<(String, Option<StandingHold>, u64), StoreOpError> {
        self.with_fleet_record_read(|snapshot| {
            Ok((
                snapshot.current_fleet()?,
                StandingHold::read(snapshot.tx)?,
                self.fleet_guard_gate.fleet_epoch(),
            ))
        })
    }

    /// Fetch an unresolved offer from the still-current fleet and standing hold, if supplied.
    /// The sender's in-memory eligibility check avoids loading bytes for attempts already made.
    pub fn next_revoke_offer(
        &self,
        machine: &str,
        after: &str,
        scope: Option<(&str, Option<&str>)>,
        mut eligible: impl FnMut(&str, Option<&str>) -> bool,
    ) -> Result<Option<PendingLocalRevoke>, StoreOpError> {
        self.with_fleet_record_read(|snapshot| {
            let tx = snapshot.tx;
            let fleet = snapshot.current_fleet()?;
            let mut held = false;
            if let Some((expected_fleet, expected_hold)) = scope {
                let standing = StandingHold::read(tx)?;
                if expected_fleet != fleet || expected_hold != standing.as_ref().map(|h| h.id.as_str())
                    || standing.as_ref().is_some_and(|h| h.fleet.as_deref() != Some(&fleet)) {
                    return Ok(None);
                }
                held = standing.is_some();
            }
            let mut stmt = tx.prepare(&format!(
                "SELECT rowid, record_id, off_target, open_request FROM (
                   SELECT rowid, fleet_id, record_id, record_digest, 0 AS off_target, NULL AS open_request
                   FROM fleet_local_revoke_intents WHERE fleet_id = :fleet
                     AND (:held OR (machine_id = :machine AND state = 'unsent'))
                   UNION ALL
                   SELECT rowid, fleet_id, record_id, record_digest, 1, open_request
                   FROM fleet_secret_off_target_removal_intents WHERE fleet_id = :fleet
                     AND (:held OR open_request IS NOT NULL)
                 ) AS i WHERE {OWN_REMOVAL_UNRESOLVED}
                   AND (:after = '' OR (typeof(record_id) = 'text' AND record_id > :after))
                 ORDER BY record_id"
            ))?;
            let mut rows = stmt.query(rusqlite::named_params! {
                ":fleet": fleet, ":machine": machine, ":after": after, ":held": held,
                ":revoke_kind": super::encode(&cortexkit_fleet_records::Kind::Revoke)?,
            })?;
            while let Some(row) = rows.next()? {
                let rowid = row.get(0)?;
                let off_target = row.get(2)?;
                let id = row.get::<_, String>(1);
                let result = id.as_ref().map_err(|_| invalid_stored_value()).and_then(|id| {
                    let intent = OfferedIntent::from_row(row, 2, 3)?;
                    if !eligible(id, intent.request()) {
                        return Ok(None);
                    }
                    let Some(record) = offer_record(tx, rowid, id, off_target, held)? else {
                        return Ok(None);
                    };
                    let record_json =
                        serde_json::from_slice(&record).map_err(|_| invalid_stored_value())?;
                    Ok(Some(PendingLocalRevoke {
                        record_id: id.clone(),
                        record,
                        record_json,
                        fleet: fleet.clone(),
                        intent,
                    }))
                });
                match result {
                    Ok(Some(intent)) => return Ok(Some(intent)),
                    Ok(None) => {}
                    Err(error) if is_invalid_stored_value(&error) => {
                        self.warn_bad_revoke_intent(off_target, rowid, id.as_deref().ok());
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(None)
        })
    }

    /// Record Connected Devices' offer result without treating it as proof of signing.
    pub fn finish_local_fleet_revoke(
        &self,
        offer: &PendingLocalRevoke,
        result: LocalRevokeSubmission,
    ) -> Result<(), StoreOpError> {
        self.finish_revoke_result(&offer.fleet, &offer.record_id, &offer.intent, result)
    }

    /// Remember a stale acceptance without changing the queue, a request, or its proof.
    pub fn record_late_revoke_acceptance(
        &self,
        offer: &PendingLocalRevoke,
    ) -> Result<(), StoreOpError> {
        let query = match offer.intent {
            OfferedIntent::Local => {
                "UPDATE fleet_local_revoke_intents SET latest_offer_result = 'accepted'
                 WHERE fleet_id = ?1 AND record_id = ?2 AND latest_offer_result IS NOT 'accepted'"
            }
            OfferedIntent::OffTarget { .. } => {
                "UPDATE fleet_secret_off_target_removal_intents SET latest_offer_result = 'accepted'
                 WHERE fleet_id = ?1 AND record_id = ?2 AND latest_offer_result IS NOT 'accepted'"
            }
        };
        self.fenced_write(|tx| tx.execute(query, params![offer.fleet, offer.record_id]))?;
        Ok(())
    }

    fn finish_revoke_result(
        &self,
        fleet: &str,
        record_id: &str,
        intent: &OfferedIntent,
        result: LocalRevokeSubmission,
    ) -> Result<(), StoreOpError> {
        let changed = self.fenced_write(|tx| {
            let state = match result {
                LocalRevokeSubmission::Accepted => "accepted",
                LocalRevokeSubmission::Refused => "refused",
            };
            let updates = if let OfferedIntent::OffTarget { request } = intent {
                if matches!(result, LocalRevokeSubmission::Refused) {
                    // This request won't be delivered. Show what the other computer reports so
                    // the person can remove the grant again. A stale refusal can't close a retry.
                    tx.execute(
                        "DELETE FROM fleet_pending_shown_revokes AS kept
                         WHERE kept.fleet_id = ?1 AND kept.revoke_id = ?2 AND EXISTS (
                           SELECT 1 FROM fleet_secret_off_target_removal_intents AS intent
                           WHERE intent.fleet_id = kept.fleet_id AND intent.record_id = kept.revoke_id
                             AND intent.record_digest = kept.revoke_digest
                             AND intent.completed_at_ms IS NULL AND intent.open_request = ?3
                         )",
                        params![fleet, record_id, request],
                    )?;
                }
                tx.execute(
                    "UPDATE fleet_secret_off_target_removal_intents SET
                       refused = refused OR ?3 = 'refused', latest_offer_result = ?3,
                       open_request = CASE WHEN ?3 = 'refused' AND open_request = ?4
                         THEN NULL ELSE open_request END
                     WHERE fleet_id = ?1 AND record_id = ?2 AND (latest_offer_result IS NOT ?3
                       OR (?3 = 'refused' AND open_request = ?4))",
                    params![fleet, record_id, state, request],
                )?
            } else {
                // A stale acceptance can record 'accepted' while leaving the intent unsent.
                tx.execute(
                "UPDATE fleet_local_revoke_intents SET
                   state = CASE WHEN state = 'unsent' OR (state = 'accepted' AND ?3 = 'refused')
                     THEN ?3 ELSE state END,
                   refused = refused OR ?3 = 'refused', latest_offer_result = ?3,
                   accepted_record_digest = CASE WHEN kind = 'reviewed' AND state = 'unsent' AND ?3 = 'accepted'
                     THEN COALESCE(accepted_record_digest, record_digest) ELSE accepted_record_digest END,
                   refusal_cause = CASE WHEN kind = 'reviewed' AND state IN ('unsent', 'accepted') AND ?3 = 'refused'
                     THEN COALESCE(refusal_cause, 'signer_refused') ELSE refusal_cause END
                  WHERE fleet_id = ?1 AND record_id = ?2 AND (latest_offer_result IS NOT ?3
                    OR state = 'unsent')",
                params![fleet, record_id, state],
                )?
            };
            Ok(updates != 0)
        })?;
        if changed {
            self.grant_revoke_finalization_ready.notify_one();
        }
        Ok(())
    }

    /// Test fixture for applying a reply to the request currently in the store, without
    /// going through the sender. Tests of overlapping offers should keep the actual offer.
    #[cfg(any(test, feature = "test-support"))]
    pub fn finish_local_fleet_revoke_fixture(
        &self,
        record_id: &str,
        result: LocalRevokeSubmission,
    ) -> Result<(), StoreOpError> {
        let identity: Option<(String, OfferedIntent)> = self.with_fleet_record_read(|snapshot| {
            snapshot.tx.query_row(
                "SELECT fleet_id, 0, NULL FROM fleet_local_revoke_intents WHERE record_id = ?1
                 UNION ALL SELECT fleet_id, 1, open_request FROM fleet_secret_off_target_removal_intents
                 WHERE record_id = ?1",
                [record_id],
                |row| Ok((row.get(0)?, OfferedIntent::from_row(row, 1, 2)?)),
            ).optional()
        })?;
        if let Some((fleet, intent)) = identity {
            self.finish_revoke_result(&fleet, record_id, &intent, result)?;
        }
        Ok(())
    }
}

/// A matching accepted removal still needs its retained container; a display copy, queue
/// result, or completion time is not evidence. Accepted rows retain only the verified container.
/// The caller names the intent `i` and binds `:revoke_kind` to the stored encoding of Revoke.
pub(in crate::store) const OWN_REMOVAL_UNRESOLVED: &str = "NOT EXISTS (
     SELECT 1 FROM fleet_held_records h JOIN fleet_record_containers c USING (record_id, record_digest)
     WHERE h.fleet_id = i.fleet_id AND h.record_id = i.record_id AND h.record_digest = i.record_digest
       AND h.kind = :revoke_kind AND h.phase = 'accepted' AND typeof(c.container) = 'blob'
   ) AND NOT EXISTS (
     SELECT 1 FROM fleet_retained_signed_returns r
     WHERE r.fleet_id = i.fleet_id AND r.record_id = i.record_id AND r.record_digest = i.record_digest
       AND typeof(r.container) = 'blob'
   )";

const OWN_REMOVAL_KEYS: &str = "SELECT fleet_id, record_id, record_digest FROM fleet_local_revoke_intents WHERE fleet_id = :fleet
     UNION ALL SELECT fleet_id, record_id, record_digest FROM fleet_secret_off_target_removal_intents WHERE fleet_id = :fleet";

pub(in crate::store) fn has_unresolved_own_removal(
    tx: &Transaction<'_>,
    fleet: &str,
) -> rusqlite::Result<bool> {
    tx.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM ({OWN_REMOVAL_KEYS}) AS i WHERE {OWN_REMOVAL_UNRESOLVED})"),
        rusqlite::named_params! {":fleet": fleet, ":revoke_kind": super::encode(&cortexkit_fleet_records::Kind::Revoke)?},
        |r| r.get(0),
    )
}

fn offer_record(
    tx: &Transaction<'_>,
    rowid: i64,
    id: &str,
    off_target: bool,
    replay: bool,
) -> rusqlite::Result<Option<Vec<u8>>> {
    if off_target {
        return off_target_record(tx, rowid, id).map(Some);
    }
    let (record, reviewed) = StoredIntent::for_submission(tx, rowid)?;
    if reviewed && !validate_reviewed_submission(tx, id, replay)? {
        return Ok(None);
    }
    Ok(Some(record))
}

fn off_target_record(tx: &Transaction<'_>, rowid: i64, id: &str) -> rusqlite::Result<Vec<u8>> {
    tx.query_row(
        "SELECT record, record_digest, fleet_id, grant_id, row_key
         FROM fleet_secret_off_target_removal_intents WHERE rowid = ?1",
        [rowid],
        |row| {
            let bytes: Vec<u8> = row.get(0)?;
            let digest: String = row.get(1)?;
            let fleet: String = row.get(2)?;
            let cancel = Cancel::Grant {
                grant_id: row.get(3)?,
                row_key: row.get(4)?,
                action_id: None,
            };
            if !record_matches(&bytes, &digest, |revoke| {
                revoke.id == id
                    && revoke.fleet_id == fleet
                    && revoke.computers == Computers::Fleet
                    && revoke.cancels == [cancel]
            }) {
                return Err(invalid_stored_value());
            }
            Ok(bytes)
        },
    )
}

/// The further grants of a stored intent.
pub(in crate::store) fn more_grants(stored: Option<String>) -> rusqlite::Result<Vec<String>> {
    stored.map_or_else(
        || Ok(Vec::new()),
        |ids| serde_json::from_str(&ids).map_err(|_| invalid_stored_value()),
    )
}

impl EncryptedStore {
    pub(super) fn warn_bad_revoke_intent(
        &self,
        off_target: bool,
        rowid: i64,
        record_id: Option<&str>,
    ) {
        if !self
            .warned_fleet_revoke_intents
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((off_target, rowid))
        {
            return;
        }
        let table = if off_target {
            "fleet_secret_off_target_removal_intents"
        } else {
            "fleet_local_revoke_intents"
        };
        let identity = record_id.map_or_else(|| format!("{table} row {rowid}"), str::to_owned);
        tracing::warn!(target: "ck_claustrum::store::fleet_records", category = "store_integrity", %identity,
            "stored fleet revoke intent could not be processed");
    }
}

pub(in crate::store) struct Intent {
    pub(in crate::store) record_id: String,
    grant_id: String,
    /// `None` cancels the whole grant, every row and every digest variant of its id.
    row_key: Option<String>,
    /// `None` cancels every action of the row.
    action_id: Option<String>,
    /// Further grants whose same row this removal cancels.
    more_grants: Vec<String>,
    issued_at_ms: u64,
}

impl Intent {
    pub(in crate::store) fn new(
        grant_id: &str,
        row_key: Option<&str>,
        issued_at_ms: u64,
    ) -> rusqlite::Result<Self> {
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).map_err(|_| rusqlite::Error::InvalidQuery)?;
        let record_id = format!("{:032x}", u128::from_be_bytes(random));
        Ok(Self::with_id(&record_id, grant_id, row_key, issued_at_ms))
    }

    pub(in crate::store) fn with_id(
        record_id: &str,
        grant_id: &str,
        row_key: Option<&str>,
        issued_at_ms: u64,
    ) -> Self {
        Self {
            record_id: record_id.to_owned(),
            grant_id: grant_id.to_owned(),
            row_key: row_key.map(str::to_owned),
            action_id: None,
            more_grants: Vec::new(),
            issued_at_ms,
        }
    }

    pub(in crate::store) fn for_action(mut self, action_id: Option<&str>) -> Self {
        self.action_id = action_id.map(str::to_owned);
        self
    }

    pub(in crate::store) fn and_grants(mut self, more_grants: Vec<String>) -> Self {
        self.more_grants = more_grants;
        self
    }

    fn build(&self, fleet: &str, machine: &str) -> rusqlite::Result<(Vec<u8>, String)> {
        self.build_with_scope(fleet, Computers::Listed(vec![machine.into()]))
    }

    pub(in crate::store) fn build_with_scope(
        &self,
        fleet: &str,
        computers: Computers,
    ) -> rusqlite::Result<(Vec<u8>, String)> {
        let record = Record::Revoke(Revoke {
            id: self.record_id.clone(),
            fleet_id: fleet.into(),
            issuer: "claustrum".into(),
            computers,
            issued_at_ms: self.issued_at_ms,
            cancels: std::iter::once(&self.grant_id)
                .chain(&self.more_grants)
                .map(|grant_id| Cancel::Grant {
                    grant_id: grant_id.clone(),
                    row_key: self.row_key.clone(),
                    action_id: self.action_id.clone(),
                })
                .collect(),
        });
        let bytes = record
            .canonical_bytes()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        let digest = fingerprint(&bytes);
        Ok((bytes, digest))
    }

    /// Queue the intent and narrow `rows` of its grant here at once, in the caller's
    /// transaction: the whole rows, or only the intent's action in them.
    fn insert(
        &self,
        records: &FleetRecordTransaction<'_, '_>,
        fleet: &str,
        machine: Option<&str>,
        rows: &[String],
    ) -> rusqlite::Result<()> {
        let tx = records.tx;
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
              record_digest, computers, action_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                     CASE WHEN ?5 IS NOT NULL THEN json_array(?5) END, ?10)",
            params![
                self.record_id,
                self.grant_id,
                self.row_key,
                fleet,
                machine,
                sql_i64(self.issued_at_ms)?,
                state,
                record,
                digest,
                self.action_id
            ],
        )?;
        for row_key in rows {
            if let Some(action_id) = &self.action_id {
                records.narrow_local_action(&self.grant_id, row_key, action_id, false)?;
            } else {
                tx.execute(
                    "INSERT OR IGNORE INTO fleet_local_removals (grant_id, row_key) VALUES (?1, ?2)",
                    params![self.grant_id, row_key],
                )?;
            }
        }
        records.store.note_fleet_revoke_queued();
        Ok(())
    }
}

impl FleetRecordTransaction<'_, '_> {
    /// Count unresolved intents in this snapshot, not delivery attempts. The same readable
    /// id can be present in both tables; an unreadable id instead identifies only its row.
    pub fn unresolved_own_removal_count(&self, fleet: &str) -> rusqlite::Result<usize> {
        let mut stmt = self.tx.prepare(&format!(
            "SELECT i.record_id FROM ({OWN_REMOVAL_KEYS}) AS i
             WHERE {OWN_REMOVAL_UNRESOLVED} ORDER BY i.record_id"
        ))?;
        let mut rows = stmt.query(rusqlite::named_params! {
            ":fleet": fleet, ":revoke_kind": super::encode(&cortexkit_fleet_records::Kind::Revoke)?,
        })?;
        let mut count = 0;
        let mut last = None::<String>;
        while let Some(row) = rows.next()? {
            let id = match row.get_ref(0)? {
                ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok(),
                _ => None,
            };
            if id.is_none() || id != last.as_deref() {
                count += 1;
                last = id.map(str::to_owned);
            }
        }
        Ok(count)
    }

    pub(crate) fn complete_ordinary_own_revoke(
        &self,
        header: &RecordHeader,
        canonical: &[u8],
        hash: &str,
        now: u64,
    ) -> rusqlite::Result<()> {
        let RecordHeader { fleet_id, key, .. } = header;
        let local = self.tx.execute(
            "UPDATE fleet_local_revoke_intents SET signed_container_hash = ?5
             WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND record = ?4",
            params![fleet_id, key.id, key.digest, canonical, hash],
        )?;
        if local != 0 {
            self.complete_local_revoke(&key.id, canonical)?;
        }
        self.tx.execute(
            "UPDATE fleet_secret_off_target_removal_intents SET signed_container_hash = ?5
             WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND record = ?4",
            params![fleet_id, key.id, key.digest, canonical, hash],
        )?;
        self.complete_off_target_removal(header, canonical, now)
    }

    /// Whether this vault asked for exactly this revoke: a removal on this computer that is
    /// not signed yet, or an open removal of another computer's secret grant.
    pub(crate) fn matches_signable_local_revoke(
        &self,
        record_id: &str,
        canonical: &[u8],
    ) -> rusqlite::Result<bool> {
        let fleet = self.current_fleet()?;
        let usual = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM fleet_local_revoke_intents
              WHERE record_id = ?1 AND state IN ('unsent', 'accepted', 'refused') AND record = ?2 AND fleet_id = ?3)
             OR EXISTS(SELECT 1 FROM fleet_secret_off_target_removal_intents
              WHERE record_id = ?1 AND open_request IS NOT NULL AND record = ?2 AND fleet_id = ?3)",
            params![record_id, canonical, fleet],
            |row| row.get(0),
        )?;
        if usual {
            return Ok(true);
        }
        let mut stmt = self.tx.prepare(&format!(
            "SELECT rowid, off_target FROM (
                SELECT rowid, fleet_id, record_id, record_digest, record, 0 AS off_target
                FROM fleet_local_revoke_intents WHERE fleet_id = :fleet AND record_id = :id AND record = :record
                UNION ALL
                SELECT rowid, fleet_id, record_id, record_digest, record, 1
                FROM fleet_secret_off_target_removal_intents WHERE fleet_id = :fleet AND record_id = :id AND record = :record
             ) AS i WHERE {OWN_REMOVAL_UNRESOLVED}"
        ))?;
        let mut rows = stmt.query(rusqlite::named_params! {
            ":fleet": fleet, ":id": record_id, ":record": canonical,
            ":revoke_kind": super::encode(&cortexkit_fleet_records::Kind::Revoke)?,
        })?;
        while let Some(row) = rows.next()? {
            let rowid = row.get(0)?;
            let off_target = row.get(1)?;
            match offer_record(self.tx, rowid, record_id, off_target, true) {
                Ok(Some(_)) => return Ok(true),
                Ok(None) => {}
                Err(error) if is_invalid_stored_value(&error) => {
                    self.store
                        .warn_bad_revoke_intent(off_target, rowid, Some(record_id));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(false)
    }

    pub(crate) fn complete_local_revoke(
        &self,
        record_id: &str,
        canonical: &[u8],
    ) -> rusqlite::Result<()> {
        let pair = self
            .tx
            .query_row(
                "UPDATE fleet_local_revoke_intents SET
                 state = CASE WHEN state = 'refused' THEN state ELSE 'signed' END,
                 accepted_record_digest = CASE WHEN kind = 'reviewed'
                   THEN COALESCE(accepted_record_digest, record_digest) ELSE accepted_record_digest END
             WHERE record_id = ?1 AND record = ?2 AND (state IN ('unsent', 'accepted')
                 OR (state = 'refused' AND kind = 'reviewed' AND accepted_record_digest IS NULL))
             RETURNING grant_id, row_key, fleet_id, kind, state, action_id, more_grants",
                params![record_id, canonical],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        more_grants(row.get(6)?)?,
                    ))
                },
            )
            .optional()?;
        if let Some((grant_id, row_key, fleet, kind, state, action_id, more_grants)) = pair {
            if kind == "reviewed" {
                self.revoke_evidence_changed.set(true);
            }
            // Verified delivery can prove admission even after a refusal. It does not
            // reopen the intent or run the narrowing cleanup for a refused intent.
            if state == "refused" {
                return Ok(());
            }
            if let (Some(row_key), Some(action_id)) = (&row_key, &action_id) {
                // The signed removal ends the same action for good, whoever asked for it.
                self.tx.execute(
                    "DELETE FROM fleet_local_action_removals
                     WHERE grant_id = ?1 AND row_key = ?2 AND action_id = ?3",
                    params![grant_id, row_key, action_id],
                )?;
                return Ok(());
            }
            // A signed intent can discharge its own narrowing, but cannot undo
            // another application's narrowing of a still-accepted pair.
            for grant_id in std::iter::once(&grant_id).chain(&more_grants) {
                self.tx.execute(
                "DELETE FROM fleet_local_removals AS r
                 WHERE r.grant_id = ?1 AND (?2 IS NULL OR r.row_key = ?2)
                 AND NOT EXISTS (
                      SELECT 1 FROM grant_revoke_narrowed_pairs p
                      JOIN grant_revoke_applications a USING (account, revoke_id)
                      JOIN fleet_accepted_grants g ON g.fleet_id = p.fleet_id AND g.grant_id = p.grant_id
                      WHERE p.grant_id = r.grant_id AND p.row_key = r.row_key
                      AND (p.fleet_id != ?3 OR ?4 != 'reviewed' OR a.intent_record_id IS NOT ?5)
                 )",
                params![grant_id, row_key, fleet, kind, record_id],
            )?;
            }
        }
        Ok(())
    }

    /// Queue a machine-only durable removal, reusing only an open local intent with
    /// the identical scope. `false` means an incompatible intent occupies the slot.
    pub(in crate::store) fn queue_durable_local_revoke(
        &self,
        fleet: &str,
        grant_id: &str,
        (row_key, action_id): (&str, Option<&str>),
        whole_grant: bool,
        machine: &str,
        now: u64,
    ) -> rusqlite::Result<bool> {
        let cancel_row = (!whole_grant).then_some(row_key);
        let occupied = self
            .tx
            .query_row(
                "SELECT fleet_id, state, machine_id, computers FROM fleet_local_revoke_intents
             WHERE kind = 'local' AND grant_id = ?1 AND row_key IS ?2 AND state != 'refused'
             AND action_id IS ?4 AND (row_key IS NOT NULL OR fleet_id = ?3)",
                params![grant_id, cancel_row, fleet, action_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                },
            )
            .optional()?;
        if let Some((existing_fleet, state, bound_machine, scope)) = occupied {
            let same_scope = match (state.as_str(), bound_machine.as_deref(), scope.as_deref()) {
                ("unbuilt", None, None) => true,
                ("unsent" | "accepted", Some(bound), Some(scope)) => {
                    bound == machine
                        && serde_json::from_str::<Vec<String>>(scope)
                            .is_ok_and(|computers| computers == [machine])
                }
                _ => false,
            };
            if existing_fleet != fleet || !same_scope {
                return Ok(false);
            }
        } else {
            let intent = Intent::new(grant_id, cancel_row, now)?.for_action(action_id);
            intent.insert(self, fleet, Some(machine), &[row_key.to_owned()])?;
        }
        self.narrow_durable(grant_id, row_key, action_id)?;
        Ok(true)
    }

    /// Take a row, or one action of it, out of a grant here for a removal event.
    pub(in crate::store) fn narrow_durable(
        &self,
        grant_id: &str,
        row_key: &str,
        action_id: Option<&str>,
    ) -> rusqlite::Result<()> {
        match action_id {
            Some(action_id) => self.narrow_local_action(grant_id, row_key, action_id, true),
            None => self
                .narrow_durable_local_pair(grant_id, row_key)
                .map(|_| ()),
        }
    }

    fn narrow_local_action(
        &self,
        grant_id: &str,
        row_key: &str,
        action_id: &str,
        durable: bool,
    ) -> rusqlite::Result<()> {
        self.tx
            .execute(
                "INSERT INTO fleet_local_action_removals (grant_id, row_key, action_id, durable)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(grant_id, row_key, action_id)
                 DO UPDATE SET durable = max(durable, excluded.durable)",
                params![grant_id, row_key, action_id, durable],
            )
            .map(|_| ())
    }

    pub(in crate::store) fn narrow_durable_local_pair(
        &self,
        grant_id: &str,
        row_key: &str,
    ) -> rusqlite::Result<bool> {
        self.tx
            .execute(
                "INSERT INTO fleet_local_removals (grant_id, row_key) VALUES (?1, ?2)
             ON CONFLICT(grant_id, row_key) DO NOTHING",
                params![grant_id, row_key],
            )
            .map(|changed| changed != 0)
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
        let intent = Intent::with_id(&record_id, grant_id, None, now);
        if open {
            for row_key in rows {
                self.tx.execute(
                    "INSERT OR IGNORE INTO fleet_local_removals (grant_id, row_key) VALUES (?1, ?2)",
                    params![grant_id, row_key],
                )?;
            }
            return Ok(());
        }
        intent.insert(self, fleet, machine, rows)
    }

    /// Remove the bot's row in every grant that has it, or only the surviving actions of
    /// a separately listed group.
    pub(crate) fn revoke_local_fleet_row(
        &self,
        id: &str,
        machine: Option<&str>,
        now: u64,
    ) -> rusqlite::Result<Option<Vec<String>>> {
        let Some(FleetPermissionTarget::Row { row_key, group }) = fleet_permission_target(id)
        else {
            return Ok(None);
        };
        let fleet = self.current_fleet()?;
        let mut removed = false;
        let mut ended = std::collections::BTreeSet::new();
        for pair in fleet_inventory(self, now)? {
            if pair.row.row_key != row_key {
                continue;
            }
            let mut removed_from_pair = false;
            for action in permission_cancel_actions(group) {
                if action.is_some_and(|id| !pair.row.actions.iter().any(|given| given.id == id)) {
                    continue;
                }
                let intent = Intent::new(&pair.key.id, Some(row_key), now)?.for_action(action);
                intent.insert(self, &fleet, machine, &[row_key.to_owned()])?;
                removed_from_pair = true;
            }
            if removed_from_pair {
                if let Some(group) = group {
                    remember_removed_group(self.tx, &pair.row, group)?;
                } else {
                    // Report what this transaction removed, not what an earlier list showed.
                    // Several actions or grants can contribute to one extra permission.
                    ended.extend(
                        pair.row
                            .actions
                            .iter()
                            .filter_map(|action| SplitPermissionGroup::for_action(&action.id)),
                    );
                }
                removed = true;
            }
        }
        Ok(removed.then(|| {
            ended
                .into_iter()
                .map(|g| g.permission_id(row_key))
                .collect()
        }))
    }

    fn prepare_local_revokes(&self, machine: &str) -> rusqlite::Result<()> {
        let fleet = self.current_fleet()?;
        let held = StandingHold::read(self.tx)?
            .is_some_and(|hold| hold.fleet.as_deref() == Some(fleet.as_str()));
        self.readdress_off_target_removals(&fleet, held)?;
        let mut stmt = self.tx.prepare(
            "SELECT rowid, record_id, grant_id, row_key, issued_at_ms, action_id, more_grants
             FROM fleet_local_revoke_intents WHERE fleet_id = ?1 AND kind = 'local' AND (
                 state = 'unbuilt' OR (?2 AND state = 'refused' AND machine_id IS NULL
                     AND record IS NULL AND computers IS NULL))",
        )?;
        let unbuilt = stmt
            .query_map(params![fleet, held], |row| {
                let id = row.get::<_, String>(1);
                let data = (|| {
                    Ok(Intent {
                        record_id: id.as_ref().map_err(|_| invalid_stored_value())?.clone(),
                        grant_id: row.get(2)?,
                        row_key: row.get(3)?,
                        issued_at_ms: get_sql_uint(row, 4)?,
                        action_id: row.get(5)?,
                        more_grants: more_grants(row.get(6)?)?,
                    })
                })();
                Ok((row.get::<_, i64>(0)?, id.ok(), data))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (rowid, id, intent) in unbuilt {
            let intent = match intent {
                Ok(intent) => intent,
                Err(error) if is_invalid_stored_value(&error) => {
                    self.store
                        .warn_bad_revoke_intent(false, rowid, id.as_deref());
                    continue;
                }
                Err(error) => return Err(error),
            };
            let (record, digest) = match intent.build(&fleet, machine) {
                Ok(built) => built,
                Err(rusqlite::Error::InvalidQuery) => {
                    self.store
                        .warn_bad_revoke_intent(false, rowid, id.as_deref());
                    continue;
                }
                Err(error) => return Err(error),
            };
            self.tx.execute(
                "UPDATE fleet_local_revoke_intents SET machine_id = ?2, record = ?3,
                 record_digest = ?4, computers = json_array(?2),
                 state = CASE WHEN state = 'unbuilt' THEN 'unsent' ELSE state END
                 WHERE record_id = ?1",
                params![intent.record_id, machine, record, digest],
            )?;
        }
        // A refused intent can outlive its removal. If the person revoked the pair
        // again, its newest intent owns the new removal.
        self.tx.execute(
            "DELETE FROM fleet_local_removals AS r WHERE (r.grant_id, r.row_key) IN (
                 SELECT i.grant_id, i.row_key FROM fleet_local_revoke_intents i
                 WHERE i.machine_id != ?1 AND i.state != 'signed' AND i.action_id IS NULL
                 AND NOT EXISTS (SELECT 1 FROM fleet_local_revoke_intents newer
                     WHERE newer.grant_id = i.grant_id AND newer.row_key = i.row_key
                     AND newer.action_id IS NULL AND newer.rowid > i.rowid)
              ) AND NOT EXISTS (
                 SELECT 1 FROM grant_revoke_narrowed_pairs p
                 JOIN fleet_accepted_grants g ON g.fleet_id = p.fleet_id AND g.grant_id = p.grant_id
                 WHERE p.grant_id = r.grant_id AND p.row_key = r.row_key
              )",
            [machine],
        )?;
        self.tx.execute(
            "DELETE FROM fleet_local_action_removals
             WHERE durable = 0 AND (grant_id, row_key, action_id) IN (
                 SELECT i.grant_id, i.row_key, i.action_id FROM fleet_local_revoke_intents i
                 WHERE i.machine_id != ?1 AND i.state != 'signed'
                 AND NOT EXISTS (SELECT 1 FROM fleet_local_revoke_intents newer
                     WHERE newer.grant_id = i.grant_id AND newer.row_key = i.row_key
                     AND newer.action_id = i.action_id AND newer.rowid > i.rowid))",
            [machine],
        )?;
        self.tx.execute(
            "UPDATE fleet_local_revoke_intents SET state = 'refused', refused = 1,
               refusal_cause = CASE WHEN kind = 'reviewed' THEN COALESCE(refusal_cause,
                   CASE WHEN fleet_id != ?2 THEN 'fleet_changed' ELSE 'machine_changed' END)
                 ELSE refusal_cause END
             WHERE machine_id != ?1 AND state IN ('unsent', 'accepted')",
            params![machine, fleet],
        )?;
        Ok(())
    }
}
