use cortexkit_fleet_records::{result::State, Cancel, Computers, Kind, Revoke, Signer};
use rusqlite::{params, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::store::GrantProvenance;

use super::{
    decode, encode, get_sql_optional_uint, get_sql_uint, sql_i64, FleetRecordTransaction,
    RecordAnswer, RecordKey, RecordPhase,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptedGrant {
    pub key: RecordKey,
    pub issuer: String,
    pub fleet_id: String,
    pub computers: Computers,
    pub issued_at_ms: u64,
    pub deliver_until_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub replaces: Vec<String>,
    pub accepted_at_ms: u64,
    pub display_mismatch: bool,
    pub rows: Vec<GrantRow>,
}

/// A permission for a time counts only from about its beginning. If the clock was ahead when
/// it was given and has been set back since, its end lies too far away, and it would last
/// longer than the person allowed. A little more than the five minutes that a signed record
/// may be dated ahead.
pub(crate) const TIMED_START_GRACE_MS: i64 = 10 * 60 * 1_000;

impl AcceptedGrant {
    pub(crate) fn outside_clock_window(&self, now: u64) -> bool {
        self.expires_at_ms.is_some_and(|end| {
            now >= end || self.issued_at_ms > now.saturating_add(TIMED_START_GRACE_MS as u64)
        })
    }

    /// Whether this permission serves nothing at `now` because of its time.
    pub(crate) fn out_of_time(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        now: u64,
    ) -> rusqlite::Result<bool> {
        Ok(self.outside_clock_window(now) || self.before_strict_start(tx, now)?)
    }

    /// A press-timed hour isn't live before its signed start, even if it is already accepted.
    /// This does not affect whether the accepted record can be revoked.
    pub(crate) fn before_strict_start(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        now: u64,
    ) -> rusqlite::Result<bool> {
        if self.expires_at_ms.is_none() || now >= self.issued_at_ms {
            return Ok(false);
        }
        tx.has_strict_secret_grant_start(&self.key)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantRow {
    pub row_key: String,
    /// Validated holder, subject and resource as serialized by `cingulate-grant`.
    pub holder: Value,
    pub subject: Value,
    pub resource: Value,
    pub actions: Vec<StoredAction>,
    pub groups: Vec<StoredGroup>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoredAction {
    pub id: String,
    pub definition_digest: String,
    pub label: String,
    pub effect: String,
    pub checked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoredGroup {
    pub id: String,
    pub digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordRemoval {
    pub key: RecordKey,
    pub fleet_id: String,
    pub computers: Computers,
    pub cancels: Vec<Cancel>,
    pub issued_at_ms: u64,
    pub signer: Signer,
}

impl FleetRecordTransaction<'_, '_> {
    pub fn accept_grant(
        &self,
        grant: &AcceptedGrant,
        hash: &str,
        answer: &RecordAnswer,
    ) -> rusqlite::Result<bool> {
        // A verified device signature establishes authority, not the approval route.
        if !self.accept_bot_grant(grant, hash, answer, GrantProvenance::LegacyUnproved)? {
            return Ok(false);
        }
        self.suppress_accepted_grant(grant)?;
        Ok(true)
    }

    fn accept_bot_grant(
        &self,
        grant: &AcceptedGrant,
        hash: &str,
        answer: &RecordAnswer,
        provenance: GrantProvenance,
    ) -> rusqlite::Result<bool> {
        if !self.insert_accepted_grant(grant, hash, answer, provenance)? {
            return Ok(false);
        }
        crate::store::bot_grant_proposals::settle_proposal_record(
            self.tx,
            &grant.key,
            true,
            sql_i64(grant.accepted_at_ms)?,
        )?;
        self.discard_other_digests(&grant.key)?;
        Ok(true)
    }

    pub(super) fn insert_accepted_grant(
        &self,
        grant: &AcceptedGrant,
        hash: &str,
        answer: &RecordAnswer,
        provenance: GrantProvenance,
    ) -> rusqlite::Result<bool> {
        let key = &grant.key;
        if !self.can_reserve(key, Kind::Grant, &grant.fleet_id)?
            || !self.settle(key, hash, "accepted", answer)?
        {
            return Ok(false);
        }
        self.tx.execute(
            "INSERT INTO fleet_accepted_grants (grant_id, record_digest, issuer, fleet_id, computers, \
                 issued_at_ms, deliver_until_ms, expires_at_ms, replaces, accepted_at_ms, display_mismatch, provenance) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![key.id, key.digest, grant.issuer, grant.fleet_id, encode(&grant.computers)?,
                    sql_i64(grant.issued_at_ms)?, sql_i64(grant.deliver_until_ms)?,
                    grant.expires_at_ms.map(sql_i64).transpose()?, encode(&grant.replaces)?,
                     sql_i64(grant.accepted_at_ms)?, grant.display_mismatch, provenance.as_str()],
        )?;
        for row in &grant.rows {
            self.tx.execute(
                "INSERT INTO fleet_grant_rows (grant_id, row_key, holder, subject, resource, actions, groups) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![key.id, row.row_key, encode(&row.holder)?, encode(&row.subject)?,
                        encode(&row.resource)?, encode(&row.actions)?, encode(&row.groups)?],
            )?;
        }
        self.forget_recovered_grant(key)?;
        Ok(true)
    }

    pub fn accept_revoke(
        &self,
        revoke: &Revoke,
        digest: &str,
        hash: &str,
        signer: &Signer,
        answer: &RecordAnswer,
    ) -> rusqlite::Result<bool> {
        let key = RecordKey {
            id: revoke.id.clone(),
            digest: digest.into(),
        };
        if !self.can_reserve(&key, Kind::Revoke, &revoke.fleet_id)?
            || !self.settle(&key, hash, "accepted", answer)?
        {
            return Ok(false);
        }
        self.insert_removal(&RecordRemoval {
            key,
            fleet_id: revoke.fleet_id.clone(),
            computers: revoke.computers.clone(),
            cancels: revoke.cancels.clone(),
            issued_at_ms: revoke.issued_at_ms,
            signer: signer.clone(),
        })?;
        Ok(true)
    }

    /// Finalize a grant that verified except for its delivery window. Only
    /// a non-empty `replaces` creates a removal and reserves the id.
    pub fn end_grant_window(
        &self,
        grant: &AcceptedGrant,
        hash: &str,
        signer: &Signer,
    ) -> rusqlite::Result<bool> {
        let key = &grant.key;
        if !self.can_reserve(key, Kind::Grant, &grant.fleet_id)?
            || !self.finalize(
                key,
                hash,
                &RecordAnswer {
                    state: State::Refused,
                    reason: Some("window_ended".into()),
                    superseded_by: None,
                },
            )?
        {
            return Ok(false);
        }
        if !grant.replaces.is_empty() {
            // A direct target is removed even if its clock made it look newer.
            // effective() applies the issued-before rule to its descendants.
            self.insert_removal(&RecordRemoval {
                key: key.clone(),
                fleet_id: grant.fleet_id.clone(),
                computers: grant.computers.clone(),
                cancels: grant
                    .replaces
                    .iter()
                    .map(|id| Cancel::Grant {
                        grant_id: id.clone(),
                        row_key: None,
                        action_id: None,
                    })
                    .collect(),
                issued_at_ms: grant.issued_at_ms,
                signer: signer.clone(),
            })?;
        }
        Ok(true)
    }

    fn can_reserve(&self, key: &RecordKey, kind: Kind, fleet_id: &str) -> rusqlite::Result<bool> {
        Ok(self.reserved_digest(&key.id)?.is_none()
            && self.held(key)?.is_some_and(|record| {
                record.phase == RecordPhase::Held
                    && record.header.kind == kind
                    && record.header.fleet_id == fleet_id
            }))
    }

    fn insert_removal(&self, removal: &RecordRemoval) -> rusqlite::Result<()> {
        let key = &removal.key;
        self.tx.execute(
            "INSERT INTO fleet_record_removals (revoke_id, record_digest, fleet_id, computers, cancels, issued_at_ms, signer) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![key.id, key.digest, removal.fleet_id, encode(&removal.computers)?, encode(&removal.cancels)?,
                    sql_i64(removal.issued_at_ms)?, encode(&removal.signer)?],
        )?;
        self.discard_other_digests(key)
    }

    pub fn accepted_grants(&self, fleet_id: &str) -> rusqlite::Result<Vec<AcceptedGrant>> {
        Self::read_accepted_grants(self.tx, "fleet_id = ?1 ORDER BY grant_id", [fleet_id])
    }

    /// Read only records containing the exact accepted pair, even in a previous fleet.
    pub(in crate::store) fn accepted_revoke_pair(
        tx: &Transaction<'_>,
        grant_id: &str,
        row_key: &str,
    ) -> rusqlite::Result<Vec<AcceptedGrant>> {
        Self::read_accepted_grants(
            tx,
            "grant_id = ?1 AND EXISTS (SELECT 1 FROM fleet_grant_rows r
              WHERE r.grant_id = g.grant_id AND r.row_key = ?2)",
            [grant_id, row_key],
        )
    }

    fn read_accepted_grants(
        tx: &Transaction<'_>,
        predicate: &str,
        params: impl rusqlite::Params,
    ) -> rusqlite::Result<Vec<AcceptedGrant>> {
        let mut stmt = tx.prepare(&format!(
            "SELECT grant_id, record_digest, issuer, fleet_id, computers, issued_at_ms, deliver_until_ms, \
                    expires_at_ms, replaces, accepted_at_ms, display_mismatch \
             FROM fleet_accepted_grants g WHERE {predicate}",
        ))?;
        let grants = stmt.query_map(params, |row| {
            Ok(AcceptedGrant {
                key: RecordKey {
                    id: row.get(0)?,
                    digest: row.get(1)?,
                },
                issuer: row.get(2)?,
                fleet_id: row.get(3)?,
                computers: decode(row, 4)?,
                issued_at_ms: get_sql_uint(row, 5)?,
                deliver_until_ms: get_sql_uint(row, 6)?,
                expires_at_ms: get_sql_optional_uint(row, 7)?,
                replaces: decode(row, 8)?,
                accepted_at_ms: get_sql_uint(row, 9)?,
                display_mismatch: row.get(10)?,
                rows: Vec::new(),
            })
        })?;
        let mut read_rows = tx.prepare(
            "SELECT row_key, holder, subject, resource, actions, groups FROM fleet_grant_rows WHERE grant_id = ?1 ORDER BY row_key",
        )?;
        grants
            .map(|grant| {
                let mut grant = grant?;
                grant.rows = read_rows
                    .query_map([&grant.key.id], |row| {
                        Ok(GrantRow {
                            row_key: row.get(0)?,
                            holder: decode(row, 1)?,
                            subject: decode(row, 2)?,
                            resource: decode(row, 3)?,
                            actions: decode(row, 4)?,
                            groups: decode(row, 5)?,
                        })
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                Ok(grant)
            })
            .collect()
    }

    pub fn removals(&self, fleet_id: &str) -> rusqlite::Result<Vec<RecordRemoval>> {
        let mut stmt = self.tx.prepare(
            "SELECT revoke_id, record_digest, fleet_id, computers, cancels, issued_at_ms, signer \
             FROM fleet_record_removals WHERE fleet_id = ?1 ORDER BY revoke_id",
        )?;
        let rows = stmt.query_map([fleet_id], |row| {
            Ok(RecordRemoval {
                key: RecordKey {
                    id: row.get(0)?,
                    digest: row.get(1)?,
                },
                fleet_id: row.get(2)?,
                computers: decode(row, 3)?,
                cancels: decode(row, 4)?,
                issued_at_ms: get_sql_uint(row, 5)?,
                signer: decode(row, 6)?,
            })
        })?;
        rows.collect()
    }

    pub fn mark_display_mismatch(&self, key: &RecordKey) -> rusqlite::Result<()> {
        self.tx.execute(
            "UPDATE fleet_accepted_grants SET display_mismatch = 1 \
             WHERE grant_id = ?1 AND record_digest = ?2 AND display_mismatch = 0",
            params![key.id, key.digest],
        )?;
        Ok(())
    }

    pub fn mark_action_checked(
        &self,
        key: &RecordKey,
        row_key: &str,
        action_id: &str,
    ) -> rusqlite::Result<()> {
        let actions: Option<Vec<StoredAction>> = self
            .tx
            .query_row(
                "SELECT actions FROM fleet_grant_rows JOIN fleet_accepted_grants USING (grant_id) \
             WHERE grant_id = ?1 AND record_digest = ?2 AND row_key = ?3",
                params![key.id, key.digest, row_key],
                |row| decode(row, 0),
            )
            .optional()?;
        if let Some(mut actions) = actions {
            if let Some(action) = actions
                .iter_mut()
                .find(|action| action.id == action_id && !action.checked)
            {
                action.checked = true;
                self.tx.execute(
                    "UPDATE fleet_grant_rows SET actions = ?3 WHERE grant_id = ?1 AND row_key = ?2",
                    params![key.id, row_key, encode(&actions)?],
                )?;
            }
        }
        Ok(())
    }
}
