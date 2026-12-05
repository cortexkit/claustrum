//! Read and update the sealed profile observation for a long-lived login.

use super::*;
use crate::plan_detection::DetectedPlan;

/// A pre-request snapshot. The response may only change the row this token came from.
pub struct LongLivedPlanProbe {
    credential_id: String,
    incarnation: String,
    record: VaultRecord,
}

impl LongLivedPlanProbe {
    pub fn access_token(&self) -> &str {
        // The constructor admits only long-lived OAuth records.
        self.record.oauth.as_ref().unwrap().access_token.expose()
    }
}

impl EncryptedStore {
    /// Enumerate candidate ids without opening secrets. Legacy long-lived logins may
    /// not have an end-date row yet, so only the sealed record can decide eligibility.
    pub fn active_plan_probe_ids(&self) -> Result<Vec<String>, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            let mut query = conn.prepare(
                "SELECT credential_id FROM credentials WHERE state = 'active' ORDER BY credential_id",
            )?;
            let rows = query.query_map([], |row| row.get(0))?;
            rows.collect()
        })?)
    }

    /// Open an active local snapshot without quarantining it or consuming a pending
    /// auth report. The regular credential read owns those lifecycle transitions.
    pub fn long_lived_plan_probe(
        &self,
        credential_id: &str,
    ) -> Result<Option<LongLivedPlanProbe>, StoreOpError> {
        let row: Option<(String, u64, Vec<u8>)> = self.store.with_read(|conn| {
            conn.query_row(
                "SELECT incarnation, record_version, envelope FROM credentials \
                 WHERE credential_id = ?1 AND state = 'active'",
                [credential_id],
                |row| Ok((row.get(0)?, get_sql_uint(row, 1)?, row.get(2)?)),
            )
            .optional()
        })?;
        let Some((incarnation, record_version, blob)) = row else {
            return Ok(None);
        };
        let binding = RecordBinding {
            credential_id,
            record_version,
        };
        let plaintext =
            open_credential_envelope(&self.key, &blob, &binding).map_err(StoreOpError::Decrypt)?;
        let record = VaultRecord::decode(&plaintext)
            .map_err(|_| StoreOpError::Corrupt("invalid credential record".into()))?;
        if record.record_version != record_version {
            return Err(StoreOpError::Corrupt("credential version mismatch".into()));
        }
        Ok(record.is_long_lived().then(|| LongLivedPlanProbe {
            credential_id: credential_id.into(),
            incarnation,
            record,
        }))
    }

    /// Seal only a changed plan, keeping the token, identity and lifecycle state.
    /// The plan, end date and audit row commit together or not at all.
    pub fn commit_long_lived_plan(
        &self,
        probe: LongLivedPlanProbe,
        plan: DetectedPlan,
    ) -> Result<bool, StoreOpError> {
        let LongLivedPlanProbe {
            credential_id,
            incarnation,
            record,
        } = probe;
        let previous = record.detected_plan.as_ref();
        if previous.and_then(|plan| plan.tier.as_ref()) == plan.tier.as_ref()
            && previous.and_then(|plan| plan.raw.as_ref()) == plan.raw.as_ref()
        {
            return Ok(false);
        }
        let mut updated = record.clone();
        updated.detected_plan = Some(plan);
        retain_detected_plan(&mut updated, Some(&record));
        updated.record_version = record.record_version.saturating_add(1);
        let blob = self.seal_record(&credential_id, &updated)?;
        let changed = self.fenced_write(|tx| {
            // Report and lifecycle writes need not bump the version. Require active
            // explicitly, and leave stale_pending for the next credential read.
            let changed = tx.execute(
                "UPDATE credentials SET record_version = ?2, key_id = ?3, envelope = ?4, \
                     updated_at_ms = ?5 WHERE credential_id = ?1 AND record_version = ?6 \
                     AND incarnation = ?7 AND state = 'active'",
                rusqlite::params![
                    credential_id,
                    sql_i64(updated.record_version)?,
                    self.key_id.to_hex(),
                    blob,
                    now_ms(),
                    sql_i64(record.record_version)?,
                    incarnation,
                ],
            )?;
            if changed == 0 {
                return Ok(false);
            }
            write_token_end_tx(tx, &credential_id, &updated)?;
            append_audit_tx(
                tx,
                &self.audit_key,
                &AuditRecord {
                    op: AuditOp::DetectedPlan,
                    credential_id: Some(credential_id),
                    payload_hash: Some(hex32(&audit::payload_fingerprint(
                        &self.audit_key,
                        updated.payload.expose(),
                    ))),
                    actor: "daemon".into(),
                    alarm: None,
                },
            )?;
            Ok(true)
        })?;
        changed.then_some(true).ok_or(StoreOpError::CasMismatch)
    }
}
