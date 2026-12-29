//! Read and update sealed Claude login metadata from a profile observation.

use super::credentials::{clear_plan_on_account_change_tx, same_record_account};
use super::*;
use crate::plan_detection::DetectedPlan;
use crate::record::ClaudeOrgIdentity;

/// A pre-request snapshot. The response may only change the row this token came from.
pub struct ClaudeProfileProbe {
    pub(crate) credential_id: String,
    pub(crate) incarnation: String,
    pub(crate) record: VaultRecord,
}

impl ClaudeProfileProbe {
    pub fn access_token(&self) -> &str {
        // The constructor admits only Claude OAuth records.
        self.record.oauth.as_ref().unwrap().access_token.expose()
    }

    pub fn identity(&self) -> &RecordIdentity {
        &self.record.identity
    }
}

impl EncryptedStore {
    /// Enumerate candidate ids without opening secrets. Legacy long-lived logins may
    /// not have an end-date row yet, so only the sealed record can decide eligibility.
    pub fn active_claude_profile_ids(&self) -> Result<Vec<String>, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            let mut query = conn.prepare(
                "SELECT credential_id FROM credentials WHERE state = 'active' \
                 AND credential_id GLOB 'oauth:anthropic*' ORDER BY credential_id",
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
    ) -> Result<Option<ClaudeProfileProbe>, StoreOpError> {
        Ok(self
            .claude_profile_probe(credential_id)?
            .filter(|probe| probe.record.is_long_lived()))
    }

    pub(crate) fn claude_profile_probe(
        &self,
        credential_id: &str,
    ) -> Result<Option<ClaudeProfileProbe>, StoreOpError> {
        // Only provider logins are eligible for a Claude profile probe.
        if self.replacement_pending() {
            return Ok(None);
        }
        // Unlike an ordinary credential read, this snapshot admits a provider call.
        // Order it with notice acceptance, but release the gate before any call.
        let _order = self.replacement.write_order.lock().unwrap();
        self.store.with_read(|tx| {
            let schema = read_schema_version(tx)?;
            let sign_in = if schema >= LOGIN_MOVES_SCHEMA_VERSION {
                super::login_moves::SIGN_IN_ID
            } else {
                "incarnation"
            };
            let row = tx
                .query_row(
                    &format!(
                        "SELECT incarnation, record_version, envelope, {sign_in} FROM credentials \
                         WHERE credential_id = ?1 AND state = 'active'"
                    ),
                    [credential_id],
                    |row| {
                        Ok((
                            row.get(0)?,
                            get_sql_uint(row, 1)?,
                            row.get::<_, Vec<u8>>(2)?,
                            row.get::<_, String>(3)?,
                        ))
                    },
                )
                .optional()?;
            let Some((incarnation, record_version, blob, sign_in_id)) = row else {
                return Ok(Ok(None));
            };
            let binding = RecordBinding {
                credential_id,
                record_version,
            };
            let plaintext = match open_credential_envelope(&self.key, &blob, &binding) {
                Ok(plaintext) => plaintext,
                Err(error) => return Ok(Err(StoreOpError::Decrypt(error))),
            };
            let Ok(record) = VaultRecord::decode(&plaintext) else {
                return Ok(Err(StoreOpError::Corrupt(
                    "invalid credential record".into(),
                )));
            };
            if record.record_version != record_version {
                return Ok(Err(StoreOpError::Corrupt(
                    "credential version mismatch".into(),
                )));
            }
            if !record.is_claude_login() || record.oauth.is_none() {
                return Ok(Ok(None));
            }
            let fingerprint = super::replacement::login_fingerprint(&self.audit_key, &record);
            if schema >= REPLACEMENT_SCHEMA_VERSION
                && self.replacement_blocks_tx(tx, Some(&sign_in_id), fingerprint.as_ref())?
            {
                return Ok(Ok(None));
            }
            Ok(Ok(Some(ClaudeProfileProbe {
                credential_id: credential_id.into(),
                incarnation,
                record,
            })))
        })?
    }

    pub fn commit_long_lived_plan(
        &self,
        probe: ClaudeProfileProbe,
        plan: DetectedPlan,
    ) -> Result<bool, StoreOpError> {
        self.commit_claude_profile(probe, None, Some(plan))
    }

    /// Seal only changed metadata; the write and its audit entries are atomic.
    pub fn commit_claude_profile(
        &self,
        probe: ClaudeProfileProbe,
        identity: Option<ClaudeOrgIdentity>,
        plan: Option<DetectedPlan>,
    ) -> Result<bool, StoreOpError> {
        let ClaudeProfileProbe {
            credential_id,
            incarnation,
            record,
        } = probe;
        let mut updated = record.clone();
        let identity_changed = match identity.map(|id| id.observe(&mut updated.identity)) {
            Some(Ok(changed)) => changed,
            Some(Err(_)) => return Ok(false),
            None => false,
        };
        let previous = record.detected_plan.as_ref();
        let plan = plan.filter(|plan| {
            previous.and_then(|plan| plan.tier.as_ref()) != plan.tier.as_ref()
                || previous.and_then(|plan| plan.raw.as_ref()) != plan.raw.as_ref()
                || (previous.is_some() && !same_record_account(&record, &updated))
        });
        let plan_changed = plan.is_some();
        if !identity_changed && !plan_changed {
            return Ok(false);
        }
        if plan_changed {
            updated.detected_plan = plan;
        }
        retain_detected_plan(&mut updated, Some(&record));
        updated.record_version = record.record_version.saturating_add(1);
        let blob = self.seal_record(&credential_id, &updated)?;
        let changed = self.fenced_write_or_refuse(|tx| {
            // The version that leaves is fixed when a login starts its way.
            if super::login_moves::check_not_leaving(tx, &credential_id)?.is_err() {
                return Ok(Ok(false));
            }
            let current: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1 \
                 AND record_version = ?2 AND incarnation = ?3)",
                rusqlite::params![credential_id, sql_i64(record.record_version)?, incarnation],
                |row| row.get(0),
            )?;
            if !current {
                return Ok(Ok(false));
            }
            let sign_in_id = self.replacement_sign_in_id(tx, &credential_id)?;
            if let Err(error) =
                self.check_replacement_login_write_tx(tx, &updated, sign_in_id.as_deref())?
            {
                return Ok(Err(error));
            }
            // Report and lifecycle writes need not bump the version. Require active
            // explicitly, and leave stale_pending for the next credential read.
            let changed = tx.execute(
                "UPDATE credentials SET record_version = ?2, key_id = ?3, envelope = ?4, \
                     updated_at_ms = ?5 WHERE credential_id = ?1 AND record_version = ?6 \
                           AND incarnation = ?7 AND state = 'active' \
                           AND NOT EXISTS (SELECT 1 FROM refresh_intent WHERE credential_id = ?1)",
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
                return Ok(Ok(false));
            }
            write_token_end_tx(tx, &credential_id, &updated)?;
            if identity_changed {
                self.audit_profile_identity_tx(tx, &credential_id, &record, &updated)?;
            }
            if plan_changed {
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
                        actor: "vault".into(),
                        alarm: None,
                    },
                )?;
            }
            Ok(Ok(true))
        })?;
        changed.then_some(true).ok_or(StoreOpError::CasMismatch)
    }

    pub(super) fn audit_profile_identity_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
        previous: &VaultRecord,
        updated: &VaultRecord,
    ) -> rusqlite::Result<()> {
        let ctx = AuditCtx::vault(AuditOp::SetIdentity);
        clear_plan_on_account_change_tx(
            tx,
            &self.audit_key,
            credential_id,
            Some(previous),
            updated,
            ctx,
        )?;
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: ctx.op,
                credential_id: Some(credential_id.to_owned()),
                payload_hash: Some(hex32(&audit::payload_fingerprint(
                    &self.audit_key,
                    updated.payload.expose(),
                ))),
                actor: ctx.actor.into(),
                alarm: ctx.alarm,
            },
        )?;
        Ok(())
    }
}
