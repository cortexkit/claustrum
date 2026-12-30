use rusqlite::{params, types::Type, Connection, Error, OptionalExtension, Row, Transaction};

use super::{
    intents::{
        invalid_stored_value, is_invalid_stored_value, Evidence, FleetRevokeFailure, StoredIntent,
    },
    reviewed, ConfirmationBody, GrantRevokeRequest, ReviewedGrantRevoke, RevokeOutcome,
};
use crate::{
    recovery::RecoveryRowError, store::fleet_records::FleetRecordTransaction, EncryptedStore,
    StoreOpError, MODULE_ID,
};

const PENDING: &str = "(a.intent_record_id IS NOT NULL
    OR (a.reviewed_grant_id IS NOT NULL AND a.outcome IS NOT NULL))
    AND NOT EXISTS (SELECT 1 FROM grant_revoke_confirmations c
        WHERE c.account = a.account AND c.revoke_id = a.revoke_id)";
const APPLICATION: &str = "a.account, a.revoke_id, a.target_module, a.target_grant_id,
    a.requested_at_ms, a.reported_granted_at_ms, a.reviewed_fleet_id, a.reviewed_grant_id,
    a.reviewed_row_key, a.bound_fleet_id, a.outcome, a.applied_at_ms";

struct Pending {
    account: String,
    revoke_id: String,
    module: String,
    grant: String,
    requested_at_ms: i64,
    granted_at_ms: Option<i64>,
    reviewed_fleet: Option<String>,
    reviewed_grant: String,
    reviewed_row: String,
    bound_fleet: String,
    outcome: String,
    applied_at_ms: i64,
}

pub(in crate::store) fn finalize_before_recovery(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    let finalize = || {
        for id in pending_ids(tx)? {
            if let Some(application) = Pending::load(tx, id)? {
                application.finalize(tx, None)?;
            }
        }
        Ok(())
    };
    finalize().map_err(|error| {
        if is_invalid_stored_value(&error) {
            Error::FromSqlConversionFailure(
                0,
                Type::Blob,
                Box::new(RecoveryRowError::FleetRevokeIntegrity),
            )
        } else {
            error
        }
    })
}

fn pending_ids(conn: &Connection) -> rusqlite::Result<Vec<i64>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT a.rowid FROM grant_revoke_applications a WHERE {PENDING} ORDER BY a.rowid"
    ))?;
    let ids = stmt.query_map([], |row| row.get(0))?;
    ids.collect()
}

impl EncryptedStore {
    /// Wait for a committed change that may settle a pending reviewed application.
    pub async fn grant_revoke_finalization_ready(&self) {
        self.grant_revoke_finalization_ready.notified().await;
    }

    /// Conclude reviewed removals without waiting for the bus to redeliver them. Each
    /// application is handled in its own transaction so corrupt evidence cannot block its neighbors.
    pub fn finalize_pending_grant_revokes(&self) -> Result<(), StoreOpError> {
        for id in self.store.with_conn(pending_ids)? {
            let _ = self.fenced_write_or_rollback(|tx| {
                let fleet = FleetRecordTransaction::for_read(tx, self).current_fleet()?;
                let result = (|| {
                    let Some(application) = Pending::load(tx, id)? else {
                        return Ok(());
                    };
                    application.finalize(tx, Some(&fleet))
                })();
                // Validation precedes all writes. The reader reports the integrity
                // rejection once on each broker delivery, not on every idle scan.
                super::reviewed_result(result)
            })?;
        }
        Ok(())
    }
}

pub(in crate::store) fn validate_reviewed_submission(
    tx: &Transaction<'_>,
    record_id: &str,
    replay: bool,
) -> rusqlite::Result<bool> {
    let mut stmt = tx.prepare(&format!(
        "SELECT {APPLICATION} FROM grant_revoke_applications a WHERE a.intent_record_id = ?1"
    ))?;
    let mut rows = stmt.query([record_id])?;
    let mut evidence = None;
    while let Some(row) = rows.next()? {
        let application = Pending::read(row)?;
        let (_, _, intent) = application.validate(tx)?;
        if evidence.is_none() {
            evidence = Some(intent.evidence(tx)?);
        }
    }
    match evidence {
        None => Err(invalid_stored_value()),
        Some(evidence) => Ok(replay || matches!(evidence, Evidence::Pending)),
    }
}

impl Pending {
    fn load(tx: &Transaction<'_>, id: i64) -> rusqlite::Result<Option<Self>> {
        tx.query_row(
            &format!("SELECT {APPLICATION} FROM grant_revoke_applications a WHERE a.rowid = ?1 AND {PENDING}"),
            [id],
            Self::read,
        ).optional()
    }

    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            account: row.get(0)?,
            revoke_id: row.get(1)?,
            module: row.get(2)?,
            grant: row.get(3)?,
            requested_at_ms: row.get(4)?,
            granted_at_ms: row.get(5)?,
            reviewed_fleet: row.get(6)?,
            reviewed_grant: row.get(7)?,
            reviewed_row: row.get(8)?,
            bound_fleet: row.get(9)?,
            outcome: row.get(10)?,
            applied_at_ms: row.get(11)?,
        })
    }

    fn validate(
        &self,
        tx: &Transaction<'_>,
    ) -> rusqlite::Result<(GrantRevokeRequest<'_>, RevokeOutcome, StoredIntent)> {
        let request = GrantRevokeRequest {
            account: &self.account,
            revoke_id: &self.revoke_id,
            module: &self.module,
            grant_id: &self.grant,
            granted_at_ms: self.granted_at_ms,
            requested_at_ms: self.requested_at_ms,
            device_checked: false, // Device check state does not enter the confirmation identity.
            fleet: Some(ReviewedGrantRevoke {
                grant_id: &self.reviewed_grant,
                row_key: &self.reviewed_row,
                fleet_id: self.reviewed_fleet.as_deref(),
            }),
        };
        let outcome = RevokeOutcome::parse(&self.outcome)
            .filter(|outcome| matches!(outcome, RevokeOutcome::Revoked | RevokeOutcome::NotFound))
            .ok_or_else(invalid_stored_value)?;
        if request.module != MODULE_ID
            || super::fleet_permission_id(&self.reviewed_row) != self.grant
        {
            return Err(invalid_stored_value());
        }
        let intent = reviewed::validate_pending(tx, &request)?;
        Ok((request, outcome, intent))
    }

    fn finalize(&self, tx: &Transaction<'_>, current_fleet: Option<&str>) -> rusqlite::Result<()> {
        let (request, outcome, intent) = self.validate(tx)?;
        let evidence = intent.evidence(tx)?;
        let reset = FleetRevokeFailure {
            code: "recovery_reset",
        };
        let switched = FleetRevokeFailure {
            code: "fleet_changed",
        };
        let (fleet_revoke, fleet_error) = match &evidence {
            Evidence::Proof(proof) => (Some(proof), None),
            Evidence::Failure(failure) => (None, Some(failure)),
            Evidence::Pending => match current_fleet {
                None => (None, Some(&reset)),
                Some(fleet) if fleet != self.bound_fleet => {
                    tx.execute(
                        "UPDATE fleet_local_revoke_intents SET state = 'refused', refusal_cause = ?2
                         WHERE record_id = ?1",
                        params![intent.reference.record_id, switched.code],
                    )?;
                    (None, Some(&switched))
                }
                Some(_) => return Ok(()),
            },
        };
        tx.execute(
            "UPDATE grant_revoke_applications SET recovery_finalized = ?4, fleet_error = ?3
             WHERE account = ?1 AND revoke_id = ?2",
            params![
                self.account,
                self.revoke_id,
                fleet_error.map(|failure| failure.code),
                current_fleet.is_none()
            ],
        )?;
        request.write_confirmation(
            tx,
            ConfirmationBody {
                revoke_id: request.revoke_id,
                grant_id: request.grant_id,
                outcome,
                applied_at_ms: self.applied_at_ms,
                fleet_revoke,
                fleet_error,
            },
            Some(&self.bound_fleet),
            // A pending reviewed request is writing its first confirmation, not
            // replacing an earlier confirmation after a device check.
            0,
        )?;
        Ok(())
    }
}
