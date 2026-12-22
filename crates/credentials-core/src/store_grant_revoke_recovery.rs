use rusqlite::{params, types::Type, Error, Transaction};

use super::{
    intents::{invalid_stored_value, Evidence, FleetRevokeFailure},
    reviewed, ConfirmationBody, GrantRevokeRequest, ReviewedGrantRevoke, RevokeOutcome,
};
use crate::{recovery::RecoveryRowError, MODULE_ID};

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
    finalize_pending(tx).map_err(|error| {
        if super::intents::is_invalid_stored_value(&error) {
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

fn finalize_pending(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    let mut stmt = tx.prepare(
        "SELECT a.account, a.revoke_id, a.target_module, a.target_grant_id, a.requested_at_ms,
             a.reported_granted_at_ms, a.reviewed_fleet_id, a.reviewed_grant_id, a.reviewed_row_key,
             a.bound_fleet_id, a.outcome, a.applied_at_ms
         FROM grant_revoke_applications a
         WHERE (a.intent_record_id IS NOT NULL
             OR (a.reviewed_grant_id IS NOT NULL AND a.outcome IS NOT NULL))
         AND NOT EXISTS (SELECT 1 FROM grant_revoke_confirmations c
             WHERE c.account = a.account AND c.revoke_id = a.revoke_id)",
    )?;
    let pending = stmt.query_map([], |row| {
        Ok(Pending {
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
    })?;
    let pending = pending.collect::<rusqlite::Result<Vec<_>>>()?;
    for application in pending {
        application.finalize(tx)?;
    }
    Ok(())
}

impl Pending {
    fn finalize(&self, tx: &Transaction<'_>) -> rusqlite::Result<()> {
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
        let evidence = intent.evidence(tx)?;
        let reset = FleetRevokeFailure {
            code: "recovery_reset",
        };
        let (fleet_revoke, fleet_error) = match &evidence {
            Evidence::Proof(proof) => (Some(proof), None),
            Evidence::Failure(failure) => (None, Some(failure)),
            Evidence::Pending => (None, Some(&reset)),
        };
        tx.execute(
            "UPDATE grant_revoke_applications SET recovery_finalized = 1, fleet_error = ?3
             WHERE account = ?1 AND revoke_id = ?2",
            params![
                self.account,
                self.revoke_id,
                fleet_error.map(|failure| failure.code)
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
