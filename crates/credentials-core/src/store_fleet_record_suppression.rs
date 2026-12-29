use cingulate_grant::GrantPayload;
use rusqlite::params;

use super::{AcceptedGrant, FleetRecordTransaction};

impl FleetRecordTransaction<'_, '_> {
    /// A checked identity takes precedence over any unchecked copy, across fleets.
    pub(super) fn checked_grant_id(&self, id: &str) -> rusqlite::Result<bool> {
        let verified: bool = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM first_verified_fleet WHERE grant_id = ?1)",
            [id],
            |row| row.get(0),
        )?;
        Ok(verified || self.reserved_digest(id)?.is_some() || self.has_inert_grant_id(id)?)
    }

    /// Remember the verified fleet even if the pair will be held, refused, or kept inert.
    pub(crate) fn remember_verified_grant(
        &self,
        grant_id: &str,
        fleet: &str,
        payload: &GrantPayload,
    ) -> rusqlite::Result<()> {
        let mut remember = self.tx.prepare(
            "INSERT INTO first_verified_fleet (grant_id, row_key, fleet_id) VALUES (?1, ?2, ?3)
             ON CONFLICT(grant_id, row_key) DO NOTHING",
        )?;
        let mut bind = self.tx.prepare(
            "UPDATE grant_revoke_applications SET suppression_fleet_id = (
                 SELECT fleet_id FROM first_verified_fleet WHERE grant_id = ?1 AND row_key = ?2
             ) WHERE suppression = 1 AND reviewed_grant_id = ?1 AND reviewed_row_key = ?2
                 AND suppression_fleet_id IS NULL",
        )?;
        for row in payload.rows() {
            remember.execute(params![grant_id, row.row_key(), fleet])?;
            bind.execute(params![grant_id, row.row_key()])?;
        }
        Ok(())
    }

    /// Accepting the same pair is not a regrant, even after recovery clears local removals.
    /// Confirmations are scoped to a bus account; suppression applies throughout the store.
    pub(crate) fn suppress_accepted_grant(&self, grant: &AcceptedGrant) -> rusqlite::Result<()> {
        let mut record = self.tx.prepare(
            "INSERT INTO grant_revoke_narrowed_pairs (account, revoke_id, fleet_id, grant_id, row_key)
             SELECT account, revoke_id, ?1, ?2, ?3 FROM grant_revoke_applications
             WHERE suppression = 1 AND suppression_fleet_id = ?1
                 AND reviewed_grant_id = ?2 AND reviewed_row_key = ?3
             ON CONFLICT(account, revoke_id, fleet_id, grant_id, row_key) DO NOTHING",
        )?;
        let mut was_narrowed = self.tx.prepare(
            "SELECT EXISTS (SELECT 1 FROM grant_revoke_narrowed_pairs
                WHERE fleet_id = ?1 AND grant_id = ?2 AND row_key = ?3)",
        )?;
        for row in &grant.rows {
            let pair = params![grant.fleet_id, grant.key.id, row.row_key];
            if record.execute(pair)? != 0 || was_narrowed.query_row(pair, |r| r.get(0))? {
                self.narrow_durable_local_pair(&grant.key.id, &row.row_key)?;
            }
        }
        Ok(())
    }
}
