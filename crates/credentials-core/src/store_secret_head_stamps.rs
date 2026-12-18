use super::{sql_i64, EncryptedStore, FleetRecordTransaction};
use crate::agent_secret::{AskingScope, SecretError};
use crate::fleet_record_guard::VerifiedAgentStamp;
use rusqlite::params;

impl EncryptedStore {
    /// Keep a head observation independently of the use result, including refusals.
    /// The caller must pass the original kind of a verified stamp from this computer.
    pub fn record_secret_head_stamp(
        &self,
        stamp: VerifiedAgentStamp<'_>,
    ) -> Result<(), SecretError> {
        let VerifiedAgentStamp::Head { scope, agent_id } = stamp else {
            return Ok(());
        };
        // Skip the write transaction on forwarded vaults. The insert also checks
        // the mode, so only fleet observations reach the map.
        let fleet = self
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT mode = 'fleet' FROM secret_permission_state WHERE singleton = 1",
                    [],
                    |row| row.get::<_, bool>(0),
                )
            })
            .map_err(|_| SecretError::StoreError)?;
        if !fleet {
            return Ok(());
        }
        self.fenced_write_with_change_count(
            |tx| {
                let changed = tx.execute(
                    "INSERT INTO secret_head_stamps (owner, scope_ref, highest_epoch, agent_id)
                     SELECT ?1, ?2, ?3, ?4 FROM secret_permission_state WHERE mode = 'fleet'
                     ON CONFLICT(owner, scope_ref) DO UPDATE SET
                         highest_epoch = excluded.highest_epoch, agent_id = excluded.agent_id
                     WHERE excluded.highest_epoch > highest_epoch OR
                           (excluded.highest_epoch = highest_epoch AND agent_id IS NOT excluded.agent_id)",
                    params![scope.owner, scope.scope_ref, sql_i64(scope.epoch)?, agent_id],
                )? != 0;
                Ok(((), changed))
            },
            |_| {},
        )
        .map_err(|_| SecretError::StoreError)
    }
}

impl FleetRecordTransaction<'_, '_> {
    pub(crate) fn secret_head_stamp_matches(
        &self,
        parent: &AskingScope,
        agent_id: &str,
    ) -> rusqlite::Result<bool> {
        self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM secret_head_stamps
             WHERE owner = ?1 AND scope_ref = ?2 AND highest_epoch = ?3 AND agent_id = ?4)",
            params![
                parent.owner,
                parent.scope_ref,
                sql_i64(parent.epoch)?,
                agent_id
            ],
            |row| row.get(0),
        )
    }
}
