//! Which signed permissions this vault had accepted before a recovery.
//!
//! Recovery deletes the accepted records, and Connected Devices delivers them again. The
//! delivery deadline limits how long a new permission may be on its way; it must not end one
//! this vault accepted in time. So recovery keeps the id and digest of each accepted record,
//! and exactly those bytes are accepted again after the deadline. The signature, the signer's
//! standing and the pause until the removals have arrived apply to them like to any record.

use std::collections::BTreeMap;

use rusqlite::{params, OptionalExtension, Transaction};

use super::super::{read_schema_version, FLEET_ACTION_REMOVALS_SCHEMA_VERSION};
use super::{secrets::secret_permission_schema_present, FleetRecordTransaction, RecordKey};

/// One settings row holding a JSON object of record id to record digest. It is absent when no
/// record waits to be delivered again.
const RECOVERED_GRANTS_SETTING: &str = "fleet.recovered_grants";

fn read(tx: &Transaction<'_>) -> rusqlite::Result<BTreeMap<String, String>> {
    let stored: Option<String> = tx
        .query_row(
            "SELECT value FROM settings WHERE name = ?1",
            [RECOVERED_GRANTS_SETTING],
            |r| r.get(0),
        )
        .optional()?;
    stored.map_or_else(
        || Ok(BTreeMap::new()),
        |text| serde_json::from_str(&text).map_err(|_| rusqlite::Error::InvalidQuery),
    )
}

fn write(tx: &Transaction<'_>, grants: &BTreeMap<String, String>) -> rusqlite::Result<()> {
    if grants.is_empty() {
        tx.execute(
            "DELETE FROM settings WHERE name = ?1",
            [RECOVERED_GRANTS_SETTING],
        )?;
    } else {
        let text = serde_json::to_string(grants).map_err(|_| rusqlite::Error::InvalidQuery)?;
        tx.execute(
            "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![RECOVERED_GRANTS_SETTING, text],
        )?;
    }
    Ok(())
}

/// Keep the id and digest of each accepted record that recovery is about to delete, beside
/// those an earlier recovery still waits for. Left out, so that they stay ended, are:
/// permissions that have expired, permissions with a removal started here that no signed
/// record confirms yet, because recovery deletes that removal too, and secret permissions
/// put on hold because the secret's destination changed.
pub(super) fn remember_accepted(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<()> {
    let mut kept = read(tx)?;
    let held = if secret_permission_schema_present(tx)? {
        "AND NOT EXISTS (SELECT 1 FROM fleet_secret_grant_use u
             WHERE u.grant_id = g.grant_id AND u.destination_changed = 1)"
    } else {
        ""
    };
    let action_removed = if read_schema_version(tx)? >= FLEET_ACTION_REMOVALS_SCHEMA_VERSION {
        "AND NOT EXISTS (SELECT 1 FROM fleet_local_action_removals a WHERE a.grant_id = g.grant_id)"
    } else {
        ""
    };
    let mut stmt = tx.prepare(&format!(
        "SELECT grant_id, record_digest FROM fleet_accepted_grants g
         WHERE (expires_at_ms IS NULL OR expires_at_ms > ?1)
           AND NOT EXISTS (SELECT 1 FROM fleet_local_removals r WHERE r.grant_id = g.grant_id)
           {action_removed} {held}"
    ))?;
    let accepted = stmt.query_map([now], |r| Ok((r.get(0)?, r.get(1)?)))?;
    for grant in accepted {
        let (id, digest) = grant?;
        kept.insert(id, digest);
    }
    write(tx, &kept)
}

impl FleetRecordTransaction<'_, '_> {
    /// The records accepted before a recovery and not delivered again yet, by id.
    pub(crate) fn recovered_grants(&self) -> rusqlite::Result<BTreeMap<String, String>> {
        read(self.tx)
    }

    /// The record is accepted again, so it needs no exception from its deadline any more.
    pub(super) fn forget_recovered_grant(&self, key: &RecordKey) -> rusqlite::Result<()> {
        let mut kept = read(self.tx)?;
        if kept.remove(&key.id).is_some() {
            write(self.tx, &kept)?;
        }
        Ok(())
    }
}
