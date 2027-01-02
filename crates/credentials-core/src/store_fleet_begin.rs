//! Begin a new group of computers in a vault that already has one.
//!
//! A computer that gets the data of a lost one back starts a new shared list, and that list
//! needs a group of its own: a first key with epoch 1 and a name that isn't known yet. The
//! present group is set aside like the former one after a join, because undoing the restore
//! makes it current again.
use super::*;

const BEGUN_SETTING: &str = "fleet.begun";

/// The last `fleet.begin` of this vault.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Begun {
    pub(super) former: String,
    request_key: String,
    /// The name that the former group's own first keys got. Archives from before that naming
    /// are found by it, so it comes back with the former group.
    first_keys_named: Option<String>,
}

pub(super) fn read(conn: &rusqlite::Connection) -> Result<Option<Begun>, FleetError> {
    read_fleet_setting(conn, BEGUN_SETTING)?
        .map(|stored| serde_json::from_str(&stored).map_err(|_| FleetError::StoreError))
        .transpose()
}

/// The group that was set aside for the current one, as long as that one has no name.
pub(super) fn set_aside_for_unnamed(
    conn: &rusqlite::Connection,
    current: &str,
) -> Result<Option<String>, FleetError> {
    if current.is_empty() {
        Ok(read(conn)?.map(|begun| begun.former))
    } else {
        Ok(None)
    }
}

/// Go back to the group that `fleet.begin` set aside. A new group without a name was never
/// shared with anybody, so its keys go; one with a name stays held like any former group.
pub(super) fn return_to_former(
    tx: &rusqlite::Transaction<'_>,
    fleet: &str,
) -> Result<(), FleetError> {
    let Some(begun) = read(tx)?.filter(|begun| begun.former == fleet) else {
        return Ok(());
    };
    tx.execute("DELETE FROM fleet_epochs WHERE fleet = ''", [])?;
    tx.execute("DELETE FROM fleet_removals WHERE fleet = ''", [])?;
    match begun.first_keys_named {
        Some(named) => federation_store::write_setting_tx(tx, UNNAMED_NAMED_SETTING, &named)?,
        None => {
            tx.execute(
                "DELETE FROM settings WHERE name = ?1",
                [UNNAMED_NAMED_SETTING],
            )?;
        }
    }
    Ok(())
}

impl EncryptedStore {
    /// Set the named group `expected` aside and make an unnamed, empty one current.
    pub fn fleet_begin(&self, expected: &str, request_key: &str) -> Result<FleetBegin, FleetError> {
        check_fleet_id(expected)?;
        if !valid_begin_key(request_key) {
            return Err(FleetError::InvalidParams);
        }
        let begun = self.fleet_write_current("", |tx| {
            let current = current_fleet(tx)?;
            let last = read(tx)?;
            if last
                .as_ref()
                .is_some_and(|last| last.request_key == request_key)
            {
                return Ok(false);
            }
            if current.is_empty() {
                return if last.is_some_and(|last| last.former == expected)
                    || !fleet_has_rows(tx, &current)?
                {
                    Ok(false)
                } else {
                    Err(FleetError::Unnamed)
                };
            }
            if current != expected {
                return Err(FleetError::NameConflict);
            }
            // Dropping a held group deletes its keys, which only Agents and Projects may decide.
            if held_fleet(tx, &current)?.is_some() {
                return Err(FleetError::EpochCapacity);
            }
            if has_pending(tx, &current)? {
                return Err(FleetError::EpochPending);
            }
            let begun = Begun {
                former: current.clone(),
                request_key: request_key.into(),
                first_keys_named: read_fleet_setting(tx, UNNAMED_NAMED_SETTING)?,
            };
            federation_store::write_setting_tx(
                tx,
                BEGUN_SETTING,
                &serde_json::to_string(&begun).map_err(|_| FleetError::StoreError)?,
            )?;
            tx.execute(
                "DELETE FROM settings WHERE name IN (?1, ?2)",
                [CURRENT_FLEET_SETTING, UNNAMED_NAMED_SETTING],
            )?;
            fleet_records::refuse_open_revokes(tx, &current)?;
            if super::super::read_schema_version(tx)?
                >= super::super::FLEET_GUARD_STATE_SCHEMA_VERSION
            {
                super::super::fleet_guard_state::retire_question(tx)?;
            }
            audit_fleet(tx, &self.audit_key, AuditOp::FleetBegin)?;
            Ok(true)
        })?;
        if begun {
            self.grant_revoke_finalization_ready.notify_one();
        }
        Ok(FleetBegin { begun })
    }
}
