//! The durable side of hub login publication and member application.
use super::{EncryptedStore, StoreOpError};
use crate::federation::{check_member_id, is_lower_hex_16_bytes};
use crate::hub_counters::HubGeneration;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const LAST_SEEDED_HUB_SETTING: &str = "federation.last_seeded_hub_id";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubLoginKind {
    Snapshot,
    Ended,
}

impl HubLoginKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Snapshot => "snapshot",
            Self::Ended => "ended",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct HubLoginTarget {
    pub member_id: String,
    pub box_id: String,
    pub transfer_public_key: [u8; 32],
    pub pairing_id: String,
    pub generation: HubGeneration,
    pub kind: HubLoginKind,
    pub sealed_bytes: Option<Vec<u8>>,
    pub stale: bool,
    pub delivered: bool,
}

pub struct HubLoginRecipient<'a> {
    pub member_id: &'a str,
    pub box_id: &'a str,
    pub transfer_public_key: &'a [u8; 32],
    pub pairing_id: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubLoginHomeState {
    pub home_member: String,
    pub generation: HubGeneration,
    /// None after unpair or re-pair; the generation is still authoritative.
    pub pairing_id: Option<String>,
    pub skipped_ids: Vec<String>,
    pub reapply: bool,
    /// Logins of the accepted list that this build, or an earlier one, had to leave out
    /// because it couldn't read their rows. Once a build reads one of them, the same list is
    /// applied again.
    pub unread_ids: Vec<String>,
}

/// The setting that holds [`HubLoginHomeState::unread_ids`], by home. It is a setting and no
/// column, as for the waiting items of the sync, because an earlier build needs no change to
/// leave it alone.
const UNREAD_LOGINS: &str = "hub_logins.unread";

/// It counts only for the list it was written with: an earlier build accepts a newer list
/// without knowing this note.
#[derive(Deserialize, Serialize)]
struct UnreadLogins {
    generation: i64,
    ids: Vec<String>,
}

fn unread_logins(conn: &Connection) -> rusqlite::Result<BTreeMap<String, UnreadLogins>> {
    // A damaged note is no reason to stop taking lists. It costs what the note is for.
    Ok(super::federation_store::read_setting(conn, UNREAD_LOGINS)?
        .and_then(|stored| serde_json::from_str(&stored).ok())
        .unwrap_or_default())
}

/// Note which logins of the list just accepted from `home` couldn't be read, or that none was.
pub(super) fn note_unread_logins_tx(
    tx: &Transaction<'_>,
    home: &str,
    generation: HubGeneration,
    ids: &[String],
) -> rusqlite::Result<()> {
    let mut unread = unread_logins(tx)?;
    let removed = unread.remove(home).is_some();
    if ids.is_empty() && !removed {
        return Ok(());
    }
    if !ids.is_empty() {
        let note = UnreadLogins {
            generation: generation.get(),
            ids: ids.to_vec(),
        };
        unread.insert(home.to_owned(), note);
    }
    let stored = serde_json::to_string(&unread)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    super::federation_store::write_setting_tx(tx, UNREAD_LOGINS, &stored)
}

/// The shared logins that this build couldn't read in the lists it accepted, without the
/// writer lease. They are missing here, or their copy is out of date.
pub fn unread_shared_logins_read_only(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    if super::read_schema_version(conn)? < super::HUB_ENTRIES_SCHEMA_VERSION
        || !super::federation_store::login_sharing_conn(conn)?
    {
        return Ok(Vec::new());
    }
    let mut ids: Vec<_> = hub_login_homes_conn(conn)?
        .into_iter()
        .filter(|home| home.pairing_id.is_some())
        .flat_map(|home| home.unread_ids)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

fn generation(row: &Row<'_>, column: usize) -> rusqlite::Result<HubGeneration> {
    let value = row.get(column)?;
    HubGeneration::new(value).ok_or(rusqlite::Error::IntegralValueOutOfRange(column, value))
}

const HOME_STATE_SELECT: &str =
    "SELECT home_member, generation, pairing_id, skipped_ids_json, reapply FROM hub_login_homes";

fn home_state_from_row(row: &Row<'_>) -> rusqlite::Result<HubLoginHomeState> {
    let skipped: String = row.get(3)?;
    let skipped_ids = serde_json::from_str(&skipped).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(HubLoginHomeState {
        home_member: row.get(0)?,
        generation: generation(row, 1)?,
        pairing_id: row.get(2)?,
        skipped_ids,
        reapply: row.get(4)?,
        unread_ids: Vec::new(),
    })
}

fn with_unread_ids(
    mut state: HubLoginHomeState,
    unread: &mut BTreeMap<String, UnreadLogins>,
) -> HubLoginHomeState {
    state.unread_ids = unread
        .remove(&state.home_member)
        .filter(|note| note.generation == state.generation.get())
        .map_or_else(Vec::new, |note| note.ids);
    state
}

pub(super) fn hub_login_home_state_conn(
    conn: &Connection,
    home_member: &str,
) -> rusqlite::Result<Option<HubLoginHomeState>> {
    let state = conn
        .query_row(
            &format!("{HOME_STATE_SELECT} WHERE home_member = ?1"),
            [home_member],
            home_state_from_row,
        )
        .optional()?;
    let mut unread = unread_logins(conn)?;
    Ok(state.map(|state| with_unread_ids(state, &mut unread)))
}

pub(super) fn hub_login_homes_conn(conn: &Connection) -> rusqlite::Result<Vec<HubLoginHomeState>> {
    let mut unread = unread_logins(conn)?;
    let mut stmt = conn.prepare(&format!("{HOME_STATE_SELECT} ORDER BY home_member"))?;
    let rows = stmt
        .query_map([], home_state_from_row)?
        .map(|state| Ok(with_unread_ids(state?, &mut unread)))
        .collect();
    rows
}

const HUB_LOGIN_TARGET_COLUMNS: &str = "member_id, box_id, transfer_public_key, pairing_id, generation, kind, sealed_bytes, stale, delivered";

fn hub_login_target(row: &Row<'_>) -> rusqlite::Result<HubLoginTarget> {
    let kind = match row.get::<_, String>(5)?.as_str() {
        "snapshot" => HubLoginKind::Snapshot,
        "ended" => HubLoginKind::Ended,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(HubLoginTarget {
        member_id: row.get(0)?,
        box_id: row.get(1)?,
        transfer_public_key: row.get(2)?,
        pairing_id: row.get(3)?,
        generation: generation(row, 4)?,
        kind,
        sealed_bytes: row.get(6)?,
        stale: row.get(7)?,
        delivered: row.get(8)?,
    })
}

impl EncryptedStore {
    /// Queue publication and record a ready hub's id on first observation or when
    /// the id changes. A first id can name a new hub that has none of our values.
    /// Return whether the id was recorded and publication queued.
    pub fn observe_hub_id(&self, id: &str) -> Result<bool, StoreOpError> {
        use super::federation_store::{read_setting, write_setting_tx};

        Ok(self.fenced_write(|tx| {
            let previous = read_setting(tx, LAST_SEEDED_HUB_SETTING)?;
            if previous.as_deref() == Some(id) {
                return Ok(false);
            }
            // Leave the counters and bytes intact so publishers can replay the same values.
            tx.execute(
                "UPDATE hub_login_targets SET delivered = 0 WHERE delivered = 1",
                [],
            )?;
            write_setting_tx(tx, LAST_SEEDED_HUB_SETTING, id)?;
            Ok(true)
        })?)
    }

    pub fn list_hub_login_targets(&self) -> Result<Vec<HubLoginTarget>, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {HUB_LOGIN_TARGET_COLUMNS} FROM hub_login_targets ORDER BY member_id"
            ))?;
            let rows = stmt.query_map([], hub_login_target)?.collect();
            rows
        })?)
    }

    pub fn hub_login_target(
        &self,
        member_id: &str,
    ) -> Result<Option<HubLoginTarget>, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            conn.query_row(
                &format!(
                    "SELECT {HUB_LOGIN_TARGET_COLUMNS} FROM hub_login_targets WHERE member_id = ?1"
                ),
                [member_id],
                hub_login_target,
            )
            .optional()
        })?)
    }

    pub fn hub_login_target_members(&self) -> Result<Vec<String>, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            let mut stmt =
                conn.prepare("SELECT member_id FROM hub_login_targets ORDER BY member_id")?;
            let rows = stmt.query_map([], |row| row.get(0))?.collect();
            rows
        })?)
    }

    pub fn hub_login_target_box_claimed_by_other(
        &self,
        member_id: &str,
        box_id: &str,
    ) -> Result<bool, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM hub_login_targets \
                 WHERE member_id != ?1 AND box_id = ?2 AND sealed_bytes IS NOT NULL)",
                params![member_id, box_id],
                |row| row.get(0),
            )
        })?)
    }

    /// Build bytes for the next generation and commit them together. `seal` must
    /// not access the store or the network; it runs inside the write transaction.
    pub fn commit_hub_login_target(
        &self,
        recipient: &HubLoginRecipient<'_>,
        kind: HubLoginKind,
        seal: impl FnOnce(HubGeneration) -> Result<Vec<u8>, StoreOpError>,
    ) -> Result<HubGeneration, StoreOpError> {
        self.commit_hub_login_target_above(recipient, kind, None, seal)
    }

    /// As [`Self::commit_hub_login_target`], with the next generation also above
    /// `floor`: the highest generation this home is known to have published, for
    /// example one found on the hub after the local row was restored from a backup.
    pub fn commit_hub_login_target_above(
        &self,
        recipient: &HubLoginRecipient<'_>,
        kind: HubLoginKind,
        floor: Option<HubGeneration>,
        seal: impl FnOnce(HubGeneration) -> Result<Vec<u8>, StoreOpError>,
    ) -> Result<HubGeneration, StoreOpError> {
        check_member_id(recipient.member_id)?;
        super::federation_store::check_pairing_id(recipient.pairing_id)?;
        if !is_lower_hex_16_bytes(recipient.box_id) {
            return Err(StoreOpError::Encode("invalid hub box id".into()));
        }
        self.fenced_write_or_refuse(|tx| {
            let current = tx.query_row("SELECT generation FROM hub_login_targets WHERE member_id = ?1",
                [recipient.member_id], |row| generation(row, 0)).optional()?;
            let current = current.max(floor);
            let Some(next) = current.map_or(Some(HubGeneration::FIRST), HubGeneration::checked_next) else {
                return Ok(Err(StoreOpError::Encode("hub login generation exhausted".into())));
            };
            let bytes = match seal(next) {
                Ok(bytes) => bytes,
                Err(error) => return Ok(Err(error)),
            };
            tx.execute("INSERT INTO hub_login_targets \
                (member_id, box_id, transfer_public_key, pairing_id, generation, kind, sealed_bytes, stale, delivered) \
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0) ON CONFLICT(member_id) DO UPDATE SET \
                box_id = excluded.box_id, transfer_public_key = excluded.transfer_public_key, \
                pairing_id = excluded.pairing_id, generation = excluded.generation, kind = excluded.kind, \
                sealed_bytes = excluded.sealed_bytes, stale = 0, delivered = 0",
                params![recipient.member_id, recipient.box_id, recipient.transfer_public_key, recipient.pairing_id,
                    next.get(), kind.as_str(), bytes])?;
            Ok(Ok(next))
        })
    }

    pub fn mark_hub_login_target_stale(
        &self,
        member_id: &str,
        generation: HubGeneration,
    ) -> Result<bool, StoreOpError> {
        Ok(self.fenced_write(|tx| {
            Ok(tx.execute(
                "UPDATE hub_login_targets SET stale = 1 \
            WHERE member_id = ?1 AND generation = ?2 AND stale = 0",
                params![member_id, generation.get()],
            )? != 0)
        })?)
    }

    /// Losing ownership of a box discards its bytes but never resets the counter.
    pub fn discard_hub_login_target_bytes(
        &self,
        member_id: &str,
        generation: HubGeneration,
    ) -> Result<bool, StoreOpError> {
        Ok(self.fenced_write(|tx| {
            Ok(tx.execute(
                "UPDATE hub_login_targets SET sealed_bytes = NULL, stale = 1, delivered = 0 \
            WHERE member_id = ?1 AND generation = ?2 AND sealed_bytes IS NOT NULL",
                params![member_id, generation.get()],
            )? != 0)
        })?)
    }

    pub fn mark_hub_login_target_delivered(
        &self,
        member_id: &str,
        generation: HubGeneration,
        bytes: &[u8],
    ) -> Result<bool, StoreOpError> {
        Ok(self.fenced_write(|tx| {
            Ok(tx.execute(
                "UPDATE hub_login_targets SET delivered = 1 WHERE member_id = ?1 \
            AND generation = ?2 AND sealed_bytes = ?3 AND stale = 0 AND delivered = 0",
                params![member_id, generation.get(), bytes],
            )? != 0)
        })?)
    }

    pub fn hub_login_home_state(
        &self,
        home_member: &str,
    ) -> Result<Option<HubLoginHomeState>, StoreOpError> {
        Ok(self
            .store
            .with_conn(|conn| hub_login_home_state_conn(conn, home_member))?)
    }

    pub fn list_hub_login_homes(&self) -> Result<Vec<HubLoginHomeState>, StoreOpError> {
        Ok(self.store.with_conn(hub_login_homes_conn)?)
    }
}

#[cfg(test)]
#[path = "store_hub_entry_tests.rs"]
mod tests;
