//! Which ids are only copies of logins on other computers, what those computers are called,
//! and which logins went when one of the computers went.
//!
//! The names and the logins that went are kept in the settings table as one JSON value each.
//! Neither is secret, so the command line reads both without the master key.

use super::federation_store::{read_setting, remote_record_conn, write_setting_tx};
use super::*;
use crate::display_name::is_displayable;
use crate::federation::{is_lower_hex_16_bytes, valid_member_id, RemoteRecord};
use crate::shared_copy::{SharedCopy, UNNAMED_COMPUTER};
use serde::{Deserialize, Serialize};

const COMPUTER_NAMES: &str = "federation.computer_names";
const LOST_LOGINS: &str = "federation.lost_logins";

// THRESHOLD: how long `ck auth status` and `connectors.list` name a login that went with its
// computer. Long enough that a person still sees it when the next computer comes, or when a
// login that is seldom used is missed.
pub const LOST_LOGIN_NOTICE_LIMIT_MS: i64 = 90 * 24 * 60 * 60 * 1000;

/// A login whose shared copy went from here because its computer is no longer paired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostLogin {
    pub credential_id: String,
    /// The `fed-computer:` id of the computer that held the login.
    pub home_member: String,
    /// What the person called that computer. Nothing can tell it once the computer is gone, so
    /// it is noted together with the loss.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_adapter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    pub lost_at_ms: i64,
}

impl LostLogin {
    /// The adapter that renewed the login, or the one that its id names if its computer sent
    /// none.
    pub fn adapter(&self) -> Option<&str> {
        self.refresh_adapter.as_deref().or_else(|| {
            crate::health::provider_named_by(&self.credential_id)
                .map(|provider| provider.adapter_name)
        })
    }
}

/// The computer names by `fed-computer:` id. A name that can't be shown, or that is itself an
/// id, counts as unknown.
pub(super) fn computer_names_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<BTreeMap<String, String>> {
    let stored: BTreeMap<String, String> = read_setting(conn, COMPUTER_NAMES)?
        .and_then(|stored| serde_json::from_str(&stored).ok())
        .unwrap_or_default();
    Ok(stored
        .into_iter()
        .filter(|(member, name)| valid_member_id(member) && is_name(name))
        .collect())
}

pub(super) fn is_name(name: &str) -> bool {
    let id = name.to_ascii_lowercase();
    is_displayable(name) && !is_lower_hex_16_bytes(&id) && !valid_member_id(&id)
}

fn remote_schema_present(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    Ok(read_schema_version(conn)? >= FEDERATION_SCHEMA_VERSION)
}

fn id_in_use(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<bool> {
    let local: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1)",
        [id],
        |row| row.get(0),
    )?;
    Ok(local || (remote_schema_present(conn)? && remote_record_conn(conn, id)?.is_some()))
}

fn copy_of(
    conn: &rusqlite::Connection,
    record: &RemoteRecord,
    names: &BTreeMap<String, String>,
) -> rusqlite::Result<SharedCopy> {
    SharedCopy::new(record, names.get(&record.home_member).cloned(), |id| {
        id_in_use(conn, id)
    })
}

/// The one place that decides whether `id` is only a copy of a login on another computer.
fn shared_copy_conn(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<Option<SharedCopy>> {
    if !remote_schema_present(conn)? {
        return Ok(None);
    }
    match remote_record_conn(conn, id)? {
        Some(record) => copy_of(conn, &record, &computer_names_conn(conn)?).map(Some),
        None => Ok(None),
    }
}

fn shared_copies_conn(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<SharedCopy>> {
    let names = computer_names_conn(conn)?;
    EncryptedStore::remote_inventory_in_snapshot(conn)?
        .iter()
        .map(|entry| copy_of(conn, &entry.record, &names))
        .collect()
}

fn read_lost_logins(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<LostLogin>> {
    Ok(read_setting(conn, LOST_LOGINS)?
        .and_then(|stored| serde_json::from_str(&stored).ok())
        .unwrap_or_default())
}

fn write_lost_logins_tx(
    tx: &rusqlite::Transaction<'_>,
    lost: &[LostLogin],
) -> rusqlite::Result<()> {
    let stored = serde_json::to_string(lost)
        .map_err(|_| rusqlite::Error::ToSqlConversionFailure("lost logins".into()))?;
    write_setting_tx(tx, LOST_LOGINS, &stored)
}

fn worth_telling(lost: &LostLogin, now_ms: i64) -> bool {
    now_ms.saturating_sub(lost.lost_at_ms) < LOST_LOGIN_NOTICE_LIMIT_MS
}

/// Note the logins of `records`, whose computer is gone. Call it after the copies are removed.
pub(super) fn note_lost_logins_tx(
    tx: &rusqlite::Transaction<'_>,
    records: &[RemoteRecord],
) -> rusqlite::Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let names = computer_names_conn(tx)?;
    let now = now_ms();
    let mut lost = read_lost_logins(tx)?;
    lost.retain(|lost| {
        worth_telling(lost, now)
            && !records
                .iter()
                .any(|record| record.credential_id == lost.credential_id)
    });
    lost.extend(records.iter().map(|record| LostLogin {
        credential_id: record.credential_id.clone(),
        home_member: record.home_member.clone(),
        computer: names.get(&record.home_member).cloned(),
        refresh_adapter: record.refresh_adapter.clone(),
        resource: record.mcp_resource().map(str::to_owned),
        lost_at_ms: now,
    }));
    write_lost_logins_tx(tx, &lost)
}

/// Stop telling about `id`. Called when a login under this id is removed here: it was back,
/// so its loss is over, and removing it was the person's own decision.
pub(super) fn forget_lost_login_tx(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
) -> rusqlite::Result<bool> {
    let mut lost = read_lost_logins(tx)?;
    let before = lost.len();
    lost.retain(|lost| lost.credential_id != id);
    let forgotten = lost.len() != before;
    if forgotten {
        write_lost_logins_tx(tx, &lost)?;
    }
    Ok(forgotten)
}

pub(super) fn lost_logins_conn(
    conn: &rusqlite::Connection,
    now_ms: i64,
) -> rusqlite::Result<Vec<LostLogin>> {
    let mut shown = Vec::new();
    for lost in read_lost_logins(conn)? {
        if worth_telling(&lost, now_ms) && !id_in_use(conn, &lost.credential_id)? {
            shown.push(lost);
        }
    }
    Ok(shown)
}

/// What `ck auth status` says about the logins that went with their computers: for each
/// computer one sentence, and then one line with the command for each login.
pub fn lost_login_lines(lost: &[LostLogin]) -> Vec<String> {
    let mut by_computer: BTreeMap<&str, Vec<&LostLogin>> = BTreeMap::new();
    for login in lost {
        by_computer
            .entry(&login.home_member)
            .or_default()
            .push(login);
    }
    let mut lines = Vec::new();
    for logins in by_computer.into_values() {
        let computer = logins
            .iter()
            .find_map(|login| login.computer.as_deref().filter(|name| is_name(name)))
            .map_or_else(
                || {
                    let mut unnamed = UNNAMED_COMPUTER.to_owned();
                    unnamed[..1].make_ascii_uppercase();
                    unnamed
                },
                str::to_owned,
            );
        lines.push(format!(
            "{computer} is no longer paired with this computer. These logins lived there and \
             are gone from here. You can sign in to them on this computer now:"
        ));
        lines.extend(logins.into_iter().map(|login| {
            let id = login.credential_id.escape_debug();
            match sign_in_here(login) {
                Some(command) => format!("  {id}: {command}"),
                None => format!("  {id}: this kind of sign-in isn't offered any more"),
            }
        }));
    }
    lines
}

fn sign_in_here(login: &LostLogin) -> Option<String> {
    let named = crate::health::provider_named_by(&login.credential_id);
    if named.is_some_and(|provider| !crate::catalog::new_sign_in_offered(provider.default_id)) {
        return None;
    }
    let command = login.adapter().and_then(|adapter| {
        crate::health::sign_in_command(
            &login.credential_id,
            adapter,
            login.resource.as_deref(),
            false,
        )
    });
    Some(command.unwrap_or_else(|| "ck auth login".to_owned()))
}

/// [`EncryptedStore::shared_copy`] without the writer lease or the master key.
pub fn shared_copy_read_only(
    conn: &rusqlite::Connection,
    id: &str,
) -> Result<Option<SharedCopy>, StoreOpError> {
    shared_copy_conn(conn, id).map_err(store_sql_error)
}

/// Every login that is held here only as a copy, by id.
pub fn shared_copies_read_only(
    conn: &rusqlite::Connection,
) -> Result<Vec<SharedCopy>, StoreOpError> {
    shared_copies_conn(conn).map_err(store_sql_error)
}

/// [`EncryptedStore::computer_names`] without the writer lease or the master key.
pub fn computer_names_read_only(
    conn: &rusqlite::Connection,
) -> Result<BTreeMap<String, String>, StoreOpError> {
    computer_names_conn(conn).map_err(store_sql_error)
}

/// The logins that went with their computers and that nobody has signed in to again here.
pub fn lost_logins_read_only(
    conn: &rusqlite::Connection,
    now_ms: i64,
) -> Result<Vec<LostLogin>, StoreOpError> {
    lost_logins_conn(conn, now_ms).map_err(store_sql_error)
}

impl EncryptedStore {
    /// The copy that `id` names, or `None` when `id` is a login of this vault or free.
    pub fn shared_copy(&self, id: &str) -> Result<Option<SharedCopy>, StoreOpError> {
        Ok(self.store.with_read(|conn| shared_copy_conn(conn, id))?)
    }

    /// Say in the refusal of a write under `id` where that login lives. The check inside the
    /// database knows only that the id is a copy.
    pub fn name_shared_copy(&self, id: &str, error: StoreOpError) -> StoreOpError {
        match error {
            StoreOpError::CredentialIdIsRemote(None) => StoreOpError::CredentialIdIsRemote(
                self.shared_copy(id).ok().flatten().map(Box::new),
            ),
            error => error,
        }
    }

    /// The person's names for their computers, by `fed-computer:` id, as last recorded.
    pub fn computer_names(&self) -> Result<BTreeMap<String, String>, StoreOpError> {
        Ok(self.store.with_read(computer_names_conn)?)
    }

    /// The computers whose logins are copied here, or are skipped because their id is taken
    /// here. A person is told the names of both.
    pub fn shared_copy_homes(&self) -> Result<BTreeSet<String>, StoreOpError> {
        Ok(self.store.with_read(shared_copy_homes_conn)?)
    }

    /// Keep the names that Connected Devices gives now. A computer that it no longer names
    /// keeps its old name while its logins are told of here: the copies are removed later than
    /// the computer, and the notice about them needs the name. Whether anything changed.
    pub fn record_computer_names(
        &self,
        current: &BTreeMap<String, String>,
    ) -> Result<bool, StoreOpError> {
        let merged = |conn: &rusqlite::Connection| -> rusqlite::Result<_> {
            let before = computer_names_conn(conn)?;
            let homes = shared_copy_homes_conn(conn)?;
            let mut after: BTreeMap<String, String> = before
                .iter()
                .filter(|(member, _)| homes.contains(*member))
                .map(|(member, name)| (member.clone(), name.clone()))
                .collect();
            after.extend(
                current
                    .iter()
                    .filter(|(member, name)| valid_member_id(member) && is_name(name))
                    .map(|(member, name)| (member.clone(), name.clone())),
            );
            Ok((before != after).then_some(after))
        };
        if self.store.with_read(merged)?.is_none() {
            return Ok(false);
        }
        Ok(self.fenced_write(|tx| {
            let Some(names) = merged(tx)? else {
                return Ok(false);
            };
            let stored = serde_json::to_string(&names)
                .map_err(|_| rusqlite::Error::ToSqlConversionFailure("computer names".into()))?;
            write_setting_tx(tx, COMPUTER_NAMES, &stored)?;
            Ok(true)
        })?)
    }

    /// See [`lost_logins_read_only`].
    pub fn lost_logins(&self, now_ms: i64) -> Result<Vec<LostLogin>, StoreOpError> {
        Ok(self
            .store
            .with_read(|conn| lost_logins_conn(conn, now_ms))?)
    }

    /// Stop telling about a login that went with its computer, because the person doesn't want
    /// it back. `false` if there is nothing to tell under this id, or if a login has it now.
    ///
    /// It writes no audit row: only a notice goes, and the login itself went earlier.
    pub fn forget_lost_login(&self, id: &str) -> Result<bool, StoreOpError> {
        Ok(self.fenced_write(|tx| Ok(!id_in_use(tx, id)? && forget_lost_login_tx(tx, id)?))?)
    }
}

fn shared_copy_homes_conn(conn: &rusqlite::Connection) -> rusqlite::Result<BTreeSet<String>> {
    if !remote_schema_present(conn)? {
        return Ok(BTreeSet::new());
    }
    let skipped = if read_schema_version(conn)? >= HUB_ENTRIES_SCHEMA_VERSION {
        " UNION SELECT home_member FROM hub_login_homes \
          WHERE pairing_id IS NOT NULL AND skipped_ids_json != '[]'"
    } else {
        ""
    };
    let mut statement =
        conn.prepare(&format!("SELECT home_member FROM remote_records{skipped}"))?;
    let homes = statement
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(homes)
}

#[cfg(test)]
#[path = "store_shared_copies_tests.rs"]
mod tests;
