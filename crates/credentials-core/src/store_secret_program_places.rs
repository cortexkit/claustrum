//! Machine-local program place metadata. No file is opened here.

use super::{rusqlite_err, sql_i64, EncryptedStore, StoreOpError};
use crate::agent_secret::SecretScope;
use crate::program_place_reading::valid_program_path;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::path::Path;

#[path = "store_secret_program_places/operations.rs"]
mod operations;
#[path = "store_secret_program_places/wire.rs"]
mod wire;
pub use operations::{
    ProgramPlaceOperationError, ProgramPlaceSelection, ProgramPlaceUpdate, ProgramPlaceUpdatePlan,
    ProgramPlaceUpdateTarget,
};
pub use wire::AdminSecretProgramOp;

#[path = "store_secret_program_places/reading.rs"]
mod reading;
pub use reading::{SecretProgramLastReading, SecretProgramPlaceState, SecretProgramReadingTicket};
#[path = "store_secret_program_places/list_refresh.rs"]
mod list_refresh;

const MAX_PLACES_PER_SECRET_PER_MACHINE: usize = 16;

#[derive(Clone, Copy, Debug)]
pub struct SecretProgramPlaceOwner<'a> {
    /// The current computer's identity, from trusted runtime context, not a request.
    pub machine_id: Option<&'a str>,
    pub name: &'a str,
    pub incarnation: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretProgramFile {
    pub file: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretProgramPlace {
    pub place_id: String,
    pub path: String,
    pub confirmed: SecretProgramFile,
    pub confirmed_at_ms: i64,
    pub confirmation_id: String,
    pub last_reading: Option<SecretProgramLastReading>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretProgramPlaceWrite {
    pub place: SecretProgramPlace,
    pub changed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretProgramPlaceError {
    SetupIncomplete,
    NotFound,
    RowChanged,
    WrongKind,
    InvalidParams,
    ProgramChanged,
    TooManyPrograms,
    Store,
}

use SecretProgramPlaceError as Refusal;
type PlaceResult<T> = Result<T, Refusal>;
type TxResult<T> = rusqlite::Result<PlaceResult<T>>;

/// A stopped vault can show the last reading without a writer lease or opening any value.
pub fn cached_program_inventory_read_only(
    path: &Path,
    machine: Option<&str>,
) -> Result<Value, StoreOpError> {
    let conn = crate::usable::open_store_read_only(path)
        .map_err(|error| StoreOpError::Store(error.to_string()))?;
    let store_error = |error: rusqlite::Error| StoreOpError::Store(error.to_string());
    let tx = conn.unchecked_transaction().map_err(store_error)?;
    cached_program_inventory(&tx, machine).map_err(store_error)
}

/// Local metadata so the terminal can list and remove places even when a different vault
/// serves these secrets.
pub(crate) fn cached_program_inventory(
    conn: &Connection,
    machine: Option<&str>,
) -> rusqlite::Result<Value> {
    let mut reply = json!({"secrets": []});
    let has_places: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name = 'secret_program_places')",
        [],
        |row| row.get(0),
    )?;
    if !has_places {
        return Ok(reply);
    }
    let mut stmt = conn.prepare_cached(
        "SELECT name, incarnation, state, host, path_prefix, location, scope_json, kind
         FROM agent_secrets ORDER BY name",
    )?;
    let mut rows = stmt.query([])?;
    let mut website = Vec::new();
    let mut program_only = Vec::new();
    while let Some(row) = rows.next()? {
        let host: Option<String> = row.get(3)?;
        let prefix: Option<String> = row.get(4)?;
        let location: Option<String> = row.get(5)?;
        let scope_json: Option<String> = row.get(6)?;
        let kind: String = row.get(7)?;
        let programs_only = kind == "agent_api_key"
            && matches!(
                SecretScope::from_columns(
                    &kind,
                    host.as_deref(),
                    prefix.as_deref(),
                    location.as_deref(),
                    None,
                    scope_json.as_deref()
                ),
                Ok(SecretScope::ProgramsOnly),
            );
        let target = if programs_only {
            &mut program_only
        } else {
            &mut website
        };
        let name: String = row.get(0)?;
        let incarnation: String = row.get(1)?;
        let state: String = row.get(2)?;
        target.push(json!({"name":name, "incarnation":incarnation, "state":state, "kind":kind}));
    }
    reply["secrets"] = json!(website);
    if !program_only.is_empty() {
        reply["program_secrets"] = json!(program_only);
    }
    attach_cached_programs(conn, machine, &mut reply)?;
    Ok(reply)
}

pub(crate) fn attach_cached_programs(
    conn: &Connection,
    machine: Option<&str>,
    page: &mut Value,
) -> rusqlite::Result<()> {
    for array in ["secrets", "program_secrets"] {
        if let Some(rows) = page.get_mut(array).and_then(Value::as_array_mut) {
            for row in rows.iter_mut().filter(|row| row["kind"] == "agent_api_key") {
                let places = match (machine, row["name"].as_str(), row["incarnation"].as_str()) {
                    (Some(machine), Some(name), Some(incarnation)) => scoped_places(
                        conn,
                        SecretProgramPlaceOwner {
                            machine_id: Some(machine),
                            name,
                            incarnation,
                        },
                    )?
                    .ok()
                    .map_or_else(Vec::new, |(_, places)| {
                        places.into_iter().map(|place| place.body()).collect()
                    }),
                    _ => Vec::new(),
                };
                row["programs"] = json!(places);
            }
        }
    }
    Ok(())
}

impl EncryptedStore {
    /// Returns only this incarnation's places on the current computer, by place id.
    pub fn list_secret_program_places(
        &self,
        owner: SecretProgramPlaceOwner<'_>,
    ) -> PlaceResult<Vec<SecretProgramPlace>> {
        self.store
            .with_conn(|conn| scoped_places(conn, owner))
            .map_err(|_| Refusal::Store)?
            .map(|(_, places)| places)
    }

    pub fn add_secret_program_place(
        &self,
        owner: SecretProgramPlaceOwner<'_>,
        path: &str,
        file: &SecretProgramFile,
        now_ms: i64,
    ) -> PlaceResult<SecretProgramPlaceWrite> {
        self.fenced_write_or_rollback(|tx| add_place_tx(tx, owner, path, file, now_ms))
            .map_err(|_| Refusal::Store)?
    }

    pub fn confirm_secret_program_place(
        &self,
        owner: SecretProgramPlaceOwner<'_>,
        place_id: &str,
        expected_confirmation_id: &str,
        file: &SecretProgramFile,
        now_ms: i64,
    ) -> PlaceResult<SecretProgramPlaceWrite> {
        self.fenced_write_or_rollback(|tx| {
            confirm_place_tx(tx, owner, place_id, expected_confirmation_id, file, now_ms)
        })
        .map_err(|_| Refusal::Store)?
    }

    pub fn remove_secret_program_place(
        &self,
        owner: SecretProgramPlaceOwner<'_>,
        place_id: &str,
    ) -> PlaceResult<bool> {
        self.fenced_write_or_rollback(|tx| remove_place_tx(tx, owner, place_id))
            .map_err(|_| Refusal::Store)?
    }
}

fn scoped_places<'a>(
    conn: &Connection,
    owner: SecretProgramPlaceOwner<'a>,
) -> TxResult<(&'a str, Vec<SecretProgramPlace>)> {
    let Some(machine_id) = owner.machine_id.filter(|id| !id.is_empty()) else {
        return Ok(Err(Refusal::SetupIncomplete));
    };
    let current: Option<(String, String, String)> = conn
        .query_row(
            "SELECT incarnation, kind, state FROM agent_secrets WHERE name = ?1",
            [owner.name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    match current {
        None => return Ok(Err(Refusal::NotFound)),
        Some((_, _, state)) if state != "active" => return Ok(Err(Refusal::NotFound)),
        Some((incarnation, _, _)) if incarnation != owner.incarnation => {
            return Ok(Err(Refusal::RowChanged));
        }
        Some((_, kind, _)) if kind != "agent_api_key" => return Ok(Err(Refusal::WrongKind)),
        Some(_) => {}
    }

    // The join also guards against a secret disappearing between the metadata check and
    // the place query on the read-only path.
    let mut stmt = conn.prepare_cached(
        "SELECT p.place_id, p.path, p.confirmed_file, p.confirmed_size, p.confirmed_sha256,
                p.confirmed_at_ms, p.confirmation_id, p.reading_file, p.reading_device,
                p.reading_inode, p.reading_size, p.reading_ctime, p.reading_ctime_nsec,
                p.reading_sha256, p.reading_rule_version, p.reading_state, p.reading_reason
         FROM secret_program_places p JOIN agent_secrets s ON s.incarnation = p.incarnation
         WHERE p.incarnation = ?1 AND p.machine_id = ?2 AND s.name = ?3
               AND s.kind = 'agent_api_key' AND s.state = 'active'
         ORDER BY p.place_id",
    )?;
    let places = stmt
        .query_map(params![owner.incarnation, machine_id, owner.name], |row| {
            Ok(SecretProgramPlace {
                place_id: row.get(0)?,
                path: row.get(1)?,
                confirmed: SecretProgramFile {
                    file: row.get(2)?,
                    size: u64::try_from(row.get::<_, i64>(3)?).map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            3,
                            rusqlite::types::Type::Integer,
                            Box::new(error),
                        )
                    })?,
                    sha256: row.get(4)?,
                },
                confirmed_at_ms: row.get(5)?,
                confirmation_id: row.get(6)?,
                last_reading: reading::decode(row, 7)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Ok((machine_id, places)))
}

fn mint_place_identifier() -> rusqlite::Result<String> {
    let mut random = [0; 16];
    getrandom::getrandom(&mut random)
        .map_err(|_| rusqlite_err("program place identifier generation failed"))?;
    let mut id = String::with_capacity(32);
    for byte in random {
        let _ = write!(id, "{byte:02x}");
    }
    Ok(id)
}

fn valid_file(file: &SecretProgramFile) -> bool {
    valid_program_path(&file.file)
        && i64::try_from(file.size).is_ok()
        && file.sha256.len() == 64
        && file
            .sha256
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn add_place_tx(
    tx: &Transaction<'_>,
    owner: SecretProgramPlaceOwner<'_>,
    path: &str,
    file: &SecretProgramFile,
    now_ms: i64,
) -> TxResult<SecretProgramPlaceWrite> {
    if !valid_program_path(path) || !valid_file(file) {
        return Ok(Err(Refusal::InvalidParams));
    }
    let (machine_id, places) = match scoped_places(tx, owner)? {
        Ok(scoped) => scoped,
        Err(error) => return Ok(Err(error)),
    };
    if let Some(place) = places.iter().find(|place| place.path == path) {
        return Ok(if place.confirmed == *file {
            Ok(SecretProgramPlaceWrite {
                place: place.clone(),
                changed: false,
            })
        } else {
            Err(Refusal::ProgramChanged)
        });
    }
    if places.len() >= MAX_PLACES_PER_SECRET_PER_MACHINE {
        return Ok(Err(Refusal::TooManyPrograms));
    }

    let place = SecretProgramPlace {
        place_id: mint_place_identifier()?,
        path: path.to_owned(),
        confirmed: file.clone(),
        confirmed_at_ms: now_ms,
        confirmation_id: mint_place_identifier()?,
        last_reading: None,
    };
    tx.execute(
        "INSERT INTO secret_program_places (
            place_id, incarnation, machine_id, path, confirmed_file, confirmed_size,
            confirmed_sha256, confirmed_at_ms, confirmation_id
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            place.place_id,
            owner.incarnation,
            machine_id,
            place.path,
            file.file,
            sql_i64(file.size)?,
            file.sha256,
            now_ms,
            place.confirmation_id,
        ],
    )?;
    Ok(Ok(SecretProgramPlaceWrite {
        place,
        changed: true,
    }))
}

pub(super) fn confirm_place_tx(
    tx: &Transaction<'_>,
    owner: SecretProgramPlaceOwner<'_>,
    place_id: &str,
    expected_confirmation_id: &str,
    file: &SecretProgramFile,
    now_ms: i64,
) -> TxResult<SecretProgramPlaceWrite> {
    if !valid_file(file) {
        return Ok(Err(Refusal::InvalidParams));
    }
    let (machine_id, places) = match scoped_places(tx, owner)? {
        Ok(scoped) => scoped,
        Err(error) => return Ok(Err(error)),
    };
    let Some(mut place) = places.into_iter().find(|place| place.place_id == place_id) else {
        return Ok(Err(Refusal::NotFound));
    };
    // A repeat after a lost reply doesn't replace the confirmation just committed.
    if place.confirmed == *file {
        return Ok(Ok(SecretProgramPlaceWrite {
            place,
            changed: false,
        }));
    }
    if place.confirmation_id != expected_confirmation_id {
        return Ok(Err(Refusal::ProgramChanged));
    }

    super::secret_program_use::lifecycle::end_place_requests(tx, place_id)?;
    place.confirmation_id = mint_place_identifier()?;
    place.confirmed = file.clone();
    place.confirmed_at_ms = now_ms;
    place.last_reading = None;
    tx.execute(
        "UPDATE secret_program_places SET confirmed_file = ?4, confirmed_size = ?5,
             confirmed_sha256 = ?6, confirmed_at_ms = ?7, confirmation_id = ?8,
             reading_file = NULL, reading_device = NULL, reading_inode = NULL,
             reading_size = NULL, reading_ctime = NULL, reading_ctime_nsec = NULL,
             reading_sha256 = NULL, reading_rule_version = NULL,
             reading_state = NULL, reading_reason = NULL
         WHERE incarnation = ?1 AND machine_id = ?2 AND place_id = ?3",
        params![
            owner.incarnation,
            machine_id,
            place_id,
            file.file,
            sql_i64(file.size)?,
            file.sha256,
            now_ms,
            place.confirmation_id,
        ],
    )?;
    Ok(Ok(SecretProgramPlaceWrite {
        place,
        changed: true,
    }))
}

pub(super) fn remove_place_tx(
    tx: &Transaction<'_>,
    owner: SecretProgramPlaceOwner<'_>,
    place_id: &str,
) -> TxResult<bool> {
    let (machine_id, _) = match scoped_places(tx, owner)? {
        Ok(scoped) => scoped,
        Err(error) => return Ok(Err(error)),
    };
    let removed = tx.execute(
        "DELETE FROM secret_program_places WHERE incarnation = ?1 AND machine_id = ?2 AND place_id = ?3",
        params![owner.incarnation, machine_id, place_id],
    )?;
    if removed != 0 {
        super::secret_program_use::lifecycle::end_place_requests(tx, place_id)?;
    }
    Ok(Ok(removed != 0))
}

#[cfg(test)]
#[path = "store_secret_program_places_tests.rs"]
mod tests;
