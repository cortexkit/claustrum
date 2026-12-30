use super::{params, rusqlite_err, scoped_places, sql_i64, EncryptedStore, PlaceResult, Refusal};
use super::{SecretProgramFile, SecretProgramPlace, SecretProgramPlaceOwner};
use crate::program_place_reading::{
    read_program_path, ProgramFileIdentity, ProgramReadError, ProgramReadSource, ProgramReading,
    ProgramRefusal,
};
use rusqlite::Connection;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretProgramPlaceState {
    Ok,
    Changed,
    Missing,
    Refused,
}

impl SecretProgramPlaceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Changed => "changed",
            Self::Missing => "missing",
            Self::Refused => "refused",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretProgramLastReading {
    pub reading: ProgramReading,
    pub state: SecretProgramPlaceState,
}

impl SecretProgramLastReading {
    pub fn found(&self) -> Option<SecretProgramFile> {
        (self.state == SecretProgramPlaceState::Changed)
            .then(|| as_file(&self.reading))
            .flatten()
    }
}

/// A reading's start order and the confirmation it observed before any file I/O.
pub struct SecretProgramReadingTicket {
    place: SecretProgramPlace,
    machine_id: String,
    incarnation: String,
    sequence: i64,
}

impl SecretProgramReadingTicket {
    pub fn place(&self) -> &SecretProgramPlace {
        &self.place
    }

    /// Full inspection for changes/requests, or permit the last reading's hash
    /// and rule verdict to be reused when the file and rule version still match.
    pub async fn read(&self, allow_cached: bool) -> Result<ProgramReading, ProgramReadError> {
        let cached = self.place.last_reading.as_ref().filter(|_| allow_cached);
        read_program_path(
            &self.place.path,
            ProgramReadSource::Place(&self.place.place_id),
            cached.map(|last| &last.reading),
        )
        .await
    }

    pub(super) async fn read_for_list(&self) -> Result<ProgramReading, ProgramReadError> {
        read_program_path(
            &self.place.path,
            ProgramReadSource::List,
            self.place.last_reading.as_ref().map(|last| &last.reading),
        )
        .await
    }
}

impl EncryptedStore {
    /// Reserve start order in a short write. The returned ticket does not hold a
    /// connection, lock or transaction while the filesystem is being read.
    pub fn begin_secret_program_reading(
        &self,
        owner: SecretProgramPlaceOwner<'_>,
        place_id: &str,
    ) -> PlaceResult<SecretProgramReadingTicket> {
        // The cache does not publish change events or refresh permissions.
        self.epoch_fenced_transaction(|tx| {
            let (machine_id, places) = match scoped_places(tx, owner)? {
                Ok(scoped) => scoped,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let Some(place) = places.into_iter().find(|place| place.place_id == place_id) else {
                return Ok(Err(Refusal::NotFound));
            };
            Ok(Ok(start_reading(tx, owner.incarnation, machine_id, place)?))
        })
        .map_err(|_| Refusal::Store)?
    }

    /// Publish only a reading still belonging to this confirmation, and only if
    /// no later-started reading has already been published.
    pub fn complete_secret_program_reading(
        &self,
        ticket: SecretProgramReadingTicket,
        reading: &ProgramReading,
    ) -> PlaceResult<bool> {
        self.epoch_fenced_transaction(|tx| store_reading(tx, &ticket, reading))
            .map_err(|_| Refusal::Store)?
    }

    pub(crate) fn begin_program_request_readings(
        &self,
        owner: SecretProgramPlaceOwner<'_>,
        bound_place_id: Option<&str>,
    ) -> PlaceResult<Vec<SecretProgramReadingTicket>> {
        self.epoch_fenced_transaction(|tx| {
            let (machine_id, places) = match scoped_places(tx, owner)? {
                Ok(scoped) => scoped,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let tickets = places
                .into_iter()
                .filter(|place| bound_place_id.is_none_or(|id| place.place_id == id))
                .map(|place| start_reading(tx, owner.incarnation, machine_id, place))
                .collect::<rusqlite::Result<_>>()?;
            Ok(Ok(tickets))
        })
        .map_err(|_| Refusal::Store)?
    }

    pub(crate) fn complete_program_request_readings(
        &self,
        updates: Vec<(SecretProgramReadingTicket, ProgramReading)>,
    ) -> PlaceResult<()> {
        self.epoch_fenced_transaction(|tx| {
            for (ticket, reading) in &updates {
                if let Err(refusal) = store_reading(tx, ticket, reading)? {
                    return Ok(Err(refusal));
                }
            }
            Ok(Ok(()))
        })
        .map_err(|_| Refusal::Store)?
    }
}

fn start_reading(
    tx: &Connection,
    incarnation: &str,
    machine_id: &str,
    place: SecretProgramPlace,
) -> rusqlite::Result<SecretProgramReadingTicket> {
    let sequence = tx.query_row(
        "UPDATE secret_program_places SET reading_started = reading_started + 1
         WHERE place_id = ?1 RETURNING reading_started",
        [&place.place_id],
        |row| row.get(0),
    )?;
    Ok(SecretProgramReadingTicket {
        place,
        machine_id: machine_id.to_owned(),
        incarnation: incarnation.to_owned(),
        sequence,
    })
}

pub(super) fn store_reading(
    tx: &Connection,
    ticket: &SecretProgramReadingTicket,
    reading: &ProgramReading,
) -> super::TxResult<bool> {
    let state = match reading.refusal() {
        Some(ProgramRefusal::Missing) => SecretProgramPlaceState::Missing,
        Some(_) => SecretProgramPlaceState::Refused,
        None => match as_file(reading) {
            Some(file) if file == ticket.place.confirmed => SecretProgramPlaceState::Ok,
            Some(_) => SecretProgramPlaceState::Changed,
            None => return Ok(Err(Refusal::InvalidParams)),
        },
    };
    let identity = reading.identity();
    let changed = tx.execute(
        "UPDATE secret_program_places SET reading_completed = ?5, reading_file = ?6,
                     reading_device = ?7, reading_inode = ?8, reading_size = ?9,
                     reading_ctime = ?10, reading_ctime_nsec = ?11, reading_sha256 = ?12,
                     reading_rule_version = ?13, reading_state = ?14, reading_reason = ?15
                 WHERE place_id = ?1 AND machine_id = ?2 AND incarnation = ?3
                   AND confirmation_id = ?4 AND reading_completed < ?5
                   AND EXISTS (SELECT 1 FROM agent_secrets WHERE incarnation = ?3
                               AND kind = 'agent_api_key' AND state = 'active')",
        params![
            ticket.place.place_id,
            ticket.machine_id,
            ticket.incarnation,
            ticket.place.confirmation_id,
            ticket.sequence,
            reading.file(),
            identity.map(|id| id.device as i64),
            identity.map(|id| id.inode as i64),
            identity.map(|id| sql_i64(id.size)).transpose()?,
            identity.map(|id| id.ctime),
            identity.map(|id| id.ctime_nsec),
            reading.sha256(),
            reading.rule_version,
            state.as_str(),
            reading.refusal().map(ProgramRefusal::code),
        ],
    )?;
    Ok(Ok(changed != 0))
}

pub(super) fn initialize_reading(
    tx: &Connection,
    owner: SecretProgramPlaceOwner<'_>,
    place: &SecretProgramPlace,
    reading: &ProgramReading,
) -> super::TxResult<bool> {
    let Some(machine_id) = owner.machine_id else {
        return Ok(Err(Refusal::SetupIncomplete));
    };
    let sequence = tx.query_row(
        "UPDATE secret_program_places SET reading_started = reading_started + 1
         WHERE place_id = ?1 RETURNING reading_started",
        [&place.place_id],
        |row| row.get(0),
    )?;
    store_reading(
        tx,
        &SecretProgramReadingTicket {
            place: place.clone(),
            machine_id: machine_id.into(),
            incarnation: owner.incarnation.into(),
            sequence,
        },
        reading,
    )
}

pub(super) fn as_file(reading: &ProgramReading) -> Option<SecretProgramFile> {
    Some(SecretProgramFile {
        file: reading.file()?.to_owned(),
        size: reading.identity()?.size,
        sha256: reading.sha256()?.to_owned(),
    })
}

pub(super) fn decode(
    row: &rusqlite::Row<'_>,
    first: usize,
) -> rusqlite::Result<Option<SecretProgramLastReading>> {
    let state: Option<String> = row.get(first + 8)?;
    let state = match state.as_deref() {
        None => return Ok(None),
        Some("ok") => SecretProgramPlaceState::Ok,
        Some("changed") => SecretProgramPlaceState::Changed,
        Some("missing") => SecretProgramPlaceState::Missing,
        Some("refused") => SecretProgramPlaceState::Refused,
        _ => return Err(rusqlite_err("unknown program place reading state")),
    };
    let reason: Option<String> = row.get(first + 9)?;
    let refusal = reason
        .as_deref()
        .map(|reason| {
            ProgramRefusal::from_code(reason)
                .ok_or_else(|| rusqlite_err("unknown program place reading reason"))
        })
        .transpose()?;
    let size: Option<i64> = row.get(first + 3)?;
    let identity = match size {
        None => None,
        Some(size) => Some(ProgramFileIdentity {
            device: row.get::<_, i64>(first + 1)? as u64,
            inode: row.get::<_, i64>(first + 2)? as u64,
            size: u64::try_from(size).map_err(|_| rusqlite_err("negative program file size"))?,
            ctime: row.get(first + 4)?,
            ctime_nsec: row.get(first + 5)?,
        }),
    };
    Ok(Some(SecretProgramLastReading {
        state,
        reading: ProgramReading {
            file: row.get(first)?,
            identity,
            sha256: row.get(first + 6)?,
            rule_version: row.get(first + 7)?,
            refusal,
        },
    }))
}
