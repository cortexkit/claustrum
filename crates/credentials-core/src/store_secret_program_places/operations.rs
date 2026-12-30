use super::{reading, scoped_places, EncryptedStore, SecretProgramPlaceError};
use super::{SecretProgramFile, SecretProgramPlace, SecretProgramPlaceOwner};
use crate::agent_secret::{self, SecretMaterial};
use crate::audit::AuditOp;
use crate::federation::is_lower_hex_16_bytes;
use crate::program_place_reading::{
    check_program_path, valid_program_path, ProgramReadError, ProgramReading, ProgramRefusal,
};
use crate::store::fleet_records;
use crate::store::store_agent_secrets::{phone, serving_home_role_conn, SecretHomeRole};
use rusqlite::Connection;
use serde_json::{json, Value};

#[derive(Debug, PartialEq, Eq)]
pub enum ProgramPlaceOperationError {
    Place(SecretProgramPlaceError),
    Refused(ProgramRefusal),
    ValueUnusable,
    UnsupportedPlatform,
    HomeElsewhere(String),
    RemoteSetupIncomplete(Option<String>),
    Disabled,
    RouteClosed,
    QuestionTooLong,
}

impl From<SecretProgramPlaceError> for ProgramPlaceOperationError {
    fn from(error: SecretProgramPlaceError) -> Self {
        Self::Place(error)
    }
}

impl From<ProgramReadError> for ProgramPlaceOperationError {
    fn from(error: ProgramReadError) -> Self {
        match error {
            ProgramReadError::InvalidPath => SecretProgramPlaceError::InvalidParams.into(),
            ProgramReadError::UnsupportedPlatform => Self::UnsupportedPlatform,
            ProgramReadError::ChangedDuringRead => SecretProgramPlaceError::ProgramChanged.into(),
            ProgramReadError::Busy => Self::Refused(ProgramRefusal::Unreadable),
        }
    }
}

impl ProgramPlaceOperationError {
    pub fn code(&self) -> &'static str {
        use ProgramPlaceOperationError::*;
        use SecretProgramPlaceError as E;
        match self {
            Place(E::SetupIncomplete) => "secret_setup_incomplete",
            Place(E::NotFound) => "not_found",
            Place(E::RowChanged) => "row_changed",
            Place(E::WrongKind | E::InvalidParams) => "invalid_params",
            Place(E::ProgramChanged) => "program_changed",
            Place(E::TooManyPrograms) => "limit_exceeded",
            Place(E::Store) => "store_error",
            Refused(_) => "program_refused",
            ValueUnusable => "program_value_unusable",
            UnsupportedPlatform => "unsupported_platform",
            HomeElsewhere(_) => "secret_home_elsewhere",
            RemoteSetupIncomplete(_) => "remote_setup_incomplete",
            Disabled => "secret_local_programs_disabled",
            RouteClosed => "approval_unavailable",
            QuestionTooLong => "limit_exceeded",
        }
    }

    pub fn class(&self) -> &'static str {
        match self {
            Self::Place(SecretProgramPlaceError::Store) | Self::RouteClosed => "transient",
            _ => "permanent",
        }
    }

    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Place(SecretProgramPlaceError::TooManyPrograms) => Some("too_many_programs"),
            Self::Refused(reason) => Some(reason.code()),
            Self::RouteClosed => Some("route_closed"),
            Self::QuestionTooLong => Some("question_too_long"),
            _ => None,
        }
    }

    pub fn remedy_member(&self) -> Option<&str> {
        match self {
            Self::HomeElsewhere(member) | Self::RemoteSetupIncomplete(Some(member)) => Some(member),
            _ => None,
        }
    }

    pub fn body(&self) -> Value {
        let mut error = json!({"code":self.code(),"class":self.class()});
        if let Some(reason) = self.reason() {
            error["reason"] = json!(reason);
        }
        if let Some(member) = self.remedy_member() {
            error["remedy_member"] = json!(member);
        }
        json!({"error":error})
    }
}

#[derive(Clone, Copy)]
pub struct ProgramPlaceSelection<'a> {
    pub file: &'a str,
    pub sha256: &'a str,
}

impl ProgramPlaceSelection<'_> {
    fn matches(self, file: &SecretProgramFile) -> bool {
        self.file == file.file && self.sha256 == file.sha256
    }

    fn valid(self) -> bool {
        valid_program_path(self.file)
            && self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn checked_file(self, reading: &ProgramReading) -> PlaceResult<SecretProgramFile> {
        if reading.file().is_some_and(|file| file != self.file)
            || reading.sha256().is_some_and(|sha256| sha256 != self.sha256)
        {
            return Err(SecretProgramPlaceError::ProgramChanged.into());
        }
        allowed_file(reading)
    }
}

#[derive(Clone, Copy)]
pub enum ProgramPlaceUpdateTarget<'a> {
    Add { path: &'a str },
    Confirm { place_id: &'a str },
}

pub enum ProgramPlaceUpdatePlan<'a> {
    Unchanged(SecretProgramPlace),
    Change(ProgramPlaceUpdate<'a>),
}

/// A checked change, held across the operator's question without holding a store lock.
pub struct ProgramPlaceUpdate<'a> {
    owner: SecretProgramPlaceOwner<'a>,
    path: String,
    previous: Option<(String, String)>,
    selected: SecretProgramFile,
}

impl ProgramPlaceUpdate<'_> {
    pub fn name(&self) -> &str {
        self.owner.name
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn file(&self) -> &str {
        &self.selected.file
    }
}

type Error = ProgramPlaceOperationError;
type PlaceResult<T> = Result<T, Error>;

fn platform() -> PlaceResult<()> {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        Ok(())
    } else {
        Err(Error::UnsupportedPlatform)
    }
}

fn home(conn: &Connection) -> PlaceResult<()> {
    match serving_home_role_conn(conn) {
        SecretHomeRole::Single | SecretHomeRole::Home { .. } => Ok(()),
        SecretHomeRole::Remote { home_member } => Err(Error::HomeElsewhere(home_member)),
        SecretHomeRole::RemoteSetupIncomplete { self_member } => {
            Err(Error::RemoteSetupIncomplete(self_member))
        }
        SecretHomeRole::StoreError => Err(SecretProgramPlaceError::Store.into()),
    }
}

fn change_gates(conn: &Connection) -> PlaceResult<()> {
    home(conn)?;
    if phone::local_programs_enabled(conn) {
        Ok(())
    } else {
        Err(Error::Disabled)
    }
}

fn valid_owner(owner: SecretProgramPlaceOwner<'_>) -> bool {
    agent_secret::validate_name(owner.name).is_ok() && is_lower_hex_16_bytes(owner.incarnation)
}

fn allowed_file(reading: &ProgramReading) -> PlaceResult<SecretProgramFile> {
    if let Some(reason) = reading.refusal() {
        return Err(Error::Refused(reason));
    }
    reading::as_file(reading).ok_or(Error::Refused(ProgramRefusal::Unreadable))
}

fn audit(
    tx: &rusqlite::Transaction<'_>,
    store: &EncryptedStore,
    owner: SecretProgramPlaceOwner<'_>,
    place_id: &str,
    op: AuditOp,
    actor: &str,
) -> rusqlite::Result<()> {
    phone::audit(
        tx,
        &store.audit_key,
        op,
        Some(format!("secret|{}", owner.name)),
        actor,
        &[owner.incarnation.as_bytes(), place_id.as_bytes()],
    )
}

impl EncryptedStore {
    pub async fn check_secret_program(&self, path: &str) -> PlaceResult<SecretProgramFile> {
        platform()?;
        if !valid_program_path(path) {
            return Err(SecretProgramPlaceError::InvalidParams.into());
        }
        self.store
            .with_conn(|conn| Ok(change_gates(conn)))
            .map_err(|_| SecretProgramPlaceError::Store)??;
        let reading = check_program_path(path)
            .await
            .map_err(|error| match error {
                ProgramReadError::ChangedDuringRead => Error::Refused(ProgramRefusal::Unreadable),
                error => error.into(),
            })?;
        allowed_file(&reading)
    }

    pub async fn prepare_secret_program_update<'a>(
        &self,
        owner: SecretProgramPlaceOwner<'a>,
        target: ProgramPlaceUpdateTarget<'_>,
        selection: ProgramPlaceSelection<'_>,
    ) -> PlaceResult<ProgramPlaceUpdatePlan<'a>> {
        use ProgramPlaceUpdateTarget::{Add, Confirm};
        use SecretProgramPlaceError as E;
        platform()?;
        if !valid_owner(owner)
            || !selection.valid()
            || !match target {
                Add { path } => valid_program_path(path),
                Confirm { place_id } => is_lower_hex_16_bytes(place_id),
            }
        {
            return Err(E::InvalidParams.into());
        }
        let (places, value_usable) = self
            .store
            .with_conn(|conn| {
                if let Err(error) = change_gates(conn) {
                    return Ok(Err(error));
                }
                let (_, places) = match scoped_places(conn, owner)? {
                    Ok(scoped) => scoped,
                    Err(error) => return Ok(Err(error.into())),
                };
                Ok(self
                    .program_value_status(conn, owner)?
                    .map(|usable| (places, usable)))
            })
            .map_err(|_| E::Store)??;
        let current = places.iter().find(|place| match target {
            Add { path } => place.path == path,
            Confirm { place_id } => place.place_id == place_id,
        });
        if let Some(current) = current {
            let ticket = self.begin_secret_program_reading(owner, &current.place_id)?;
            let place = ticket.place().clone();
            let observed = self.observe_program(ticket).await?;
            if selection.matches(&place.confirmed) {
                let refreshed = self
                    .list_secret_program_places(owner)?
                    .into_iter()
                    .find(|current| current.place_id == place.place_id)
                    .ok_or(E::NotFound)?;
                if refreshed.confirmation_id != place.confirmation_id
                    && !selection.matches(&refreshed.confirmed)
                {
                    return Err(E::ProgramChanged.into());
                }
                return Ok(ProgramPlaceUpdatePlan::Unchanged(refreshed));
            }
            if matches!(target, Add { .. }) {
                return Err(E::ProgramChanged.into());
            }
            let file = selection.checked_file(&observed?)?;
            Ok(ProgramPlaceUpdatePlan::Change(ProgramPlaceUpdate {
                owner,
                path: place.path,
                previous: Some((place.place_id, place.confirmation_id)),
                selected: file,
            }))
        } else if let Add { path } = target {
            if places.len() >= super::MAX_PLACES_PER_SECRET_PER_MACHINE {
                return Err(E::TooManyPrograms.into());
            }
            usable(value_usable)?;
            let file = selection.checked_file(&check_program_path(path).await?)?;
            Ok(ProgramPlaceUpdatePlan::Change(ProgramPlaceUpdate {
                owner,
                path: path.into(),
                previous: None,
                selected: file,
            }))
        } else {
            Err(E::NotFound.into())
        }
    }

    /// Read again after the operator's yes, then atomically commit the place and its audit row.
    pub async fn finish_secret_program_update(
        &self,
        change: ProgramPlaceUpdate<'_>,
        actor: &str,
        clock: impl FnOnce() -> i64,
        route_is_live: impl FnOnce() -> bool,
    ) -> PlaceResult<SecretProgramPlace> {
        self.finish_secret_program_update_guarded(change, actor, clock, || {
            route_is_live().then_some(())
        })
        .await
    }

    /// Acquire the route guard after the file read and keep it through commit.
    pub async fn finish_secret_program_update_guarded<G>(
        &self,
        change: ProgramPlaceUpdate<'_>,
        actor: &str,
        clock: impl FnOnce() -> i64,
        enter_route: impl FnOnce() -> Option<G>,
    ) -> PlaceResult<SecretProgramPlace> {
        use SecretProgramPlaceError as E;
        let owner = change.owner;
        self.store
            .with_conn(|conn| Ok(change_gates(conn)))
            .map_err(|_| E::Store)??;
        let reading = if let Some((id, _)) = &change.previous {
            let ticket = self.begin_secret_program_reading(owner, id)?;
            self.observe_program(ticket).await??
        } else {
            check_program_path(&change.path).await?
        };
        let file = ProgramPlaceSelection {
            file: &change.selected.file,
            sha256: &change.selected.sha256,
        }
        .checked_file(&reading)?;
        if file != change.selected {
            return Err(E::ProgramChanged.into());
        }

        let mut route_guard = None;
        self.fenced_write_or_rollback(|tx| {
            route_guard = enter_route();
            if route_guard.is_none() {
                return Ok(Err(Error::RouteClosed));
            }
            if let Err(error) = change_gates(tx) {
                return Ok(Err(error));
            }
            let value = match self.program_value_status(tx, owner)? {
                Ok(status) => status,
                Err(error) => return Ok(Err(error)),
            };
            let (write, op) = match &change.previous {
                Some((place_id, confirmation_id)) => (
                    super::confirm_place_tx(tx, owner, place_id, confirmation_id, &file, clock())?,
                    AuditOp::SecretProgramConfirm,
                ),
                None => (
                    super::add_place_tx(tx, owner, &change.path, &file, clock())?,
                    AuditOp::SecretProgramAdd,
                ),
            };
            let mut write = match write {
                Ok(write) => write,
                Err(error) => return Ok(Err(error.into())),
            };
            if write.changed {
                if change.previous.is_none() {
                    if let Err(error) = usable(value) {
                        return Ok(Err(error));
                    }
                }
                audit(tx, self, owner, &write.place.place_id, op, actor)?;
                reading::initialize_reading(tx, owner, &write.place, &reading)?
                    .map_err(|_| super::rusqlite_err("invalid program reading"))?;
                write.place.last_reading = Some(super::SecretProgramLastReading {
                    reading,
                    state: super::SecretProgramPlaceState::Ok,
                });
            }
            Ok(Ok(write.place))
        })
        .map_err(|_| E::Store)?
    }

    /// Find a local place to show in a removal question. A missing place is a no-op
    /// only after checking the secret's incarnation and that this vault serves it.
    pub fn prepare_secret_program_removal(
        &self,
        owner: SecretProgramPlaceOwner<'_>,
        place_id: &str,
    ) -> PlaceResult<Option<SecretProgramPlace>> {
        use SecretProgramPlaceError as E;
        if !valid_owner(owner) || !is_lower_hex_16_bytes(place_id) {
            return Err(E::InvalidParams.into());
        }
        self.store
            .with_conn(|conn| {
                if let Err(error) = home(conn) {
                    return Ok(Err(error));
                }
                Ok(scoped_places(conn, owner)?
                    .map(|(_, places)| places.into_iter().find(|place| place.place_id == place_id))
                    .map_err(Error::from))
            })
            .map_err(|_| E::Store)?
    }

    /// Terminal cleanup may remove a local place even when another vault serves the secrets.
    pub fn remove_secret_program_audited(
        &self,
        owner: SecretProgramPlaceOwner<'_>,
        place_id: &str,
        actor: &str,
        allow_elsewhere: bool,
        route_is_live: impl FnOnce() -> bool,
    ) -> PlaceResult<bool> {
        self.remove_secret_program_guarded(owner, place_id, actor, allow_elsewhere, || {
            route_is_live().then_some(())
        })
    }

    /// Check that the route is live inside the write transaction and keep it live until commit.
    pub fn remove_secret_program_guarded<G>(
        &self,
        owner: SecretProgramPlaceOwner<'_>,
        place_id: &str,
        actor: &str,
        allow_elsewhere: bool,
        enter_route: impl FnOnce() -> Option<G>,
    ) -> PlaceResult<bool> {
        use SecretProgramPlaceError as E;
        if !valid_owner(owner) || !is_lower_hex_16_bytes(place_id) {
            return Err(E::InvalidParams.into());
        }
        let mut route_guard = None;
        self.fenced_write_or_rollback(|tx| {
            route_guard = enter_route();
            if route_guard.is_none() {
                return Ok(Err(Error::RouteClosed));
            }
            if !allow_elsewhere {
                if let Err(error) = home(tx) {
                    return Ok(Err(error));
                }
            }
            let removed = match super::remove_place_tx(tx, owner, place_id)? {
                Ok(removed) => removed,
                Err(error) => return Ok(Err(error.into())),
            };
            // The value isn't looked at: a place has to go even if the value can't be opened.
            if removed {
                audit(
                    tx,
                    self,
                    owner,
                    place_id,
                    AuditOp::SecretProgramRemove,
                    actor,
                )?;
            }
            Ok(Ok(removed))
        })
        .map_err(|_| E::Store)?
    }

    async fn observe_program(
        &self,
        ticket: super::SecretProgramReadingTicket,
    ) -> PlaceResult<Result<ProgramReading, ProgramReadError>> {
        let observed = ticket.read(false).await;
        if let Ok(reading) = &observed {
            self.complete_secret_program_reading(ticket, reading)?;
        }
        Ok(observed)
    }

    fn program_value_status(
        &self,
        conn: &Connection,
        owner: SecretProgramPlaceOwner<'_>,
    ) -> rusqlite::Result<PlaceResult<bool>> {
        use SecretProgramPlaceError as E;
        let Some((incarnation, scope)) = fleet_records::secrets::secret_scope(conn, owner.name)?
        else {
            return Ok(Err(E::NotFound.into()));
        };
        if incarnation != owner.incarnation {
            return Ok(Err(E::RowChanged.into()));
        }
        if scope.kind() != "agent_api_key" {
            return Ok(Err(E::WrongKind.into()));
        }
        let blob: Vec<u8> = conn.query_row(
            "SELECT envelope FROM agent_secrets WHERE name=?1 AND incarnation=?2",
            [owner.name, &incarnation],
            |row| row.get(0),
        )?;
        Ok(
            match agent_secret::open(&self.key, &incarnation, owner.name, &scope, &blob) {
                Ok(SecretMaterial::ApiKey(value)) => {
                    Ok(agent_secret::validate_program_input_key(value.expose()).is_ok())
                }
                _ => Err(E::NotFound.into()),
            },
        )
    }
}

fn usable(valid: bool) -> PlaceResult<()> {
    if valid {
        Ok(())
    } else {
        Err(Error::ValueUnusable)
    }
}
