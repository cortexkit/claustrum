//! Request identity for one run. Preparing a use neither files a card nor releases a value.

use super::secret_program_places::{
    SecretProgramPlaceError, SecretProgramPlaceOwner, SecretProgramReadingTicket,
};
use super::{
    fleet_guard_state, fleet_records, sql_i64, store_agent_secrets::phone, EncryptedStore,
};
use crate::agent_secret::{self, AskingScope, SecretError, SecretMaterial};
use crate::federation::is_lower_hex_16_bytes;
use crate::program_place_reading::{
    read_request_paths, unreadable_program_card_character, valid_program_path, ProgramReading,
    ProgramRefusal, RequestPaths, RequestReadError, RequestReadings,
};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[path = "store_secret_program_use/card.rs"]
pub(super) mod card;
#[path = "store_secret_program_use/filing.rs"]
pub(in crate::store) mod filing;
pub use filing::{ProgramInputFiling, ProgramInputFilingOutcome};
#[path = "store_secret_program_use/lifecycle.rs"]
pub(super) mod lifecycle;
use lifecycle::end_request;
pub use lifecycle::ProgramFileRefusal;

/// THRESHOLD: number of arguments that fit on a program card.
const MAX_PROGRAM_INPUT_ARGS: usize = 64;
/// THRESHOLD: combined UTF-8 bytes of the arguments, not counting their JSON framing.
const MAX_PROGRAM_INPUT_ARG_BYTES: usize = 2048;
/// THRESHOLD: a spent start stays for 30 days after its original request deadline.
const SPENT_PROGRAM_START_RETENTION_LIMIT_MS: i64 = 30 * 86_400_000;

#[derive(Deserialize, Serialize)]
enum ProgramInputUse {
    #[serde(rename = "program_input")]
    ProgramInput,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramInputTarget {
    #[serde(rename = "use")]
    use_kind: ProgramInputUse,
    pub program: String,
    pub written: String,
    pub sha256: String,
    pub args: Vec<String>,
    pub workdir: String,
    pub start_id: String,
    pub purpose: String,
    pub expects: String,
    pub undoable: String,
}

impl ProgramInputTarget {
    pub fn valid_start_id(&self) -> bool {
        is_lower_hex_16_bytes(&self.start_id)
    }

    pub fn validate_card_members(&self) -> Result<(), SecretError> {
        if ![&self.program, &self.written, &self.workdir]
            .into_iter()
            .all(|path| valid_program_path(path))
            || self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(SecretError::InvalidParams);
        }
        if self.args.len() > MAX_PROGRAM_INPUT_ARGS
            || self.args.iter().map(String::len).sum::<usize>() > MAX_PROGRAM_INPUT_ARG_BYTES
        {
            return Err(SecretError::LimitExceeded);
        }
        if self
            .args
            .iter()
            .any(|arg| arg.chars().any(unreadable_program_card_character))
        {
            return Err(SecretError::InvalidParams);
        }
        agent_secret::validate_local_intent(&self.purpose, &self.expects, &self.undoable)
    }

    /// Compare only what the caller sent. A new value or confirmation ends
    /// the request; it doesn't make a retry of the same call a different command.
    pub fn call_digest(&self, name: &str) -> [u8; 32] {
        versioned_digest(1, (name, self))
    }

    /// The release transaction additionally binds the value and the chosen confirmation.
    pub fn binding_digest(
        &self,
        name: &str,
        incarnation: &str,
        value_revision: u64,
        place_id: &str,
        confirmation_id: &str,
    ) -> [u8; 32] {
        versioned_digest(
            1,
            (
                name,
                self,
                incarnation,
                value_revision,
                place_id,
                confirmation_id,
            ),
        )
    }
}

fn versioned_digest(version: u8, fields: impl Serialize) -> [u8; 32] {
    // Both encodings are ordered tuples of scalars and the fixed-field target, not JSON maps.
    let mut sha = Sha256::new();
    sha.update([version]);
    sha.update(serde_json::to_vec(&fields).expect("program start fields serialize"));
    sha.finalize().into()
}

pub fn spent_program_start_forget_at_ms(request_expires_at_ms: i64) -> i64 {
    request_expires_at_ms.saturating_add(SPENT_PROGRAM_START_RETENTION_LIMIT_MS)
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProgramStart {
    Unknown,
    Matching { request_id: String },
    Used,
    Paused(ProgramInputPause),
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProgramInputPause {
    SharedPaused,
    StartUsed,
    ValueUnusable,
    Setup(SecretError),
}

/// A preflight snapshot; it contains no secret material.
#[derive(Clone)]
pub struct ProgramInputKey {
    name: String,
    machine: String,
    incarnation: String,
    value_usable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProgramInputPlace {
    pub place_id: String,
    pub confirmation_id: String,
}

#[derive(Debug)]
pub struct ProgramInputInspection {
    pub place: ProgramInputPlace,
    // Both the written path and the chosen place path passed the program rule.
    // An unchanged repeat can reuse their verdict without reading the bytes.
    written: String,
    observation: ProgramReading,
    release_read: bool,
}

pub enum ProgramInputRead<'a> {
    First,
    Repeat(&'a ProgramInputInspection),
    Release(&'a ProgramInputPlace),
}

/// A checked request's original place and current approval state.
pub struct OpenProgramInput {
    inspection: ProgramInputInspection,
    approved: bool,
}

impl OpenProgramInput {
    pub fn read_mode(&self) -> ProgramInputRead<'_> {
        if self.approved {
            ProgramInputRead::Release(&self.inspection.place)
        } else {
            ProgramInputRead::Repeat(&self.inspection)
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ProgramInputError {
    Key(SecretError),
    Stale,
    NotListed,
    Refused(ProgramRefusal),
    Changed,
    ValueUnusable,
}

impl From<SecretProgramPlaceError> for ProgramInputError {
    fn from(error: SecretProgramPlaceError) -> Self {
        Self::Key(match error {
            SecretProgramPlaceError::NotFound
            | SecretProgramPlaceError::WrongKind
            | SecretProgramPlaceError::RowChanged => SecretError::NotFound,
            SecretProgramPlaceError::SetupIncomplete => SecretError::SecretSetupIncomplete,
            _ => SecretError::StoreError,
        })
    }
}

impl EncryptedStore {
    /// Check the named API key before exposing anything about a start or this computer's id.
    pub fn preflight_program_start(
        &self,
        name: &str,
        machine: Option<&str>,
        asker: &AskingScope,
        target: &ProgramInputTarget,
        now_ms: i64,
    ) -> Result<(ProgramStart, ProgramInputKey), SecretError> {
        self.fenced_write(|tx| {
            let fleet = fleet_records::secrets::permission_mode_is_fleet(tx)?;
            if fleet && fleet_records::computer_was_removed(tx)? {
                return Ok(Err(SecretError::NotFound));
            }
            let Some((incarnation, value_usable)) = self.program_input_key(tx, name)? else {
                return Ok(Err(SecretError::NotFound));
            };
            let Some(machine) = machine.filter(|id| !id.is_empty()) else {
                return Ok(Err(SecretError::SecretSetupIncomplete));
            };
            let key = ProgramInputKey {
                name: name.into(),
                machine: machine.into(),
                incarnation,
                value_usable,
            };
            let start = match self.paused_program_start(tx, fleet, asker, &key, target, now_ms)? {
                Some(pause) => ProgramStart::Paused(pause),
                None => check_start(
                    tx,
                    asker,
                    &target.start_id,
                    target.call_digest(name),
                    now_ms,
                )?,
            };
            Ok(Ok((start, key)))
        })
        .map_err(|_| SecretError::StoreError)?
    }

    fn paused_program_start(
        &self,
        tx: &rusqlite::Transaction<'_>,
        fleet: bool,
        scope: &AskingScope,
        key: &ProgramInputKey,
        target: &ProgramInputTarget,
        now: i64,
    ) -> rusqlite::Result<Option<ProgramInputPause>> {
        if !fleet
            || self.shared_fleet_allowed_in(
                tx,
                &fleet_guard_state::current_fleet(tx)?.unwrap_or_default(),
            )?
        {
            return Ok(None);
        }
        // A spent start can be refused without touching the ledger. Checking an open start
        // can expire its binding, which must wait until shared permissions resume.
        Ok(Some(if let Err(error) = phone::self_member(tx) {
            ProgramInputPause::Setup(error)
        } else if program_start_was_spent(tx, scope, &target.start_id, now)? {
            ProgramInputPause::StartUsed
        } else if !key.value_usable {
            ProgramInputPause::ValueUnusable
        } else {
            ProgramInputPause::SharedPaused
        }))
    }

    fn program_input_key(
        &self,
        conn: &rusqlite::Connection,
        name: &str,
    ) -> rusqlite::Result<Option<(String, bool)>> {
        Ok(self
            .program_input_material(conn, name)?
            .map(|(incarnation, value)| {
                (
                    incarnation,
                    agent_secret::validate_program_input_key(value.expose()).is_ok(),
                )
            }))
    }

    fn program_input_material(
        &self,
        conn: &rusqlite::Connection,
        name: &str,
    ) -> rusqlite::Result<Option<(String, crate::secret::Secret<Vec<u8>>)>> {
        let Some((incarnation, scope)) = fleet_records::secrets::secret_scope(conn, name)? else {
            return Ok(None);
        };
        if scope.kind() != "agent_api_key" {
            return Ok(None);
        }
        let blob: Vec<u8> = conn.query_row(
            "SELECT envelope FROM agent_secrets WHERE name=?1 AND incarnation=?2",
            params![name, incarnation],
            |row| row.get(0),
        )?;
        let Ok(SecretMaterial::ApiKey(value)) =
            agent_secret::open(&self.key, &incarnation, name, &scope, &blob)
        else {
            return Ok(None);
        };
        Ok(Some((incarnation, value)))
    }

    /// Check only a locally admitted key. File I/O is outside the store write;
    /// the cache is updated before returning even when the request is refused.
    pub async fn check_program_input_file(
        self: &Arc<Self>,
        key: ProgramInputKey,
        target: &ProgramInputTarget,
        mode: ProgramInputRead<'_>,
    ) -> Result<ProgramInputInspection, ProgramInputError> {
        let release_read = matches!(mode, ProgramInputRead::Release(_));
        let (bound, cached) = match mode {
            ProgramInputRead::First => (None, None),
            ProgramInputRead::Repeat(previous) => (
                Some(&previous.place),
                (previous.written == target.written).then(|| previous.observation.clone()),
            ),
            ProgramInputRead::Release(place) => (Some(place), None),
        };
        let bound_id = bound.map(|place| place.place_id.clone());
        let store = Arc::clone(self);
        let (tickets, value_usable) = tokio::task::spawn_blocking(move || {
            let owner = SecretProgramPlaceOwner {
                machine_id: Some(&key.machine),
                name: &key.name,
                incarnation: &key.incarnation,
            };
            store
                .begin_program_request_readings(owner, bound_id.as_deref())
                .map(|tickets| (tickets, key.value_usable))
        })
        .await
        .map_err(|_| ProgramInputError::Key(SecretError::StoreError))??;
        let observations = read_request_paths(RequestPaths {
            program: target.program.clone(),
            written: target.written.clone(),
            places: tickets
                .iter()
                .map(|ticket| {
                    (
                        ticket.place().path.clone(),
                        ticket.place().confirmed.file.clone(),
                    )
                })
                .collect(),
            cached,
        })
        .await;
        #[cfg(any(test, feature = "test-support"))]
        if release_read {
            self.pause_program_release_read_for_test().await;
        }
        let result = select_program_input(target, bound, &tickets, &observations, value_usable)
            .map(|inspection| ProgramInputInspection {
                release_read,
                ..inspection
            });
        let updates: Vec<_> = tickets
            .into_iter()
            .zip(observations.places)
            .filter_map(|(ticket, reading)| Some((ticket, reading?)))
            .collect();
        if !updates.is_empty() {
            let store = Arc::clone(self);
            tokio::task::spawn_blocking(move || store.complete_program_request_readings(updates))
                .await
                .map_err(|_| ProgramInputError::Key(SecretError::StoreError))??;
        }
        result
    }
}

fn select_program_input(
    target: &ProgramInputTarget,
    bound: Option<&ProgramInputPlace>,
    tickets: &[SecretProgramReadingTicket],
    observations: &RequestReadings,
    value_usable: bool,
) -> Result<ProgramInputInspection, ProgramInputError> {
    use ProgramInputError as E;
    let written = observations
        .written
        .as_ref()
        .map_err(|error| match *error {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            RequestReadError::Stale => E::Stale,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            RequestReadError::NotListed => E::NotListed,
            RequestReadError::Refused(reason) => E::Refused(reason),
        })?;
    let mut accepted = false;
    let mut refusal = None;
    // The store supplies tickets in place-id order, so the first confirmed
    // candidate wins without a second selection from the same observation.
    let place = tickets
        .iter()
        .zip(&observations.places)
        .find_map(|(ticket, reading)| {
            let reading = reading
                .as_ref()
                .filter(|r| r.file() == Some(&target.program))?;
            if let Some(reason) = reading.refusal() {
                refusal.get_or_insert(reason);
                return None;
            }
            accepted = true;
            let place = ticket.place();
            (reading.file() == Some(&place.confirmed.file)
                && reading
                    .identity()
                    .is_some_and(|id| id.size == place.confirmed.size)
                && reading.sha256() == Some(&place.confirmed.sha256)
                && bound.is_none_or(|bound| bound.confirmation_id == place.confirmation_id))
            .then_some(place)
        });
    if !accepted {
        return Err(E::Refused(refusal.unwrap_or(ProgramRefusal::Unreadable)));
    }
    let place = place.ok_or(E::Changed)?;
    if written.sha256() != Some(&target.sha256) {
        return Err(E::Stale);
    }
    if !value_usable {
        return Err(E::ValueUnusable);
    }
    Ok(ProgramInputInspection {
        place: ProgramInputPlace {
            place_id: place.place_id.clone(),
            confirmation_id: place.confirmation_id.clone(),
        },
        written: target.written.clone(),
        observation: written.clone(),
        release_read: false,
    })
}

fn check_start(
    tx: &rusqlite::Transaction<'_>,
    asker: &AskingScope,
    start_id: &str,
    digest: [u8; 32],
    now_ms: i64,
) -> rusqlite::Result<ProgramStart> {
    // The spent ledger has its own clock and does not depend on either card cleanup path.
    tx.execute(
        "DELETE FROM secret_program_spent_starts WHERE forget_at_ms <= ?1",
        [now_ms],
    )?;
    if program_start_was_spent(tx, asker, start_id, now_ms)? {
        return Ok(ProgramStart::Used);
    }
    let key = params![
        asker.owner,
        asker.kind,
        asker.scope_ref,
        sql_i64(asker.epoch)?,
        start_id
    ];
    let open: Option<(String, Vec<u8>, i64)> = tx.query_row(
        "SELECT b.request_id,b.call_digest,f.request_expires_at_ms FROM secret_program_open_starts b
         JOIN secret_filed_requests f USING(request_id)
         WHERE b.asking_owner=?1 AND b.asking_kind=?2 AND b.asking_ref=?3
           AND b.asking_epoch=?4 AND b.start_id=?5",
        key,
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).optional()?;
    match open {
        Some((request_id, _, deadline)) if deadline <= now_ms => {
            end_request(tx, &request_id)?;
            Ok(ProgramStart::Unknown)
        }
        Some((request_id, saved, _)) if saved == digest => {
            Ok(ProgramStart::Matching { request_id })
        }
        Some(_) => Ok(ProgramStart::Used),
        None => Ok(ProgramStart::Unknown),
    }
}

fn program_start_was_spent(
    tx: &rusqlite::Transaction<'_>,
    asker: &AskingScope,
    start_id: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM secret_program_spent_starts WHERE asking_owner=?1
         AND asking_kind=?2 AND asking_ref=?3 AND asking_epoch=?4 AND start_id=?5 AND forget_at_ms>?6)",
        params![asker.owner, asker.kind, asker.scope_ref, sql_i64(asker.epoch)?, start_id, now],
        |row| row.get(0),
    )
}

// These tests file and approve runs, which the vault only serves on Linux and macOS.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[path = "store_secret_program_use/filing_tests.rs"]
mod filing_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        audit::{AuditCtx, AuditOp},
        secret::Secret,
        store::taxonomy_tests::{reopen, rig},
        test_support::absolute_program_test_path,
    };
    use serde_json::{json, Value};

    const START: &str = "0123456789abcdef0123456789abcdef";
    const DEADLINE: i64 = 601_000;

    fn members() -> Value {
        json!({
            "use": "program_input",
            "program": absolute_program_test_path("/opt/tools/archiver"),
            "written": absolute_program_test_path("/bin/archiver"),
            "sha256": "a".repeat(64), "args": ["", "a b\"c"],
            "workdir": absolute_program_test_path("/work/example"),
            "start_id": START, "purpose": "save an archive", "expects": "an archive", "undoable": "no"
        })
    }

    pub(super) fn target() -> ProgramInputTarget {
        serde_json::from_value(members()).unwrap()
    }

    pub(super) fn scope() -> AskingScope {
        AskingScope {
            owner: "reserved:prefrontal".into(),
            kind: "head".into(),
            scope_ref: "h-1".into(),
            epoch: 7,
        }
    }

    fn file_test_request(tx: &rusqlite::Transaction<'_>, mode: &str) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO secret_filed_requests(request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode)
             VALUES ('request',x'00','digest',?1,?2)", params![DEADLINE, mode],
        )?;
        let scope = scope();
        let target = target();
        tx.execute(
            "INSERT INTO secret_program_open_starts (asking_owner,asking_kind,asking_ref,
                asking_epoch,start_id,request_id,call_digest,binding_digest,machine_id,
                place_id,confirmation_id,inspected_identity)
             VALUES (?1,?2,?3,?4,?5,'request',?6,?7,'machine','place','confirmed',x'00')",
            params![
                scope.owner,
                scope.kind,
                scope.scope_ref,
                sql_i64(scope.epoch)?,
                START,
                target.call_digest("key").as_slice(),
                target
                    .binding_digest("key", "incarnation", 1, "place", "confirmed")
                    .as_slice()
            ],
        )?;
        Ok(())
    }

    pub(super) fn save_program_key(store: &EncryptedStore) -> &'static str {
        let incarnation = "ed85172015ae4c53bef5c40dbfa859c9";
        let blob = agent_secret::seal(
            &store.key,
            incarnation,
            "key",
            &agent_secret::SecretScope::ProgramsOnly,
            &SecretMaterial::ApiKey(Secret::new(b"example-program-key".to_vec())),
        )
        .unwrap();
        store.fenced_write(|tx| tx.execute(
            "INSERT INTO agent_secrets(name,kind,incarnation,state,scope_json,record_version,key_id,envelope,created_at_ms)
             VALUES ('key','agent_api_key',?1,'active','{\"rules\":[]}',1,?2,?3,0)",
            params![incarnation, store.key_id.to_hex(), blob],
        )).unwrap();
        incarnation
    }

    const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SELF_MEMBER: &str = "fed-computer:0000000000000000000000000000000a";

    fn setup_program_pause(store: &EncryptedStore, fleet: bool) {
        store.fleet_name_current(FLEET).unwrap();
        store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        store
            .fenced_write(|tx| {
                if fleet {
                    tx.execute("UPDATE secret_permission_state SET mode='fleet'", [])?;
                }
                Ok(())
            })
            .unwrap();
        store.fleet_records_caught_up(FLEET, 0).unwrap();
    }

    #[test]
    fn program_input_fleet_pause_keeps_expiry_pending_and_respects_prior_refusals() {
        use ProgramInputPause::{Setup, SharedPaused, StartUsed, ValueUnusable};
        let (_root, store) = rig("program-input-fleet-pause-order", 95);
        setup_program_pause(&store, true);
        let incarnation = save_program_key(&store);
        store
            .fenced_write(|tx| {
                file_test_request(tx, "fleet")?;
                filing::claim_program_input(tx, "request", DEADLINE - 1)
            })
            .unwrap();
        store.fleet_guard_watch_unsupported();
        let scope = scope();
        let target = target();
        let preflight = |name, machine, now| {
            store
                .preflight_program_start(name, machine, &scope, &target, now)
                .map(|(start, _)| start)
        };
        assert_eq!(
            preflight("missing", Some("machine"), DEADLINE),
            Err(SecretError::NotFound)
        );
        assert_eq!(
            preflight("key", None, DEADLINE),
            Err(SecretError::SecretSetupIncomplete)
        );
        let removed = fleet_records::REMOVED_FROM_ACCOUNT_SETTING;
        store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO settings (name,value,updated_at_ms) VALUES (?1,'true',0)",
                    [removed],
                )
            })
            .unwrap();
        assert_eq!(
            preflight("key", Some("machine"), DEADLINE),
            Err(SecretError::NotFound)
        );
        store
            .fenced_write(|tx| tx.execute("DELETE FROM settings WHERE name=?1", [removed]))
            .unwrap();

        let start = || preflight("key", Some("machine"), DEADLINE);
        assert_eq!(
            start(),
            Ok(ProgramStart::Paused(Setup(
                SecretError::SecretSetupIncomplete
            )))
        );
        store
            .learn_federation_self_member_if_unset(SELF_MEMBER)
            .unwrap();
        assert_eq!(start(), Ok(ProgramStart::Paused(SharedPaused)));
        let open = || {
            store.store.with_conn(|conn| conn.query_row(
            "SELECT COUNT(*) FROM secret_program_open_starts WHERE request_id='request'", [], |r| r.get::<_, i64>(0),
        )).unwrap()
        };
        assert_eq!(open(), 1);
        store.fleet_records_caught_up(FLEET, 1).unwrap();
        assert_eq!(start(), Ok(ProgramStart::Unknown));
        assert_eq!(open(), 0);

        store.fleet_guard_watch_unsupported();
        let blob = agent_secret::seal(
            &store.key,
            incarnation,
            "key",
            &agent_secret::SecretScope::ApiKey {
                host: "localhost".into(),
                path_prefix: None,
                location: "authorization_bearer".into(),
            },
            &SecretMaterial::ApiKey(Secret::new(b"not a\none-line key".to_vec())),
        )
        .unwrap();
        store.fenced_write(|tx| tx.execute(
            "UPDATE agent_secrets SET host='localhost', location='authorization_bearer', scope_json=NULL, envelope=?1 WHERE name='key'",
            [blob],
        )).unwrap();
        assert_eq!(start(), Ok(ProgramStart::Paused(ValueUnusable)));
        store.fenced_write(|tx| tx.execute(
            "INSERT INTO secret_program_spent_starts (asking_owner,asking_kind,asking_ref,asking_epoch,start_id,forget_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![scope.owner, scope.kind, scope.scope_ref, sql_i64(scope.epoch)?, START, DEADLINE + 1],
        )).unwrap();
        assert_eq!(start(), Ok(ProgramStart::Paused(StartUsed)));
        // While paused, preflight must ignore a spent start at its forget time even
        // though it has not pruned the ledger.
        assert_eq!(
            preflight("key", Some("machine"), DEADLINE + 1),
            Ok(ProgramStart::Paused(ValueUnusable))
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn program_input_fleet_pause_fences_filing_file_refusal_and_release_but_not_local_mode() {
        use super::super::secret_program_places::SecretProgramFile;
        use std::{fs, os::unix::fs::PermissionsExt};
        use ProgramInputFilingOutcome as Outcome;

        for fleet in [false, true] {
            let (root, store) = rig("program-input-fleet-pause-filing", 95);
            let store = Arc::new(store);
            setup_program_pause(&store, fleet);
            store
                .learn_federation_self_member_if_unset(SELF_MEMBER)
                .unwrap();
            let machine = "machine";
            let owner = SecretProgramPlaceOwner {
                name: "key",
                incarnation: save_program_key(&store),
                machine_id: Some(machine),
            };
            let file = root.canonicalize().unwrap().join("tool");
            #[cfg(target_os = "linux")]
            let bytes = b"\x7fELF synthetic program";
            #[cfg(target_os = "macos")]
            let bytes = b"\xcf\xfa\xed\xfe synthetic program";
            fs::write(&file, bytes).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
            let file = SecretProgramFile {
                file: file.to_str().unwrap().into(),
                size: bytes.len() as u64,
                sha256: format!("{:x}", Sha256::digest(bytes)),
            };
            store
                .add_secret_program_place(owner, &file.file, &file, 1_000)
                .unwrap();
            let mut target = target();
            target.written.clone_from(&file.file);
            target.program = file.file;
            target.sha256 = file.sha256;
            let scope = scope();
            let (_, key) = store
                .preflight_program_start("key", Some(machine), &scope, &target, 1_000)
                .unwrap();
            let first = store
                .check_program_input_file(key.clone(), &target, ProgramInputRead::First)
                .await
                .unwrap();
            let file_request = |inspection, expected_request, ready_to_file, now| {
                store
                    .file_program_input(
                        &ProgramInputFiling {
                            scope: &scope,
                            agent_id: "agent",
                            key: &key,
                            target: &target,
                            inspection,
                            expected_request,
                            ready_to_file,
                        },
                        || now,
                    )
                    .unwrap()
            };
            let count = |sql| {
                store
                    .store
                    .with_conn(|conn| conn.query_row(sql, [], |r| r.get::<_, i64>(0)))
                    .unwrap()
            };

            store.fleet_guard_watch_unsupported();
            if fleet {
                for ready in [true, false] {
                    assert!(matches!(
                        file_request(&first, None, ready, 1_000),
                        Outcome::Paused(ProgramInputPause::SharedPaused)
                    ));
                }
                assert_eq!(count("SELECT count(*) FROM secret_filed_requests"), 0);
                assert_eq!(count("SELECT count(*) FROM secret_program_open_starts"), 0);
                assert_eq!(count("SELECT count(*) FROM secret_agent_cards"), 0);
                store.fleet_records_caught_up(FLEET, 1).unwrap();
            }
            let id = match file_request(&first, None, true, 1_001) {
                Outcome::FleetCard(card) if fleet => card.request_id,
                Outcome::Reply(body) if !fleet => body["request_id"].as_str().unwrap().to_owned(),
                Outcome::Reply(body) => panic!("expected a fleet card, got {body}"),
                Outcome::Paused(pause) => panic!("unexpected pause: {pause:?}"),
                _ => panic!("unexpected filing outcome in fleet mode {fleet}"),
            };
            if fleet {
                store.fleet_guard_watch_unsupported();
                assert!(matches!(
                    file_request(&first, Some(&id), true, 1_002),
                    Outcome::Paused(ProgramInputPause::SharedPaused)
                ));
                assert_eq!(
                    store
                        .finish_program_file_refusal(&scope, &key, &target, Some(&id), || 1_002)
                        .unwrap(),
                    ProgramFileRefusal::Paused(ProgramInputPause::SharedPaused)
                );
                assert_eq!(count("SELECT count(*) FROM secret_program_open_starts WHERE approved_at_ms IS NULL"), 1);
                assert_eq!(
                    count("SELECT count(*) FROM secret_agent_cards WHERE active=1"),
                    1
                );
                store.fleet_records_caught_up(FLEET, 2).unwrap();
            }

            store
                .fenced_write(|tx| filing::claim_program_input(tx, &id, 1_003))
                .unwrap();
            let open = store
                .program_input_open_inspection(&id, &target)
                .unwrap()
                .unwrap();
            let read = store
                .check_program_input_file(key.clone(), &target, open.read_mode())
                .await
                .unwrap();
            if fleet {
                store.fleet_guard_watch_unsupported();
                assert!(matches!(
                    file_request(&read, Some(&id), true, 1_004),
                    Outcome::Paused(ProgramInputPause::SharedPaused)
                ));
                assert_eq!(
                    count(
                        "SELECT count(*) FROM secret_program_open_starts WHERE approved_at_ms=1003"
                    ),
                    1
                );
                assert_eq!(count("SELECT count(*) FROM secret_program_spent_starts"), 0);
                assert_eq!(
                    count("SELECT count(*) FROM audit_log WHERE op='secret_local_release'"),
                    0
                );
                store.fleet_records_caught_up(FLEET, 3).unwrap();
                assert!(matches!(
                    file_request(&first, Some(&id), true, 1_005),
                    Outcome::Retry
                ));
            }
            let fresh = store
                .check_program_input_file(key.clone(), &target, open.read_mode())
                .await
                .unwrap();
            assert!(
                matches!(file_request(&fresh, Some(&id), true, 1_005), Outcome::Released(key) if key.expose() == b"example-program-key")
            );
            assert!(matches!(
                file_request(&fresh, Some(&id), true, 1_006),
                Outcome::StartUsed
            ));
            assert_eq!(
                count("SELECT count(*) FROM audit_log WHERE op='secret_local_release'"),
                1
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn a_file_check_is_reused_only_for_the_same_written_name() {
        use super::super::secret_program_places::SecretProgramFile;
        use std::{
            fs,
            os::unix::fs::{symlink, PermissionsExt},
        };

        let (root, store) = rig("program-input-written-name", 95);
        let store = Arc::new(store);
        let dir = root.canonicalize().unwrap();
        let file = dir.join("tool");
        #[cfg(target_os = "linux")]
        let bytes = b"\x7fELF synthetic program";
        #[cfg(target_os = "macos")]
        let bytes = b"\xcf\xfa\xed\xfe synthetic program";
        fs::write(&file, bytes).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = target();
        target.written = file.to_str().unwrap().into();
        target.program.clone_from(&target.written);
        target.sha256 = format!("{:x}", Sha256::digest(bytes));
        let owner = SecretProgramPlaceOwner {
            name: "key",
            incarnation: save_program_key(&store),
            machine_id: Some("machine"),
        };
        store
            .add_secret_program_place(
                owner,
                &target.written,
                &SecretProgramFile {
                    file: target.program.clone(),
                    size: bytes.len() as u64,
                    sha256: target.sha256.clone(),
                },
                1000,
            )
            .unwrap();
        let (_, key) = store
            .preflight_program_start("key", owner.machine_id, &scope(), &target, 1000)
            .unwrap();
        let first = store
            .check_program_input_file(key.clone(), &target, ProgramInputRead::First)
            .await
            .unwrap();

        let shell = dir.join("bash");
        symlink(&file, &shell).unwrap();
        target.written = shell.to_str().unwrap().into();
        assert_eq!(
            store
                .check_program_input_file(key, &target, ProgramInputRead::Repeat(&first))
                .await
                .unwrap_err(),
            ProgramInputError::Refused(ProgramRefusal::Rule(
                secret_rules::program_place::Refused::Shell
            )),
            "the shell name must not inherit the inspection for the confirmed name"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn program_input_keeps_the_bound_place_and_never_files_after_reconfirmation() {
        use super::super::secret_program_places::SecretProgramFile;
        use crate::audit::{AuditCtx, AuditOp};
        use std::{
            fs,
            os::unix::fs::{symlink, PermissionsExt},
        };

        let (root, store) = rig("program-input-bound", 95);
        let store = Arc::new(store);
        let owner = SecretProgramPlaceOwner {
            name: "key",
            incarnation: save_program_key(&store),
            machine_id: Some("machine"),
        };
        let dir = root.canonicalize().unwrap();
        let file = dir.join("tool");
        #[cfg(target_os = "linux")]
        let bytes = b"\x7fELF synthetic program";
        #[cfg(target_os = "macos")]
        let bytes = b"\xcf\xfa\xed\xfe synthetic program";
        let other_bytes = [bytes.as_slice(), b"changed"].concat();
        let facts = |data: &[u8]| SecretProgramFile {
            file: file.to_str().unwrap().into(),
            size: data.len() as u64,
            sha256: format!("{:x}", Sha256::digest(data)),
        };
        fs::write(&file, bytes).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
        let [one, two] = ["alias-one", "alias-two"].map(|entry| {
            let alias = dir.join(entry);
            symlink(&file, &alias).unwrap();
            store
                .add_secret_program_place(owner, alias.to_str().unwrap(), &facts(bytes), 1000)
                .unwrap()
                .place
        });
        let (smaller, larger) = if one.place_id < two.place_id {
            (one, two)
        } else {
            (two, one)
        };
        let mut target = target();
        target.written = facts(bytes).file;
        target.program.clone_from(&target.written);
        target.sha256 = facts(bytes).sha256;
        let key = || {
            store
                .preflight_program_start("key", owner.machine_id, &scope(), &target, 1000)
                .unwrap()
                .1
        };

        let first = store
            .check_program_input_file(key(), &target, ProgramInputRead::First)
            .await
            .unwrap();
        assert_eq!(first.place.place_id, smaller.place_id);
        assert_eq!(first.place.confirmation_id, smaller.confirmation_id);
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::Repeat(&first))
                .await
                .unwrap()
                .place,
            first.place
        );
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::Release(&first.place))
                .await
                .unwrap()
                .place,
            first.place
        );

        // Confirm the changed bytes in the bound place, then restore the original
        // bytes. Only a new start may use the other place's still-valid confirmation.
        fs::write(&file, &other_bytes).unwrap();
        store
            .confirm_secret_program_place(
                owner,
                &smaller.place_id,
                &smaller.confirmation_id,
                &facts(&other_bytes),
                1000,
            )
            .unwrap();
        fs::write(&file, bytes).unwrap();
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::First)
                .await
                .unwrap()
                .place
                .place_id,
            larger.place_id
        );
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::Repeat(&first))
                .await
                .unwrap_err(),
            ProgramInputError::Changed
        );
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::Release(&first.place))
                .await
                .unwrap_err(),
            ProgramInputError::Changed
        );

        store
            .set_federation_self_member_audited(
                "fed-computer:22222222222222222222222222222222",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        let filing = ProgramInputFiling {
            scope: &scope(),
            agent_id: "cedar",
            key: &key(),
            target: &target,
            inspection: &first,
            expected_request: None,
            ready_to_file: true,
        };
        assert!(
            matches!(store.file_program_input(&filing, || 1000).unwrap(), ProgramInputFilingOutcome::Retry),
            "a confirmation changed since the caller checked the file, so the caller must reread it instead of asking the person"
        );
    }

    #[test]
    fn program_input_args_accept_64_and_refuse_65() {
        let mut target = target();
        assert_eq!(
            target.validate_card_members(),
            Ok(()),
            "empty, spaces and quotes are displayable"
        );
        target.args = vec![String::new(); 64];
        assert_eq!(target.validate_card_members(), Ok(()));
        target.args.push(String::new());
        assert_eq!(
            target.validate_card_members(),
            Err(SecretError::LimitExceeded)
        );
    }

    #[test]
    fn program_input_args_accept_2048_utf8_bytes_and_refuse_2049() {
        let mut target = target();
        target.args = vec!["é".repeat(512), "a".repeat(1024)];
        assert_eq!(target.validate_card_members(), Ok(()));
        target.args[1].push('x');
        assert_eq!(
            target.validate_card_members(),
            Err(SecretError::LimitExceeded)
        );
    }

    #[test]
    fn program_input_open_binding_checks_every_member_and_keeps_the_first_request() {
        for mode in ["forwarded", "fleet"] {
            let (_root, store) = rig(&format!("program-open-{mode}"), 94);
            store
                .fenced_write(|tx| {
                    file_test_request(tx, mode)?;
                    let check = |scope: &AskingScope, name, target: &ProgramInputTarget, now| {
                        check_start(tx, scope, &target.start_id, target.call_digest(name), now)
                            .unwrap()
                    };
                    let scope = scope();
                    let original = target();
                    let matching = ProgramStart::Matching {
                        request_id: "request".into(),
                    };
                    assert_eq!(check(&scope, "key", &original, DEADLINE - 1), matching);
                    assert_eq!(
                        check(&scope, "other", &original, DEADLINE - 1),
                        ProgramStart::Used
                    );
                    for (member, different) in [
                        ("program", json!(absolute_program_test_path("/bin/another"))),
                        ("written", json!(absolute_program_test_path("/bin/another"))),
                        ("sha256", json!("b".repeat(64))),
                        ("args", json!(["a b\"c", ""])),
                        ("workdir", json!(absolute_program_test_path("/other"))),
                        ("purpose", json!("another purpose")),
                        ("expects", json!("another result")),
                        ("undoable", json!("yes")),
                    ] {
                        let mut changed = members();
                        changed[member] = different;
                        let changed = serde_json::from_value(changed).unwrap();
                        assert_eq!(
                            check(&scope, "key", &changed, DEADLINE - 1),
                            ProgramStart::Used,
                            "{member}"
                        );
                    }
                    let mut other_scope = scope.clone();
                    other_scope.epoch += 1;
                    assert_eq!(
                        check(&other_scope, "key", &original, DEADLINE - 1),
                        ProgramStart::Unknown
                    );
                    assert_eq!(check(&scope, "key", &original, DEADLINE - 1), matching);
                    assert_eq!(
                        check(&scope, "key", &original, DEADLINE),
                        ProgramStart::Unknown
                    );
                    assert_eq!(
                        tx.query_row::<i64, _, _>(
                            "SELECT count(*) FROM secret_program_open_starts",
                            [],
                            |r| r.get(0)
                        )?,
                        0
                    );
                    assert_eq!(
                        tx.query_row::<i64, _, _>(
                            "SELECT count(*) FROM secret_filed_requests",
                            [],
                            |r| r.get(0)
                        )?,
                        1
                    );
                    Ok(())
                })
                .unwrap();
        }
    }

    #[test]
    fn program_input_spent_start_survives_request_cleanup_until_day_30() {
        for mode in ["forwarded", "fleet"] {
            let (root, store) = rig(&format!("program-spent-{mode}"), 95);
            save_program_key(&store);
            let scope = scope();
            let target = target();
            let stop = DEADLINE + 2_592_000_000;
            store
                .fenced_write(|tx| {
                    file_test_request(tx, mode)?;
                    let forget_at = spent_program_start_forget_at_ms(DEADLINE);
                    let mark_spent = || {
                        tx.execute(
                            "INSERT INTO secret_program_spent_starts VALUES (?1,?2,?3,?4,?5,?6)",
                            params![
                                scope.owner,
                                scope.kind,
                                scope.scope_ref,
                                sql_i64(scope.epoch)?,
                                START,
                                forget_at
                            ],
                        )
                    };
                    assert!(
                        mark_spent().is_err(),
                        "one start cannot be open and spent at once"
                    );
                    tx.execute(
                        "DELETE FROM secret_program_open_starts WHERE request_id='request'",
                        [],
                    )?;
                    mark_spent()?;
                    tx.execute(
                        "DELETE FROM secret_filed_requests WHERE request_id='request'",
                        [],
                    )?;
                    Ok(())
                })
                .unwrap();
            drop(store);
            let store = reopen(&root, 95);
            let machine = Some("machine");
            let look = |scope, now| {
                store
                    .preflight_program_start("key", machine, scope, &target, now)
                    .map(|(start, _)| start)
            };
            let mut other_scope = scope.clone();
            other_scope.scope_ref = "h-2".into();
            assert_eq!(look(&other_scope, stop - 1), Ok(ProgramStart::Unknown));
            assert_eq!(
                store
                    .preflight_program_start("another-key", None, &scope, &target, stop - 1)
                    .err(),
                Some(SecretError::NotFound)
            );
            assert_eq!(
                store
                    .preflight_program_start("key", None, &scope, &target, stop - 1)
                    .err(),
                Some(SecretError::SecretSetupIncomplete)
            );
            assert_eq!(look(&scope, stop - 1), Ok(ProgramStart::Used));
            assert_eq!(look(&scope, stop), Ok(ProgramStart::Unknown));
            let remaining: i64 = store
                .store
                .with_conn(|conn| {
                    conn.query_row(
                        "SELECT count(*) FROM secret_program_spent_starts",
                        [],
                        |r| r.get(0),
                    )
                })
                .unwrap();
            assert_eq!(remaining, 0);
        }
    }

    #[test]
    fn removing_a_filed_request_frees_the_start_to_file_again() {
        let (_root, store) = rig("removed-filed-program-request", 95);
        store
            .fenced_write(|tx| {
                file_test_request(tx, "forwarded")?;
                tx.execute(
                    "DELETE FROM secret_filed_requests WHERE request_id='request'",
                    [],
                )?;
                let result = file_test_request(tx, "forwarded");
                assert!(
                    result.is_ok(),
                    "the old start still occupies the caller's slot: {result:?}"
                );
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn a_new_confirmation_changes_the_release_binding_for_the_same_call() {
        let target = target();
        let bind =
            |confirmation| target.binding_digest("key", "incarnation", 1, "place", confirmation);
        assert_ne!(bind("first-confirmation"), bind("second-confirmation"));
    }

    const NOW: i64 = 1_000;

    fn enable_program_requests(store: &EncryptedStore) {
        store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn file_inspected_program(
        store: &EncryptedStore,
        target: &ProgramInputTarget,
        inspection: &ProgramInputInspection,
    ) -> String {
        store
            .set_federation_self_member_audited(
                "fed-computer:22222222222222222222222222222222",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        enable_program_requests(store);
        let scope = scope();
        let (start, key) = store
            .preflight_program_start("key", Some("machine"), &scope, target, NOW)
            .unwrap();
        assert_eq!(start, ProgramStart::Unknown);
        match store
            .file_program_input(
                &ProgramInputFiling {
                    scope: &scope,
                    agent_id: "archive-fixture",
                    key: &key,
                    target,
                    inspection,
                    expected_request: None,
                    ready_to_file: true,
                },
                || NOW,
            )
            .unwrap()
        {
            ProgramInputFilingOutcome::FleetCard(card) => card.request_id,
            ProgramInputFilingOutcome::Reply(reply) => {
                assert_eq!(reply["status"], "approval_required");
                reply["request_id"].as_str().unwrap().to_owned()
            }
            _ => panic!("the inspected program should file a new approval request"),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn record_forwarded_program_yes(store: &EncryptedStore, id: &str) {
        let consumed = store
            .fenced_write(|tx| {
                filing::claim_program_input(tx, id, NOW)?;
                tx.execute(
                    "UPDATE secret_pending_requests SET consumed=1 WHERE request_id=?1",
                    [id],
                )
            })
            .unwrap();
        assert_eq!(
            consumed, 1,
            "the phone's yes must consume its pending request"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn program_input_binds_the_first_place_and_reconfirmation_ends_its_unused_yes() {
        use super::super::secret_program_places::SecretProgramFile;
        use std::{
            fs,
            os::unix::fs::{symlink, PermissionsExt},
        };

        let (root, store) = rig("program-input-bound", 95);
        let store = Arc::new(store);
        let owner = SecretProgramPlaceOwner {
            name: "key",
            incarnation: save_program_key(&store),
            machine_id: Some("machine"),
        };
        let dir = root.canonicalize().unwrap();
        let file = dir.join("tool");
        #[cfg(target_os = "linux")]
        let bytes = b"\x7fELF synthetic program";
        #[cfg(target_os = "macos")]
        let bytes = b"\xcf\xfa\xed\xfe synthetic program";
        let other_bytes = [bytes.as_slice(), b"changed"].concat();
        let facts = |data: &[u8]| SecretProgramFile {
            file: file.to_str().unwrap().into(),
            size: data.len() as u64,
            sha256: format!("{:x}", Sha256::digest(data)),
        };
        fs::write(&file, bytes).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
        let [one, two] = ["alias-one", "alias-two"].map(|entry| {
            let alias = dir.join(entry);
            symlink(&file, &alias).unwrap();
            store
                .add_secret_program_place(owner, alias.to_str().unwrap(), &facts(bytes), 1000)
                .unwrap()
                .place
        });
        let (smaller, larger) = if one.place_id < two.place_id {
            (one, two)
        } else {
            (two, one)
        };
        let mut target = target();
        target.written = facts(bytes).file;
        target.program.clone_from(&target.written);
        target.sha256 = facts(bytes).sha256;
        let key = || {
            store
                .preflight_program_start("key", owner.machine_id, &scope(), &target, 1000)
                .unwrap()
                .1
        };

        let first = store
            .check_program_input_file(key(), &target, ProgramInputRead::First)
            .await
            .unwrap();
        assert_eq!(first.place.place_id, smaller.place_id);
        assert_eq!(first.place.confirmation_id, smaller.confirmation_id);
        let id = file_inspected_program(&store, &target, &first);
        record_forwarded_program_yes(&store, &id);
        // A release may run after the other alias disappears. Reading the bound
        // alias must not mark the other place missing on the person's list.
        fs::remove_file(&larger.path).unwrap();
        let last_reading = || {
            store
                .list_secret_program_places(owner)
                .unwrap()
                .into_iter()
                .find(|place| place.place_id == larger.place_id)
                .unwrap()
                .last_reading
        };
        let before = last_reading();
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::Repeat(&first))
                .await
                .unwrap()
                .place,
            first.place
        );
        assert_eq!(last_reading(), before);
        symlink(&file, &larger.path).unwrap();
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::Release(&first.place))
                .await
                .unwrap()
                .place,
            first.place
        );

        // Confirm the changed bytes in the bound place, then restore the original
        // bytes. Only a new start may use the other place's still-valid confirmation.
        fs::write(&file, &other_bytes).unwrap();
        store
            .confirm_secret_program_place(
                owner,
                &smaller.place_id,
                &smaller.confirmation_id,
                &facts(&other_bytes),
                1000,
            )
            .unwrap();
        assert!(
            store
                .program_input_open_inspection(&id, &target)
                .unwrap()
                .is_none(),
            "confirming a changed file must end the unused yes for the previous confirmation"
        );
        fs::write(&file, bytes).unwrap();
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::First)
                .await
                .unwrap()
                .place
                .place_id,
            larger.place_id
        );
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::Repeat(&first))
                .await
                .unwrap_err(),
            ProgramInputError::Changed
        );
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::Release(&first.place))
                .await
                .unwrap_err(),
            ProgramInputError::Changed
        );

        let changed = store
            .list_secret_program_places(owner)
            .unwrap()
            .into_iter()
            .find(|place| place.place_id == smaller.place_id)
            .unwrap();
        let confirmed_again = store
            .confirm_secret_program_place(
                owner,
                &smaller.place_id,
                &changed.confirmation_id,
                &facts(bytes),
                NOW,
            )
            .unwrap();
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::First)
                .await
                .unwrap()
                .place
                .confirmation_id,
            confirmed_again.place.confirmation_id
        );
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::Release(&first.place))
                .await
                .unwrap_err(),
            ProgramInputError::Changed,
            "the original request cannot use a later confirmation even for the same bytes"
        );

        let mut same_size = bytes.to_vec();
        *same_size.last_mut().unwrap() = b'!';
        fs::write(&file, &same_size).unwrap();
        let mut changed_call = self::target();
        changed_call.written.clone_from(&target.written);
        changed_call.program.clone_from(&target.program);
        changed_call.sha256 = facts(&same_size).sha256;
        assert_eq!(
            store
                .check_program_input_file(key(), &changed_call, ProgramInputRead::First)
                .await
                .unwrap_err(),
            ProgramInputError::Changed,
            "even if the caller provides the new hash, same-sized bytes need confirmation"
        );

        fs::write(&file, bytes).unwrap();
        store
            .remove_secret_program_place(owner, &larger.place_id)
            .unwrap();
        let mut wrong_size = facts(bytes);
        wrong_size.size += 1;
        store
            .confirm_secret_program_place(
                owner,
                &smaller.place_id,
                &confirmed_again.place.confirmation_id,
                &wrong_size,
                NOW,
            )
            .unwrap();
        assert_eq!(
            store
                .check_program_input_file(key(), &target, ProgramInputRead::First)
                .await
                .unwrap_err(),
            ProgramInputError::Changed,
            "the caller cannot use a file if its size disagrees with the saved confirmation"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn file_program_request_at_a_place(
        store: &EncryptedStore,
    ) -> (
        SecretProgramPlaceOwner<'static>,
        super::super::secret_program_places::SecretProgramPlace,
        String,
    ) {
        use super::super::secret_program_places::SecretProgramFile;
        use crate::program_place_reading::ProgramFileIdentity;

        let owner = SecretProgramPlaceOwner {
            name: "key",
            incarnation: save_program_key(store),
            machine_id: Some("machine"),
        };
        let target = target();
        let file = SecretProgramFile {
            file: target.program.clone(),
            size: 12,
            sha256: target.sha256.clone(),
        };
        let place = store
            .add_secret_program_place(owner, &target.written, &file, NOW)
            .unwrap()
            .place;
        // The store receives the result of a successful file inspection, not an open file.
        let inspection = ProgramInputInspection {
            place: ProgramInputPlace {
                place_id: place.place_id.clone(),
                confirmation_id: place.confirmation_id.clone(),
            },
            written: target.written.clone(),
            observation: ProgramReading {
                file: Some(file.file),
                identity: Some(ProgramFileIdentity {
                    device: 1,
                    inode: 1,
                    size: file.size,
                    ctime: 1,
                    ctime_nsec: 0,
                }),
                sha256: Some(file.sha256),
                rule_version: 1,
                refusal: None,
            },
            release_read: false,
        };
        let id = file_inspected_program(store, &target, &inspection);
        (owner, place, id)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn removing_a_program_place_ends_its_unused_yes() {
        let (_root, store) = rig("removed-program-place", 95);
        let (owner, place, id) = file_program_request_at_a_place(&store);
        record_forwarded_program_yes(&store, &id);
        assert!(store
            .remove_secret_program_place(owner, &place.place_id)
            .unwrap());
        assert!(
            store
                .program_input_open_inspection(&id, &target())
                .unwrap()
                .is_none(),
            "removing the place must end its unused approval even if the caller never retries"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn deleting_a_saved_key_ends_its_unused_program_yes() {
        let (_root, store) = rig("deleted-program-key", 95);
        let (_, _, id) = file_program_request_at_a_place(&store);
        record_forwarded_program_yes(&store, &id);
        assert_eq!(
            store
                .secret_operator_delete_audited("key", "fixture")
                .unwrap(),
            json!({"status":"deleted"})
        );
        assert!(
            store
                .program_input_open_inspection(&id, &target())
                .unwrap()
                .is_none(),
            "deleting the key must retire its unused approval, not just hide it from name lookup"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn cancelling_a_program_request_stops_polling_for_its_fleet_card() {
        let (_root, store) = rig("cancel-program-fleet-card", 95);
        crate::test_support::secret_page::switched(
            &store,
            "22222222222222222222222222222222",
            true,
        );
        file_program_request_at_a_place(&store);
        let needs_feed = || store.access_feed_needed(|| NOW).unwrap();
        assert!(needs_feed(), "the live card needs the Approvals feed");
        assert!(store
            .cancel_program_start(&scope(), START, true, NOW)
            .unwrap());
        assert!(
            !needs_feed(),
            "a cancelled request must not keep the Approvals feed polling for its card"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn cancelling_a_program_request_takes_it_out_of_the_phone_pending_queue() {
        let (_root, store) = rig("cancel-program-phone-request", 95);
        let (_, _, id) = file_program_request_at_a_place(&store);
        let consumed = || {
            store
                .with_raw_conn(|conn| {
                    conn.query_row(
                        "SELECT consumed FROM secret_pending_requests WHERE request_id=?1",
                        [&id],
                        |row| row.get::<_, bool>(0),
                    )
                })
                .unwrap()
        };
        assert!(
            !consumed(),
            "the phone request starts out waiting for an answer"
        );
        assert!(store
            .cancel_program_start(&scope(), START, true, NOW)
            .unwrap());
        assert!(consumed(), "a cancelled request must stop counting as a pending approval while retaining its statement");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_request_at_its_deadline_is_no_longer_reported_as_cancelled() {
        let (_root, store) = rig("cancel-expired-program", 95);
        let (_, _, id) = file_program_request_at_a_place(&store);
        assert!(store
            .program_input_open_inspection(&id, &target())
            .unwrap()
            .is_some());
        assert!(!store
            .cancel_program_start(&scope(), START, true, DEADLINE)
            .unwrap());
        assert!(store
            .program_input_open_inspection(&id, &target())
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_file_refusal_does_not_hide_that_the_saved_key_was_deleted_during_the_read() {
        let (_root, store) = rig("file-refusal-deleted-key", 95);
        save_program_key(&store);
        enable_program_requests(&store);
        let scope = scope();
        let target = target();
        let preflight =
            || store.preflight_program_start("key", Some("machine"), &scope, &target, NOW);
        let (start, key) = preflight().unwrap();
        assert_eq!(start, ProgramStart::Unknown);
        let finish = || store.finish_program_file_refusal(&scope, &key, &target, None, || NOW);
        assert_eq!(
            finish(),
            Ok(ProgramFileRefusal::Apply),
            "the current key may report its file refusal"
        );

        store
            .secret_operator_delete_audited("key", "fixture")
            .unwrap();
        assert_eq!(
            finish(),
            Ok(ProgramFileRefusal::Retry),
            "the caller must recheck the key instead of seeing a file error for a deleted key"
        );
        assert_eq!(preflight().err(), Some(SecretError::NotFound));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test(start_paused = true)]
    async fn sweep_ends_a_program_request_at_its_deadline_without_waiting_for_a_retry() {
        use std::time::Duration;

        let (_root, store) = rig("program-open-cleanup", 95);
        let (_, _, id) = file_program_request_at_a_place(&store);
        record_forwarded_program_yes(&store, &id);
        let started = tokio::time::Instant::now();
        let now = || NOW + i64::try_from(started.elapsed().as_millis()).unwrap();
        let count = |table: &str| {
            store
                .with_raw_conn(|conn| {
                    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                        row.get::<_, i64>(0)
                    })
                })
                .unwrap()
        };
        tokio::time::advance(Duration::from_millis(
            u64::try_from(DEADLINE - NOW - 1).unwrap(),
        ))
        .await;
        store.sweep_agent_card_filings(now(), false).unwrap();
        assert_eq!(
            count("secret_program_open_starts"),
            1,
            "the caller still has time to use the request"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        store.sweep_agent_card_filings(now(), false).unwrap();
        assert_eq!(
            count("secret_program_open_starts"),
            0,
            "the sweep must retire the expired request even if the caller never retries"
        );
        assert_eq!(
            count("secret_filed_requests"),
            1,
            "the filed statement is retained to recognize late answers"
        );

        tokio::time::advance(Duration::from_secs(31 * 86_400)).await;
        store.sweep_agent_card_filings(now(), false).unwrap();
        assert_eq!(
            count("secret_filed_requests"),
            0,
            "the retained statement can be cleaned up later"
        );
        assert_eq!(count("secret_program_open_starts"), 0);
    }
}
