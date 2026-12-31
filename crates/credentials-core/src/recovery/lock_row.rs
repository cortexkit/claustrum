//! Authenticated local state for the recovery lock, separate from the kept key.

use super::lock_entry::{InvalidLockEntry, LockEntry, VerifiedLockEntry};
use super::lock_file::{lock_file_key_id, temporary_lock_file_key_id};
use super::wrap_file::DIRECTORY;
use crate::envelope::{self, RecordBinding};
use crate::MasterKey;
use cortexkit_store::StoreError;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt, fs, io, path::Path};

const BINDING: RecordBinding<'static> = RecordBinding {
    credential_id: "recovery-lock|row",
    record_version: 1,
};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct AcceptedLockEntry {
    pub entry: LockEntry,
    pub recovery_key_id: String,
    pub entry_sha256: [u8; 32],
    pub file_sha256: [u8; 32],
}

impl AcceptedLockEntry {
    pub fn verified(&self, account_id: &str) -> Result<VerifiedLockEntry, InvalidLockEntry> {
        let entry = self.entry.validate(account_id)?;
        if entry.link().body_sha256 != self.entry_sha256
            || entry.recovery_key_id() != self.recovery_key_id
        {
            return Err(InvalidLockEntry);
        }
        Ok(entry)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LockVerdictReason {
    OwnKeyDiffers,
    PeerDiffers,
    EntryWaits,
    KnownIdOtherHalves,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct LockVerdict {
    pub entry_sha256: [u8; 32],
    pub reason: LockVerdictReason,
}

/// Backup coverage and the stored verdict, checked while the vault is open.
#[derive(Clone, Copy, Default)]
pub struct RecoveryLockHealth {
    pub verdict: Option<LockVerdictReason>,
    pub own_wrap_opens: bool,
    pub lock_file_opens: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryLockRow {
    pub account_id: String,
    pub accepted: Option<AcceptedLockEntry>,
    pub waiting: Option<LockEntry>,
    pub prepared: Option<LockEntry>,
    pub verdict: Option<LockVerdict>,
    /// A peer can contradict the accepted entry even while another entry waits.
    pub peer_contradicts_accepted: bool,
}

impl RecoveryLockRow {
    pub fn new(account_id: &str) -> Self {
        Self {
            account_id: account_id.to_owned(),
            accepted: None,
            waiting: None,
            prepared: None,
            verdict: None,
            peer_contradicts_accepted: false,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.accepted.is_none()
            && self.waiting.is_none()
            && self.prepared.is_none()
            && self.verdict.is_none()
            && !self.peer_contradicts_accepted
    }
}

#[derive(Clone, Copy)]
pub enum LockSetActor<'a> {
    Engram,
    Person(&'a str),
}

#[derive(Debug)]
pub enum RecoveryLockError {
    Store(StoreError),
    Sqlite(rusqlite::Error),
    File(io::Error),
    Encode(serde_json::Error),
    Seal,
    InvalidState,
}

impl fmt::Display for RecoveryLockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("could not store recovery lock state")
    }
}

impl std::error::Error for RecoveryLockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(err) => Some(err),
            Self::Sqlite(err) => Some(err),
            Self::File(err) => Some(err),
            Self::Encode(err) => Some(err),
            Self::Seal | Self::InvalidState => None,
        }
    }
}

impl From<rusqlite::Error> for RecoveryLockError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

impl From<io::Error> for RecoveryLockError {
    fn from(err: io::Error) -> Self {
        Self::File(err)
    }
}

impl From<serde_json::Error> for RecoveryLockError {
    fn from(err: serde_json::Error) -> Self {
        Self::Encode(err)
    }
}

#[derive(Serialize)]
struct StoredRow {
    singleton: i64,
    account_id: String,
    accepted: Option<String>,
    waiting: Option<String>,
    prepared: Option<String>,
    verdict: Option<String>,
    peer_contradicts_accepted: i64,
}

impl StoredRow {
    // Hash the stored text, not the decoded entries: no change to the row's
    // bytes can be hidden by parsing it into the same values.
    fn digest(&self) -> Result<[u8; 32], serde_json::Error> {
        Ok(Sha256::digest(serde_json::to_vec(self)?).into())
    }

    fn decode(self) -> Option<RecoveryLockRow> {
        fn optional<T: serde::de::DeserializeOwned>(value: Option<String>) -> Option<Option<T>> {
            value.as_deref().map(serde_json::from_str).transpose().ok()
        }

        if !crate::valid_ulid(&self.account_id) {
            return None;
        }
        Some(RecoveryLockRow {
            account_id: self.account_id,
            accepted: optional(self.accepted)?,
            waiting: optional(self.waiting)?,
            prepared: optional(self.prepared)?,
            verdict: optional(self.verdict)?,
            peer_contradicts_accepted: self.peer_contradicts_accepted == 1,
        })
    }
}

/// A row that doesn't authenticate is absent. A query failure is not absence.
pub(crate) fn read_row(
    conn: &Connection,
    master_key: &MasterKey,
) -> Result<Option<RecoveryLockRow>, RecoveryLockError> {
    let result = conn
        .query_row(
            "SELECT singleton, account_id, accepted_entry, waiting_entry, prepared_entry, \
                verdict, peer_contradicts_accepted, sealed_digest FROM recovery_lock \
         WHERE singleton = 1",
            [],
            |r| {
                let stored = StoredRow {
                    singleton: r.get(0)?,
                    account_id: r.get(1)?,
                    accepted: r.get(2)?,
                    waiting: r.get(3)?,
                    prepared: r.get(4)?,
                    verdict: r.get(5)?,
                    peer_contradicts_accepted: r.get(6)?,
                };
                Ok((stored, r.get::<_, Vec<u8>>(7)?))
            },
        )
        .optional();
    let (stored, sealed) = match result {
        Ok(Some(pair)) => pair,
        Ok(None)
        | Err(
            rusqlite::Error::InvalidColumnType(..) | rusqlite::Error::FromSqlConversionFailure(..),
        ) => {
            return Ok(None);
        }
        Err(err) => return Err(err.into()),
    };
    let Ok(digest) = envelope::open(master_key, &sealed, &BINDING) else {
        return Ok(None);
    };
    if digest.as_slice() != stored.digest()? {
        return Ok(None);
    }
    Ok(stored.decode())
}

/// Save state in the caller's transaction, using the key that will open the row.
pub(crate) fn write_row_tx(
    tx: &Transaction<'_>,
    master_key: &MasterKey,
    row: &RecoveryLockRow,
) -> Result<(), RecoveryLockError> {
    fn optional<T: Serialize>(value: Option<&T>) -> Result<Option<String>, serde_json::Error> {
        value.map(serde_json::to_string).transpose()
    }

    if !crate::valid_ulid(&row.account_id)
        || (row.peer_contradicts_accepted && row.accepted.is_none())
    {
        return Err(RecoveryLockError::InvalidState);
    }
    if row.is_empty() {
        return delete_row_tx(tx);
    }
    let stored = StoredRow {
        singleton: 1,
        account_id: row.account_id.clone(),
        accepted: optional(row.accepted.as_ref())?,
        waiting: optional(row.waiting.as_ref())?,
        prepared: optional(row.prepared.as_ref())?,
        verdict: optional(row.verdict.as_ref())?,
        peer_contradicts_accepted: i64::from(row.peer_contradicts_accepted),
    };
    let sealed = envelope::seal(master_key, &stored.digest()?, &BINDING)
        .map_err(|_| RecoveryLockError::Seal)?;
    tx.execute(
        "INSERT INTO recovery_lock (singleton, account_id, accepted_entry, waiting_entry, \
             prepared_entry, verdict, peer_contradicts_accepted, sealed_digest) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(singleton) DO UPDATE SET \
             account_id = excluded.account_id, accepted_entry = excluded.accepted_entry, \
             waiting_entry = excluded.waiting_entry, prepared_entry = excluded.prepared_entry, \
             verdict = excluded.verdict, peer_contradicts_accepted = excluded.peer_contradicts_accepted, \
             sealed_digest = excluded.sealed_digest",
        params![stored.singleton, stored.account_id, stored.accepted, stored.waiting,
                stored.prepared, stored.verdict, stored.peer_contradicts_accepted, sealed],
    )?;
    Ok(())
}

pub(crate) fn delete_row_tx(tx: &Transaction<'_>) -> Result<(), RecoveryLockError> {
    tx.execute("DELETE FROM recovery_lock", [])?;
    Ok(())
}

/// Remove lock temporaries and, when there is no entry to keep, named locks.
pub(crate) fn remove_lock_files(data_dir: &Path, include_published: bool) -> io::Result<()> {
    let dir = data_dir.join(DIRECTORY);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    let mut removed = false;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if temporary_lock_file_key_id(&name).is_some()
            || (include_published && lock_file_key_id(&name).is_some())
        {
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    // A previous attempt can have removed the locks without syncing the directory.
    // Always sync before forgetting the account that gives the cleanup its authority.
    #[cfg(unix)]
    if removed || include_published {
        fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = removed;
    Ok(())
}
