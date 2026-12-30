//! Public bookkeeping for transfer cleanup and status. Nothing here restores a live request.

use super::{
    federation_store::{read_setting, write_setting_tx},
    EncryptedStore, StoreOpError,
};
use crate::{
    federation::{is_lower_hex_16_bytes, is_lower_hex_sha256},
    recovery_transfer::RefusalCode,
};
use rusqlite::{Connection, Transaction};
use serde::{Deserialize, Serialize};

#[path = "store_recovery_transfer_generation.rs"]
mod generation;

const WITHDRAWALS_SETTING: &str = "recovery.transfer_withdrawals";
const PROGRESS_SETTING: &str = "recovery.transfer_progress";

// THRESHOLD: Keep at most one cleanup obligation per reserved request ID.
const MAX_RECOVERY_TRANSFER_WITHDRAWALS: usize = 64;

/// A pending cleanup obligation, not a replay reservation or evidence of approval.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransferWithdrawal {
    pub request_id: String,
    pub request_sha256: String,
    pub expires_at_ms: u64,
}

impl RecoveryTransferWithdrawal {
    fn is_valid(&self) -> bool {
        is_lower_hex_16_bytes(&self.request_id) && is_lower_hex_sha256(&self.request_sha256)
    }
}

#[derive(Debug)]
pub enum RecoveryTransferWithdrawalError {
    Conflict,
    Capacity,
    Store(StoreOpError),
}

impl std::fmt::Display for RecoveryTransferWithdrawalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict => {
                f.write_str("a different withdrawal is already pending for the request")
            }
            Self::Capacity => f.write_str("the recovery transfer withdrawal set is full"),
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for RecoveryTransferWithdrawalError {}

impl From<StoreOpError> for RecoveryTransferWithdrawalError {
    fn from(error: StoreOpError) -> Self {
        Self::Store(error)
    }
}

/// Only phases written to disk. Waiting and approved are observations of a live request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryTransferProgressState {
    Requesting,
    Committing,
    Stored,
    Declined,
    Expired,
    Cancelled,
    Failed,
    Unfinished,
}

/// Closed status codes keep arbitrary text out of the saved record.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryTransferProgressCode {
    RecoveryTransferDeclined,
    RecoveryTransferExpired,
    RecoveryChangeUnfinished,
    RecoveryKeyChanged,
    VaultUpdateNeeded,
    TransferSenderChanged,
    TransferSenderUnavailable,
    TransferReplyInvalid,
    TransferComputerRemoved,
    #[serde(untagged)]
    Peer(RefusalCode),
}

/// The last receiving attempt's public status. It never proves a request is live.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransferProgress {
    pub request_id: String,
    pub boot_id: String,
    pub recovery_key_id: String,
    pub state: RecoveryTransferProgressState,
    pub expires_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<RecoveryTransferProgressCode>,
}

impl RecoveryTransferProgress {
    /// Read the saved phase as-is. The caller must not infer liveness even when the boot ID matches.
    pub fn read(conn: &Connection) -> rusqlite::Result<Option<Self>> {
        let Some(value) = read_setting(conn, PROGRESS_SETTING)? else {
            return Ok(None);
        };
        let progress: Self =
            serde_json::from_str(&value).map_err(|_| rusqlite::Error::InvalidQuery)?;
        if !progress.has_valid_ids() {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(Some(progress))
    }

    fn has_valid_ids(&self) -> bool {
        [&self.request_id, &self.boot_id, &self.recovery_key_id]
            .into_iter()
            .all(|id| is_lower_hex_16_bytes(id))
    }
}

impl EncryptedStore {
    /// Run a synchronous, store-free step under the writer fence only if the
    /// giving request's generation has not changed.
    pub fn while_recovery_transfer_generation<T>(
        &self,
        generation: u64,
        action: impl FnOnce() -> T,
    ) -> Result<Option<T>, StoreOpError> {
        self.fenced_write(|tx| {
            Ok((Self::read_recovery_transfer_generation(tx)? == generation).then(action))
        })
        .map_err(Into::into)
    }

    /// Read cleanup obligations on the live store or after an ordinary reopen.
    pub fn recovery_transfer_withdrawals(
        &self,
    ) -> Result<Vec<RecoveryTransferWithdrawal>, StoreOpError> {
        Ok(self.store.with_conn(read_withdrawals)?)
    }

    /// Record cleanup before filing the approval card. An exact repeat leaves the setting unchanged.
    pub fn insert_recovery_transfer_withdrawal(
        &self,
        entry: &RecoveryTransferWithdrawal,
    ) -> Result<(), RecoveryTransferWithdrawalError> {
        use RecoveryTransferWithdrawalError::{Capacity, Conflict};
        if !entry.is_valid() {
            return Err(StoreOpError::Encode("invalid recovery transfer withdrawal".into()).into());
        }
        self.fenced_write_or_rollback(|tx| {
            let mut entries = read_withdrawals(tx)?;
            if let Some(existing) = entries
                .iter()
                .find(|row| row.request_id == entry.request_id)
            {
                return Ok(if existing == entry {
                    Ok(())
                } else {
                    Err(Conflict)
                });
            }
            if entries.len() == MAX_RECOVERY_TRANSFER_WITHDRAWALS {
                return Ok(Err(Capacity));
            }
            entries.push(entry.clone());
            write_json(tx, WITHDRAWALS_SETTING, &entries)?;
            Ok(Ok(()))
        })
        .map_err(StoreOpError::from)?
    }

    /// Remove only the obligation the caller checked, even if a later request reused the ID.
    pub fn remove_recovery_transfer_withdrawal(
        &self,
        entry: &RecoveryTransferWithdrawal,
    ) -> Result<bool, StoreOpError> {
        Ok(self.fenced_write(|tx| {
            let mut entries = read_withdrawals(tx)?;
            let Some(index) = entries.iter().position(|row| row == entry) else {
                return Ok(false);
            };
            entries.remove(index);
            if entries.is_empty() {
                tx.execute(
                    "DELETE FROM settings WHERE name = ?1",
                    [WITHDRAWALS_SETTING],
                )?;
            } else {
                write_json(tx, WITHDRAWALS_SETTING, &entries)?;
            }
            Ok(true)
        })?)
    }

    pub fn recovery_transfer_progress(
        &self,
    ) -> Result<Option<RecoveryTransferProgress>, StoreOpError> {
        Ok(self.store.with_conn(RecoveryTransferProgress::read)?)
    }

    /// Start a new record before peer work. Only this write can replace another attempt's record.
    pub fn start_recovery_transfer_progress(
        &self,
        progress: &RecoveryTransferProgress,
    ) -> Result<(), StoreOpError> {
        if !progress.has_valid_ids()
            || progress.state != RecoveryTransferProgressState::Requesting
            || progress.code.is_some()
        {
            return Err(StoreOpError::Encode(
                "invalid starting recovery transfer progress".into(),
            ));
        }
        Ok(self.fenced_write(|tx| write_json(tx, PROGRESS_SETTING, progress))?)
    }

    /// A late write for a different request returns false and leaves the current record alone.
    pub fn update_recovery_transfer_progress(
        &self,
        request_id: &str,
        state: RecoveryTransferProgressState,
        expires_at_ms: u64,
        code: Option<RecoveryTransferProgressCode>,
    ) -> Result<bool, StoreOpError> {
        if state == RecoveryTransferProgressState::Requesting {
            return Err(StoreOpError::Encode(
                "a progress update may not start a request".into(),
            ));
        }
        Ok(self.fenced_write(|tx| {
            let Some(mut progress) = RecoveryTransferProgress::read(tx)? else {
                return Ok(false);
            };
            if progress.request_id != request_id {
                return Ok(false);
            }
            progress.state = state;
            progress.expires_at_ms = expires_at_ms;
            progress.code = code;
            write_json(tx, PROGRESS_SETTING, &progress)?;
            Ok(true)
        })?)
    }
}

fn read_withdrawals(conn: &Connection) -> rusqlite::Result<Vec<RecoveryTransferWithdrawal>> {
    let Some(value) = read_setting(conn, WITHDRAWALS_SETTING)? else {
        return Ok(Vec::new());
    };
    let entries: Vec<RecoveryTransferWithdrawal> =
        serde_json::from_str(&value).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let mut ids = std::collections::BTreeSet::new();
    if entries.len() > MAX_RECOVERY_TRANSFER_WITHDRAWALS
        || !entries
            .iter()
            .all(|row| row.is_valid() && ids.insert(&row.request_id))
    {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(entries)
}

fn write_json(tx: &Transaction<'_>, name: &str, value: &impl Serialize) -> rusqlite::Result<()> {
    let encoded = serde_json::to_string(value)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    write_setting_tx(tx, name, &encoded)
}

pub(super) fn discard_for_recovery(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM settings WHERE name IN (?1, ?2)",
        [WITHDRAWALS_SETTING, PROGRESS_SETTING],
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "store_recovery_transfer_tests.rs"]
mod tests;
