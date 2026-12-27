//! Read and prepare portable saved secrets and module items without writing either vault.

use super::{module_secrets::ModuleSecretOwner, sync::restore_names::RestoreNameReadError};
use crate::recovery::restore_summary::{RestoreOutcome, RestoreReason};

#[path = "store_restore_module_items.rs"]
pub(super) mod module_items;
#[path = "store_restore_saved_secrets.rs"]
pub(super) mod saved_secrets;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RestoreItemReadError {
    Storage,
}

impl From<rusqlite::Error> for RestoreItemReadError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

impl From<RestoreNameReadError> for RestoreItemReadError {
    fn from(_: RestoreNameReadError) -> Self {
        Self::Storage
    }
}

pub(super) enum RestoreItemRow<T> {
    Decided {
        outcome: RestoreOutcome,
        reason: RestoreReason,
        owner: Option<ModuleSecretOwner>,
    },
    Candidate(T),
}

pub(super) enum RestoreItemPreparation<T> {
    Ready(T),
    AlreadyHere,
    Skipped(RestoreReason),
}

fn skipped<T>(reason: RestoreReason) -> RestoreItemRow<T> {
    RestoreItemRow::Decided {
        outcome: RestoreOutcome::Skipped,
        reason,
        owner: None,
    }
}

fn damaged<T>() -> RestoreItemRow<T> {
    RestoreItemRow::Decided {
        outcome: RestoreOutcome::Damaged,
        reason: RestoreReason::Unreadable,
        owner: None,
    }
}

// Only conversion of a value SQLite successfully read can make one row damaged.
// A query failure aborts restore, even if a later row might have been readable.
pub(super) fn decoded_column<T>(
    value: rusqlite::Result<T>,
) -> Result<Option<T>, RestoreItemReadError> {
    match value {
        Ok(value) => Ok(Some(value)),
        Err(
            rusqlite::Error::FromSqlConversionFailure(..)
            | rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::IntegralValueOutOfRange(..)
            | rusqlite::Error::Utf8Error(..),
        ) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
#[path = "store_restore_items_tests.rs"]
mod tests;
