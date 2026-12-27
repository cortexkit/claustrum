//! Check portable rows from one verified source against one destination snapshot.

use super::{
    restore_items::{
        module_items::{visit_restore_module_items, RestoreModulePlaces},
        saved_secrets::visit_restore_saved_secrets,
        RestoreItemPreparation, RestoreItemReadError, RestoreItemRow,
    },
    restore_keys::{visit_restore_keys, RestoreKeyKind, RestoreKeyRow},
    restore_source::RestoreSourceSnapshot,
    sync::restore_names::RestoreNames,
    EncryptedStore, RestoreSourceError,
};
use crate::recovery::{
    restore_context::RestoreRunContext,
    restore_receipt::{self, RestoreReceiptError, RestoreReplay},
    restore_summary::{
        RestoreEntryDetail, RestoreItemType, RestoreOutcome, RestoreReason, RestoreSummary,
        RestoreSummaryBuilder, RestoreSummaryError,
    },
    RecoveryKey, WrapRead,
};
use cortexkit_store::StorageDescriptor;
use rusqlite::Transaction;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreMode {
    Check,
}

#[derive(Debug, Eq, PartialEq)]
pub struct RestoreReport {
    pub summary: RestoreSummary,
    pub replay: bool,
}

/// No refusal carries context strings, file paths or underlying storage errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreError {
    ReceiptBindingMismatch,
    ReceiptDamaged,
    Source(RestoreSourceError),
    Storage,
    InvalidSummary,
}

impl fmt::Display for RestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReceiptBindingMismatch => {
                f.write_str("restore run context does not match the stored receipt")
            }
            Self::ReceiptDamaged => f.write_str("restore receipt is damaged"),
            Self::Source(error) => fmt::Display::fmt(error, f),
            Self::Storage => f.write_str("restore storage failed"),
            Self::InvalidSummary => f.write_str("invalid restore summary"),
        }
    }
}

impl std::error::Error for RestoreError {}

impl From<RestoreReceiptError> for RestoreError {
    fn from(error: RestoreReceiptError) -> Self {
        match error {
            RestoreReceiptError::BindingMismatch => Self::ReceiptBindingMismatch,
            RestoreReceiptError::Damaged => Self::ReceiptDamaged,
            RestoreReceiptError::Storage => Self::Storage,
        }
    }
}

impl From<RestoreItemReadError> for RestoreError {
    fn from(error: RestoreItemReadError) -> Self {
        match error {
            RestoreItemReadError::Storage => Self::Storage,
        }
    }
}

impl From<RestoreSummaryError> for RestoreError {
    fn from(_: RestoreSummaryError) -> Self {
        Self::InvalidSummary
    }
}

impl EncryptedStore {
    /// Check what a confirmed restore would add to this vault without writing to it.
    /// A matching receipt returns the committed summary without opening the source.
    ///
    /// The caller must freshly authorize the run (including a replay), obtain consent,
    /// and verify the confirmed plan, active run, document and entry digests. The source
    /// must be a consistent, private disposable copy, never the prepared backup or a live
    /// vault. The caller must prevent concurrent source writes and delete inherited rows
    /// from `cortexkit_fence`: the old writer's epoch can otherwise block writes to the
    /// copy. This operation may open and migrate the copy; it does not verify the caller's
    /// authority. The caller supplies the wrap read using the key id in its authenticated
    /// filename.
    pub fn restore_running_vault(
        &self,
        source: &StorageDescriptor,
        wrap: &WrapRead,
        recovery_key: &RecoveryKey,
        context: &RestoreRunContext,
        mode: RestoreMode,
    ) -> Result<RestoreReport, RestoreError> {
        // The context's constructors validate even inputs that canonicalization drops.
        let receipt = self
            .store
            .with_conn(|conn| Ok(restore_receipt::lookup(conn, context)))
            .map_err(|_| RestoreError::Storage)??;
        if let Some(RestoreReplay(summary)) = receipt {
            return Ok(RestoreReport {
                summary,
                replay: true,
            });
        }

        self.with_restore_source(source, wrap, recovery_key, |source| match mode {
            RestoreMode::Check => {
                let summary = self
                    .store
                    .with_conn(|conn| {
                        let dest = conn.unchecked_transaction()?;
                        Ok(self.classify_restore(&source, &dest, context))
                    })
                    .map_err(|_| RestoreError::Storage)??;
                Ok(RestoreReport {
                    summary,
                    replay: false,
                })
            }
        })
        .map_err(RestoreError::Source)?
    }

    fn classify_restore(
        &self,
        source: &RestoreSourceSnapshot<'_>,
        dest: &Transaction<'_>,
        context: &RestoreRunContext,
    ) -> Result<RestoreSummary, RestoreError> {
        let names = RestoreNames::read(dest, &self.key).map_err(RestoreItemReadError::from)?;
        let mut places = RestoreModulePlaces::default();
        let mut summary = RestoreSummaryBuilder::default();

        visit_restore_keys(source, |position, row| -> Result<(), RestoreError> {
            let (item_type, outcome, reason, chat_number) = match row {
                RestoreKeyRow::Decided {
                    item_type,
                    outcome,
                    reason,
                    chat_number,
                } => (item_type, outcome, Some(reason), chat_number),
                RestoreKeyRow::Candidate(candidate) => {
                    let kind = candidate.kind;
                    let (outcome, reason) = if let Some(outcome) = names
                        .key_taken_outcome(&candidate, &self.key)
                        .map_err(RestoreItemReadError::from)?
                    {
                        (outcome, None)
                    } else {
                        match candidate.prepare() {
                            Ok(_) => (RestoreOutcome::Restored, None),
                            Err(reason) => (RestoreOutcome::Skipped, Some(reason)),
                        }
                    };
                    let chat_number = match kind {
                        RestoreKeyKind::Static => None,
                        RestoreKeyKind::Chat(number) => Some(number),
                    };
                    (kind.item_type(), outcome, reason, chat_number)
                }
            };
            let detail =
                chat_number.map_or(RestoreEntryDetail::None, RestoreEntryDetail::ChatNumber);
            Ok(summary.record(item_type, position, outcome, reason, detail)?)
        })?;

        visit_restore_saved_secrets(source, |position, row| -> Result<(), RestoreError> {
            let (outcome, reason) = match row {
                RestoreItemRow::Decided {
                    outcome, reason, ..
                } => (outcome, Some(reason)),
                RestoreItemRow::Candidate(candidate) => {
                    preparation_decision(candidate.prepare(self, &names)?)
                }
            };
            Ok(summary.record(
                RestoreItemType::SavedSecret,
                position,
                outcome,
                reason,
                RestoreEntryDetail::None,
            )?)
        })?;

        visit_restore_module_items(
            source,
            context,
            |position, row| -> Result<(), RestoreError> {
                let (outcome, reason, owner) = match row {
                    RestoreItemRow::Decided {
                        outcome,
                        reason,
                        owner,
                    } => (outcome, Some(reason), owner),
                    RestoreItemRow::Candidate(candidate) => {
                        let owner = candidate.owner.clone();
                        let (outcome, reason) =
                            preparation_decision(candidate.prepare(&names, &mut places)?);
                        (outcome, reason, Some(owner))
                    }
                };
                let detail = owner
                    .as_ref()
                    .map_or(RestoreEntryDetail::None, RestoreEntryDetail::ModuleId);
                Ok(summary.record(
                    RestoreItemType::ModuleItem,
                    position,
                    outcome,
                    reason,
                    detail,
                )?)
            },
        )?;

        Ok(summary.finish()?)
    }
}

fn preparation_decision<T>(
    preparation: RestoreItemPreparation<T>,
) -> (RestoreOutcome, Option<RestoreReason>) {
    match preparation {
        RestoreItemPreparation::Ready(_) => (RestoreOutcome::Restored, None),
        RestoreItemPreparation::AlreadyHere => (RestoreOutcome::AlreadyHere, None),
        RestoreItemPreparation::Skipped(reason) => (RestoreOutcome::Skipped, Some(reason)),
    }
}

#[cfg(test)]
#[path = "store_restore_tests.rs"]
mod tests;
