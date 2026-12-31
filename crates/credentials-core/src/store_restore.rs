//! Check and apply portable rows from a verified source snapshot.

#[path = "store_restore_writer.rs"]
mod writer;

use super::{
    audit_store::append_audit_tx,
    restore_items::{
        module_items::{visit_restore_module_items, RestoreModulePlaces},
        saved_secrets::{visit_restore_saved_secrets, RestoreLocalPrograms},
        RestoreItemPreparation, RestoreItemReadError, RestoreItemRow,
    },
    restore_keys::{visit_restore_keys, RestoreKeyKind, RestoreKeyRow},
    restore_source::RestoreSourceSnapshot,
    sync::restore_names::RestoreNames,
    EncryptedStore, RestoreSourceError,
};
use crate::audit::{AuditOp, AuditRecord};
use crate::recovery::{
    recovery_key_id,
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
use writer::RestoreWriter;

#[cfg(test)]
type AfterClassification =
    std::sync::Arc<dyn Fn(&RestoreRunContext, &RestoreSummary) + Send + Sync>;

#[cfg(test)]
type BeforeLaterKeyReread = Box<dyn FnOnce(&Transaction<'_>, &str) + Send>;

#[cfg(test)]
type ConfigureSourceReader = Box<dyn FnOnce(&mut rusqlite::Connection) + Send>;

#[cfg(test)]
#[derive(Default)]
pub(super) struct RestoreTestHooks {
    after_classification: std::sync::Mutex<Option<AfterClassification>>,
    before_later_key_reread: std::sync::Mutex<Option<BeforeLaterKeyReread>>,
    pub(super) configure_source_reader: std::sync::Mutex<Option<ConfigureSourceReader>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreMode {
    Check,
    Apply,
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
    /// Record the choice to continue without this vault's items. The caller must
    /// authorize the run and have a verified step that needed the earlier key.
    /// Returns false if the run has already placed its items.
    pub fn skip_restore_earlier_key(
        &self,
        context: &RestoreRunContext,
        needs_key_id: Option<&str>,
    ) -> Result<bool, RestoreError> {
        let summary = RestoreSummary::skip_earlier_key(needs_key_id)?;
        let mut no_commit = None;
        let committed = self.epoch_fenced_transaction(|tx| {
            match restore_receipt::lookup(tx, context) {
                Ok(None) => (),
                replay => {
                    no_commit = Some(replay.map(|receipt| {
                        receipt.is_some_and(|RestoreReplay(summary)| summary.skipped().is_some())
                    }));
                    return Err(rusqlite::Error::InvalidQuery);
                }
            }
            if let Err(error) = restore_receipt::insert(tx, context, &summary) {
                no_commit = Some(Err(error));
                return Err(rusqlite::Error::InvalidQuery);
            }
            self.audit_restore_key_use(tx, "restore-key-use:skip", needs_key_id.map(str::to_owned))
        });
        if let Some(result) = no_commit {
            return result.map_err(RestoreError::from);
        }
        committed.map(|()| true).map_err(|_| RestoreError::Storage)
    }

    /// Record the first use of an earlier key by the vault, not a release to another module.
    pub fn audit_earlier_restore_key(&self, key: &RecoveryKey) -> Result<(), RestoreError> {
        self.epoch_fenced_transaction(|tx| {
            self.audit_restore_key_use(tx, "restore-key-use:earlier", Some(recovery_key_id(key)))
        })
        .map_err(|_| RestoreError::Storage)
    }

    fn audit_restore_key_use(
        &self,
        tx: &Transaction<'_>,
        selector: &str,
        id: Option<String>,
    ) -> rusqlite::Result<()> {
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: AuditOp::RestoreKeyServed,
                credential_id: Some(selector.into()),
                payload_hash: id,
                actor: "vault".into(),
                alarm: None,
            },
        )?;
        Ok(())
    }

    /// Read the committed summary without opening the source or modifying this vault.
    /// Only an absent receipt returns `None`; a damaged or mismatched receipt is an error.
    /// The caller must freshly authorize the run and use its verified context.
    pub fn replay_restore_receipt(
        &self,
        context: &RestoreRunContext,
    ) -> Result<Option<RestoreSummary>, RestoreError> {
        let receipt = self
            .store
            .with_conn(|conn| Ok(restore_receipt::lookup(conn, context)))
            .map_err(|_| RestoreError::Storage)??;
        Ok(receipt.map(|RestoreReplay(summary)| summary))
    }

    /// Check what a confirmed restore would add, or apply it atomically to this vault.
    /// A matching receipt returns the committed summary without opening the source.
    ///
    /// The caller must freshly authorize the run (including a replay), obtain consent,
    /// and verify the confirmed plan, active run, document and entry digests. The source
    /// must be a consistent, private disposable copy, never the prepared backup or a live
    /// vault. The caller must prevent concurrent source writes. This operation verifies
    /// the copy before clearing the previous writer's `cortexkit_fence` rows under the
    /// copy's own lease. It may migrate the copy; it does not verify the caller's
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
        if let Some(summary) = self.replay_restore_receipt(context)? {
            return Ok(RestoreReport {
                summary,
                replay: true,
            });
        }

        let this_computer = context.this_computer_machine_id().is_some();
        self.with_restore_source(source, wrap, recovery_key, this_computer, |source| {
            // Use the same lock order as placement. The preview may classify a
            // pending replacement, but must never persist anything to do so.
            let order = self.replacement.write_order.lock().unwrap();
            let summary = self
                .store
                .with_conn(|conn| {
                    let dest = conn.unchecked_transaction()?;
                    Ok(self.classify_restore(&source, &dest, context, None))
                })
                .map_err(|_| RestoreError::Storage)??;
            drop(order);
            match mode {
                RestoreMode::Check => Ok(RestoreReport {
                    summary,
                    replay: false,
                }),
                RestoreMode::Apply => {
                    #[cfg(test)]
                    {
                        // Other callers may write or reach the same hook while an apply is paused.
                        let hook = self
                            .restore_test_hooks
                            .after_classification
                            .lock()
                            .unwrap()
                            .clone();
                        if let Some(hook) = hook {
                            hook(context, &summary);
                        }
                    }
                    self.apply_restore(&source, context)
                }
            }
        })
        .map_err(RestoreError::Source)?
    }

    #[cfg(test)]
    pub(super) fn set_restore_after_classification_hook(
        &self,
        hook: impl Fn(&RestoreRunContext, &RestoreSummary) + Send + Sync + 'static,
    ) {
        *self.restore_test_hooks.after_classification.lock().unwrap() =
            Some(std::sync::Arc::new(hook));
    }

    fn apply_restore(
        &self,
        source: &RestoreSourceSnapshot<'_>,
        context: &RestoreRunContext,
    ) -> Result<RestoreReport, RestoreError> {
        let actor = format!("restore:{}", source.key.key_id().to_hex());
        let mut no_commit = None;
        let committed = self.epoch_fenced_transaction(|tx| {
            let work = || -> Result<_, RestoreError> {
                if let Some(RestoreReplay(summary)) = restore_receipt::lookup(tx, context)? {
                    return Ok((
                        RestoreReport {
                            summary,
                            replay: true,
                        },
                        false,
                    ));
                }
                let mut writer = RestoreWriter::new(self, tx, &actor);
                let summary = self.classify_restore(source, tx, context, Some(&mut writer))?;
                restore_receipt::insert(tx, context, &summary)?;
                Ok((
                    RestoreReport {
                        summary,
                        replay: false,
                    },
                    writer.inserted,
                ))
            };
            match work() {
                Ok((report, inserted)) if !report.replay => Ok((report, inserted)),
                result => {
                    // Even a replay found under the fence must leave the vault untouched.
                    // Set aside the replay report or refusal before forcing a rollback.
                    no_commit = Some(result.map(|(report, _)| report));
                    Err(rusqlite::Error::InvalidQuery)
                }
            }
        });
        if let Some(result) = no_commit {
            return result;
        }
        let (report, inserted) = committed.map_err(|_| RestoreError::Storage)?;
        self.signal_commit(inserted);
        Ok(report)
    }

    fn classify_restore(
        &self,
        source: &RestoreSourceSnapshot<'_>,
        dest: &Transaction<'_>,
        context: &RestoreRunContext,
        mut writer: Option<&mut RestoreWriter<'_, '_>>,
    ) -> Result<RestoreSummary, RestoreError> {
        let names = RestoreNames::read(dest, &self.key).map_err(RestoreItemReadError::from)?;
        let now = super::now_ms();
        let mut places = RestoreModulePlaces::default();
        let mut summary = RestoreSummaryBuilder::default();
        let mut recovered_tokens = None;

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
                            Ok(key) => {
                                if let Some(writer) = writer.as_deref_mut() {
                                    writer.key(source, key)?;
                                }
                                (RestoreOutcome::Restored, None)
                            }
                            Err(reason) => (RestoreOutcome::Skipped, Some(reason)),
                        }
                    };
                    let chat_number = match kind {
                        RestoreKeyKind::Static => None,
                        RestoreKeyKind::Chat(number) => Some(number),
                    };
                    (kind.item_type(), outcome, reason, chat_number)
                }
                RestoreKeyRow::SignIn(candidate) => {
                    let (outcome, reason) = if names
                        .sign_in_taken(candidate.id)
                        .map_err(RestoreItemReadError::from)?
                    {
                        (RestoreOutcome::AlreadyHere, None)
                    } else {
                        match candidate.prepare(now) {
                            Ok(login)
                                if self.restore_login_blocked(
                                    dest,
                                    &login,
                                    &mut recovered_tokens,
                                )? =>
                            {
                                (RestoreOutcome::Skipped, Some(RestoreReason::SignInAgain))
                            }
                            Ok(login) => {
                                if let Some(writer) = writer.as_deref_mut() {
                                    writer.sign_in(source, login, now)?;
                                }
                                (RestoreOutcome::Restored, None)
                            }
                            Err(reason) => (RestoreOutcome::Skipped, Some(reason)),
                        }
                    };
                    (RestoreItemType::SignIn, outcome, reason, None)
                }
            };
            let detail =
                chat_number.map_or(RestoreEntryDetail::None, RestoreEntryDetail::ChatNumber);
            Ok(summary.record(item_type, position, outcome, reason, detail)?)
        })?;

        let local_programs =
            RestoreLocalPrograms::read(source, context.this_computer_machine_id())?;
        visit_restore_saved_secrets(
            source,
            &local_programs,
            |position, row| -> Result<(), RestoreError> {
                let (outcome, reason) = match row {
                    RestoreItemRow::Decided {
                        outcome, reason, ..
                    } => (outcome, Some(reason)),
                    RestoreItemRow::Candidate(candidate) => {
                        preparation_decision(candidate.prepare(self, &names)?, |secret| {
                            if let Some(writer) = writer.as_deref_mut() {
                                writer.saved_secret(source, &local_programs, secret)?;
                            }
                            Ok(())
                        })?
                    }
                };
                Ok(summary.record(
                    RestoreItemType::SavedSecret,
                    position,
                    outcome,
                    reason,
                    RestoreEntryDetail::None,
                )?)
            },
        )?;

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
                        let (outcome, reason) = preparation_decision(
                            candidate.prepare(&names, &mut places)?,
                            |item| {
                                if let Some(writer) = writer.as_deref_mut() {
                                    writer.module_item(source, context, item)?;
                                }
                                Ok(())
                            },
                        )?;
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

    // Both passes check the original identity and token in their own snapshot.
    // Scan newly readable, fenced rows only once per pass, not once per login.
    fn restore_login_blocked(
        &self,
        dest: &Transaction<'_>,
        login: &super::restore_keys::PreparedRestoreSignIn<'_>,
        recovered: &mut Option<std::collections::BTreeSet<[u8; 32]>>,
    ) -> Result<bool, RestoreError> {
        let token = super::replacement::login_fingerprint(&self.audit_key, &login.record)
            .ok_or(RestoreError::Storage)?;
        if self
            .replacement_blocks_tx(dest, Some(&login.sign_in_id), Some(&token))
            .map_err(|_| RestoreError::Storage)?
        {
            return Ok(true);
        }
        if recovered.is_none() {
            let rows = self
                .recovered_login_fingerprints(dest, None)
                .map_err(|_| RestoreError::Storage)?;
            *recovered = Some(rows.into_iter().map(|(_, token)| token).collect());
        }
        Ok(recovered
            .as_ref()
            .is_some_and(|tokens| tokens.contains(&token)))
    }
}

fn preparation_decision<T>(
    preparation: RestoreItemPreparation<T>,
    ready: impl FnOnce(T) -> Result<(), RestoreError>,
) -> Result<(RestoreOutcome, Option<RestoreReason>), RestoreError> {
    Ok(match preparation {
        RestoreItemPreparation::Ready(item) => {
            ready(item)?;
            (RestoreOutcome::Restored, None)
        }
        RestoreItemPreparation::AlreadyHere => (RestoreOutcome::AlreadyHere, None),
        RestoreItemPreparation::Skipped(reason) => (RestoreOutcome::Skipped, Some(reason)),
    })
}

#[cfg(test)]
#[path = "store_restore_tests.rs"]
mod tests;
