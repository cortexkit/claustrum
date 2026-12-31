use std::io;

use cortexkit_causes::Causes;
use cortexkit_restore::{
    answer::{codes, Answer},
    folder::FolderError,
    run::RunError,
};
use credentials_core::{
    recovery::restore_context::RestoreContextError,
    store::{RestoreError, RestoreSourceError},
};

use crate::causes::{code, fact};

use super::answer::{key_fact, key_sentence};

/// A refused operation that retains neither its inputs nor its underlying errors.
#[derive(Debug)]
pub(super) struct Refusal(Kind);

#[derive(Debug)]
enum Kind {
    UnverifiedRun,
    ChangedBinding,
    WrongHandoffModule,
    InvalidHandoff,
    NewerBackup,
    MissingRecoveryKey,
    WrongRecoveryKey,
    EarlierRecoveryKey(Option<String>),
    UnusableDestination,
    UnsuitableScratchParent,
    InsufficientRoom {
        needs_bytes: Option<u64>,
        free_bytes: Option<u64>,
    },
    WorkingCopyFailed,
}

impl Refusal {
    /// Also used when the service is unavailable or confirmation or the step digest is invalid.
    pub(super) fn unverified_run() -> Self {
        Self(Kind::UnverifiedRun)
    }

    pub(super) fn binding_changed() -> Self {
        Self(Kind::ChangedBinding)
    }

    pub(super) fn missing_check() -> Self {
        Self::binding_changed()
    }

    pub(super) fn invalid_handoff() -> Self {
        Self(Kind::InvalidHandoff)
    }

    pub(super) fn missing_recovery_key() -> Self {
        Self(Kind::MissingRecoveryKey)
    }

    pub(super) fn earlier_recovery_key(id: Option<String>) -> Self {
        Self(Kind::EarlierRecoveryKey(id))
    }

    pub(super) fn earlier_key_id(&self) -> Option<Option<&str>> {
        match &self.0 {
            Kind::EarlierRecoveryKey(id) => Some(id.as_deref()),
            _ => None,
        }
    }

    pub(super) fn unsuitable_scratch_parent() -> Self {
        Self(Kind::UnsuitableScratchParent)
    }

    /// For ordinary I/O failures during scratch creation, copy or write, not validation failures.
    pub(super) fn scratch_io(
        error: io::Error,
        needs_bytes: Option<u64>,
        free_bytes: Option<u64>,
    ) -> Self {
        if error.kind() == io::ErrorKind::StorageFull {
            Self(Kind::InsufficientRoom {
                needs_bytes,
                free_bytes,
            })
        } else {
            Self(Kind::WorkingCopyFailed)
        }
    }

    pub(super) fn needs_bytes_overflow() -> Self {
        Self(Kind::InsufficientRoom {
            needs_bytes: None,
            free_bytes: None,
        })
    }

    /// An I/O error reading the recovery wrap file is distinct from the missing or invalid file
    /// results that core classifies.
    pub(super) fn wrap_read_io(_: io::Error) -> Self {
        Self(Kind::WorkingCopyFailed)
    }

    pub(super) fn into_answer(self) -> Answer {
        let (code, sentence) = match &self.0 {
            Kind::UnverifiedRun => (codes::RUN_UNKNOWN, "The restore run could not be verified."),
            Kind::ChangedBinding => (
                codes::PLAN_CHANGED,
                "The restore does not match the required plan or destination.",
            ),
            Kind::WrongHandoffModule => (
                codes::OTHER_MODULE,
                "The prepared folder is for a different module.",
            ),
            Kind::InvalidHandoff => (
                codes::FOLDER_UNREADABLE,
                "The prepared backup could not be read or verified.",
            ),
            Kind::NewerBackup => (
                codes::UPDATE_REQUIRED,
                "This backup requires a newer version.",
            ),
            Kind::MissingRecoveryKey => (
                "needs_recovery_key",
                "A recovery key is required to restore this backup.",
            ),
            Kind::WrongRecoveryKey => (
                "recovery_key_wrong",
                "The recovery key does not open this backup.",
            ),
            Kind::EarlierRecoveryKey(id) => {
                let id = id.as_deref();
                let sentence = key_sentence(
                    "The sign-ins and keys in this backup open with an earlier recovery key",
                    id,
                );
                let causes = Causes::new(vec![key_fact(code!("recovery_key_earlier"), id)])
                    .expect("fixed vault restore cause");
                return Answer::refused("recovery_key_earlier", &sentence).with_causes(&causes);
            }
            Kind::UnusableDestination => (
                codes::HERE_UNREADABLE,
                "The current vault could not be read or updated.",
            ),
            Kind::UnsuitableScratchParent => (
                codes::NO_DESTINATION,
                "A suitable private working folder is not available.",
            ),
            Kind::InsufficientRoom {
                needs_bytes,
                free_bytes,
            } => {
                return Answer::no_room(
                    "There is not enough room to prepare the restore.",
                    *needs_bytes,
                    *free_bytes,
                );
            }
            Kind::WorkingCopyFailed => (
                "recovery_write_failed",
                "The working copy could not be prepared.",
            ),
        };
        let answer = Answer::refused(code, sentence);
        // The service knows the shared codes and supplies the module name. Only
        // vault-specific codes need a cause from the vault's translation catalog.
        let cause = match self.0 {
            Kind::MissingRecoveryKey => code!("needs_recovery_key"),
            Kind::WrongRecoveryKey => code!("recovery_key_wrong"),
            Kind::WorkingCopyFailed => code!("recovery_write_failed"),
            _ => return answer,
        };
        let causes = Causes::new(vec![fact(cause)]).expect("fixed vault restore cause");
        answer.with_causes(&causes)
    }
}

impl From<RunError> for Refusal {
    fn from(_: RunError) -> Self {
        Self::unverified_run()
    }
}

impl From<FolderError> for Refusal {
    fn from(error: FolderError) -> Self {
        use FolderError::*;

        // This conversion is for the original handoff. A failed verification of the
        // scratch copy is invalid handoff data, not evidence of another module's folder.
        match error {
            OtherModule { .. } => Self(Kind::WrongHandoffModule),
            WrongFormat { .. }
            | MissingModule
            | MissingEntries
            | MalformedDocument { .. }
            | TooManyEntries { .. }
            | DuplicateEntryId { .. }
            | DuplicateEntryPath { .. }
            | InvalidEntryPath { .. }
            | EntryLink { .. }
            | LinkInPath { .. }
            | DocumentTooLarge { .. }
            | InvalidRun { .. }
            | InvalidDigest { .. }
            | DigestMismatch { .. }
            | InvalidFileName { .. }
            | LinkInsideEntry { .. }
            | UnsupportedFile { .. }
            | UnknownEntry { .. }
            | NotOpened
            | NotAFolder { .. }
            | DocumentUnreadable { .. }
            | InvalidRefusalCode { .. }
            | InvalidProgress { .. }
            | Io { .. } => Self::invalid_handoff(),
        }
    }
}

impl From<RestoreContextError> for Refusal {
    fn from(error: RestoreContextError) -> Self {
        use RestoreContextError::*;

        match error {
            InvalidRestoreRunId
            | InvalidMachineId
            | SameMachine
            | InvalidPlanDigest
            | InvalidDocumentDigest
            | InvalidModuleId
            | InvalidPrefix
            | TooManyPrefixes
            | PrefixMapTooLarge => Self::binding_changed(),
        }
    }
}

impl From<RestoreError> for Refusal {
    fn from(error: RestoreError) -> Self {
        match error {
            RestoreError::ReceiptBindingMismatch => Self::binding_changed(),
            RestoreError::ReceiptDamaged | RestoreError::Storage | RestoreError::InvalidSummary => {
                Self(Kind::UnusableDestination)
            }
            RestoreError::Source(source) => Self::from(source),
        }
    }
}

impl From<RestoreSourceError> for Refusal {
    fn from(error: RestoreSourceError) -> Self {
        use RestoreSourceError::*;

        match error {
            SameVault => Self::binding_changed(),
            SchemaTooOld | DatabaseDamaged | StoreUnreadable | AuditKeyUnreadable
            | AuditChainBroken | WrapAbsent | WrapInvalid | WrapStale | WrapForAnotherStore => {
                Self::invalid_handoff()
            }
            SchemaTooNew => Self(Kind::NewerBackup),
            WrongRecoveryKey => Self(Kind::WrongRecoveryKey),
            LeaseUnavailable | FenceResetFailed | MigrationFailed => Self(Kind::WorkingCopyFailed),
        }
    }
}

#[cfg(test)]
#[path = "refusal_tests.rs"]
mod tests;
