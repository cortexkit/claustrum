use super::{
    earlier_key, read_pending_recovery_key, read_recovery_key, read_wrap_file, recovery_key_id,
    write_wrap_file, RecoveryChangeActor, RecoveryFileKind, RecoveryKey, RecoveryRowError,
    WrapOpenError, WrapRead,
};
use crate::{store::EncryptedStore, MasterKey};
use claustrum_model::key::KeyId;
use rusqlite::Connection;
use std::{fmt, io, path::Path};

/// Why recovery maintenance stopped. A failure does not invalidate the open store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryHealError {
    UnopenablePending,
    UnopenableConfirmed,
    /// An inconclusive read or a failed store or file operation.
    Io,
    DatabaseDamaged,
}

impl RecoveryHealError {
    /// A secret-free diagnostic for operator logs and vault health.
    pub fn health_detail(&self) -> &'static str {
        match self {
            Self::UnopenablePending => {
                "recovery maintenance failed: a recovery key change is \
                unfinished: stop the vault module and run ck auth recovery-key create --replace \
                --discard-pending"
            }
            Self::UnopenableConfirmed => {
                "recovery maintenance failed: stop the vault module and \
                run ck auth recovery-key create --replace"
            }
            Self::Io | Self::DatabaseDamaged => {
                "recovery maintenance failed: fix space or permissions on recovery/ and \
                restart the vault module"
            }
        }
    }
}

impl fmt::Display for RecoveryHealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.health_detail())
    }
}

impl std::error::Error for RecoveryHealError {}

/// Reconcile the current master key's wrap with the sealed recovery rows.
/// The caller must hold the writer lease for `data_dir` and pass the store opened
/// from its `store.db` and the master key used to open it.
pub fn heal_recovery(
    data_dir: &Path,
    store: &EncryptedStore,
    master_key: &MasterKey,
    actor: RecoveryChangeActor,
) -> Result<(), RecoveryHealError> {
    heal_recovery_with_files(data_dir, store, master_key, actor, &[])
}

pub(crate) fn heal_recovery_with_files(
    data_dir: &Path,
    store: &EncryptedStore,
    master_key: &MasterKey,
    actor: RecoveryChangeActor,
    files: &[RecoveryFileKind],
) -> Result<(), RecoveryHealError> {
    let conn = Connection::open_with_flags(
        data_dir.join("store.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(|error| classify_row_error(error.into(), RecoveryHealError::Io))?;
    // A failed pending stage can leave a published wrap that only the pending
    // key opens. The confirmed stage must not overwrite that wrap.
    heal_pending(data_dir, store, master_key, actor, files, &conn)?;
    let Some(kept) = read_recovery_key(&conn, master_key)
        .map_err(|err| classify_row_error(err, RecoveryHealError::UnopenableConfirmed))?
    else {
        return Ok(());
    };
    let key_id = master_key.key_id();
    let made_for_another =
        match read_wrap_file(data_dir, key_id).map_err(|_| RecoveryHealError::Io)? {
            WrapRead::Absent | WrapRead::Invalid => false,
            WrapRead::Present(file) => match file.open(&kept) {
                Ok(_) => return Ok(()),
                // A complete wrap of this very master key that another recovery key opens. A
                // stopped write never leaves one, so the store must have gone back to a time
                // before that key was made.
                Err(WrapOpenError::Authentication) => file.header_id() == key_id,
                Err(WrapOpenError::Stale) => false,
            },
        };
    if made_for_another {
        earlier_key::write(data_dir, &recovery_key_id(&kept)).map_err(|_| RecoveryHealError::Io)?;
    }
    write_wrap_file(data_dir, &kept, master_key).map_err(|_| RecoveryHealError::Io)?;
    if made_for_another {
        tracing::warn!(
            target: "claustrum.recovery",
            "an earlier recovery key counts again, because an earlier state of the vault was put back"
        );
    }
    Ok(())
}

fn heal_pending(
    data_dir: &Path,
    store: &EncryptedStore,
    master_key: &MasterKey,
    actor: RecoveryChangeActor,
    files: &[RecoveryFileKind],
    conn: &Connection,
) -> Result<(), RecoveryHealError> {
    let Some(pending) = read_pending_recovery_key(conn, master_key)
        .map_err(|err| classify_row_error(err, RecoveryHealError::UnopenablePending))?
    else {
        return Ok(());
    };

    if wrap_opens(data_dir, master_key.key_id(), &pending.key).map_err(|_| RecoveryHealError::Io)? {
        store
            .confirm_recovery_key_with_files(actor, files)
            .map_err(|err| classify_row_error(err, RecoveryHealError::UnopenablePending))
    } else {
        store
            .discard_pending_recovery_key()
            .map_err(|error| classify_row_error(error, RecoveryHealError::Io))
    }
}

fn classify_row_error(error: RecoveryRowError, unreadable: RecoveryHealError) -> RecoveryHealError {
    match error {
        RecoveryRowError::Unreadable => unreadable,
        RecoveryRowError::Store(error) if error.is_damaged() => RecoveryHealError::DatabaseDamaged,
        _ => RecoveryHealError::Io,
    }
}

fn wrap_opens(data_dir: &Path, key_id: KeyId, key: &RecoveryKey) -> io::Result<bool> {
    Ok(match read_wrap_file(data_dir, key_id)? {
        WrapRead::Absent | WrapRead::Invalid => false,
        WrapRead::Present(file) => file.open(key).is_ok(),
    })
}
