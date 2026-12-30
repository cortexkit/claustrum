use super::{
    has_pending_recovery_key, heal_recovery, read_recovery_key,
    rows::{write_secret_tx, RECOVERY_KEY_ROW},
    wrap_file_key_id, write_wrap_file, RecoveryChangeActor, RecoveryHealError, RecoveryKey,
    RecoveryRowError,
};
use crate::{
    resolver::{self, Custody, MasterKeyError, ResolverConfig},
    store::{EncryptedStore, KeyRotationReport, StoreOpError},
    usable::open_store_read_only,
    MasterKey,
};
use claustrum_model::key::KeyId;
use rusqlite::Transaction;
use std::{fmt, fs, io, path::Path};

#[derive(Debug)]
pub enum RecoveryRotationError {
    KeyUnreadable { pending: bool },
    Probe(String),
    Custody(MasterKeyError),
    StageHook(io::Error),
    Publish(io::Error),
    Store(StoreOpError),
}

impl fmt::Display for RecoveryRotationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyUnreadable { pending: true } => {
                f.write_str("a recovery key change is unfinished")
            }
            Self::KeyUnreadable { pending: false } => {
                f.write_str("the kept recovery key is unreadable")
            }
            Self::Probe(error) => write!(f, "could not read recovery state: {error}"),
            Self::Custody(error) => error.fmt(f),
            Self::StageHook(error) => error.fmt(f),
            Self::Publish(error) => write!(f, "could not publish the new recovery wrap: {error}"),
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for RecoveryRotationError {}

#[derive(Debug)]
pub struct RecoveryRotationReport {
    pub rotation: KeyRotationReport,
    /// Cleanup runs after commit and promotion. A failure does not undo rotation.
    pub wrap_cleanup_failed: bool,
}

pub(crate) fn prepare_rotation(
    data_dir: &Path,
    store: &EncryptedStore,
    resolved_key: &MasterKey,
    on_heal_error: impl FnOnce(RecoveryHealError),
) -> Result<Option<RecoveryKey>, RecoveryRotationError> {
    if let Err(error) = heal_recovery(
        data_dir,
        store,
        resolved_key,
        RecoveryChangeActor::OfflineCli,
    ) {
        on_heal_error(error);
    }
    let conn = open_store_read_only(&data_dir.join("store.db"))
        .map_err(|error| RecoveryRotationError::Probe(error.to_string()))?;
    if has_pending_recovery_key(&conn)
        .map_err(|error| RecoveryRotationError::Probe(error.to_string()))?
    {
        return Err(RecoveryRotationError::KeyUnreadable { pending: true });
    }
    read_recovery_key(&conn, resolved_key).map_err(|error| match error {
        RecoveryRowError::Unreadable => RecoveryRotationError::KeyUnreadable { pending: false },
        error => RecoveryRotationError::Probe(error.to_string()),
    })
}

pub(crate) fn rotate_prepared(
    config: &ResolverConfig,
    custody: Option<&Custody>,
    store: &mut EncryptedStore,
    new_key: MasterKey,
    recovery_key: Option<RecoveryKey>,
    after_stage: impl FnOnce() -> io::Result<()>,
) -> Result<RecoveryRotationReport, RecoveryRotationError> {
    let old_id = store.key_id();
    let new_id = new_key.key_id();
    // Next can still hold the database's key after an interrupted rotation. Only
    // promote it once recovery preflight has passed, but before overwriting Next.
    if let Some(custody) = custody {
        custody
            .heal_pending_rotation(config, old_id)
            .map_err(RecoveryRotationError::Custody)?;
        custody
            .stage_next(config, &new_key)
            .map_err(RecoveryRotationError::Custody)?;
    } else {
        resolver::heal_pending_rotation(config, old_id).map_err(RecoveryRotationError::Custody)?;
        resolver::stage_next(config, &new_key).map_err(RecoveryRotationError::Custody)?;
    }
    after_stage().map_err(RecoveryRotationError::StageHook)?;
    if let Some(custody) = custody {
        custody
            .recheck(&config.data_dir)
            .map_err(RecoveryRotationError::Custody)?;
    }
    if let Some(key) = &recovery_key {
        // Backups whose database has the new id must already have a durable wrap
        // for it. Even a publish error after rename must leave the database old.
        write_wrap_file(&config.data_dir, key, &new_key).map_err(RecoveryRotationError::Publish)?;
    }
    let rotation = store
        .rotate_master_key_with_report(new_key)
        .map_err(RecoveryRotationError::Store)?;
    match custody {
        Some(custody) => custody.promote_next(config),
        None => resolver::promote_next(config),
    }
    .map_err(RecoveryRotationError::Custody)?;

    let wrap_cleanup_failed =
        recovery_key.is_some() && !prune_wraps(&config.data_dir, old_id, new_id);
    Ok(RecoveryRotationReport {
        rotation,
        wrap_cleanup_failed,
    })
}

fn prune_wraps(data_dir: &Path, old_id: KeyId, new_id: KeyId) -> bool {
    let Ok(entries) = fs::read_dir(data_dir.join("recovery")) else {
        return false;
    };
    let mut clean = true;
    for entry in entries {
        let Ok(entry) = entry else {
            clean = false;
            continue;
        };
        if wrap_file_key_id(&entry.file_name()).is_some_and(|id| id != old_id && id != new_id) {
            clean &= fs::remove_file(entry.path()).is_ok();
        }
    }
    clean
}

pub(crate) fn reseal_recovery_key_tx(
    tx: &Transaction<'_>,
    old_key: &MasterKey,
    new_key: &MasterKey,
) -> Result<(), RecoveryRowError> {
    if has_pending_recovery_key(tx)? {
        return Err(RecoveryRowError::Unreadable);
    }
    if let Some(key) = read_recovery_key(tx, old_key)? {
        write_secret_tx(tx, new_key, RECOVERY_KEY_ROW, key.expose())?;
    }
    Ok(())
}
