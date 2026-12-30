//! Whether a vault that has been set up can get its key now, asked before the normal start.
//!
//! A vault whose key is gone, or whose password nobody has entered yet, can't open until a
//! person does something. Its module then stays running and closed, and says what to do. If
//! it ended instead, the supervisor would start it again and again.
//!
//! The question is asked with the code that the start itself uses, so the two can't
//! disagree. Asking creates, writes and repairs nothing, and takes no lease: commands such
//! as `ck auth recover` work beside a closed vault.

use super::{
    choice::{unrecorded, Backends, Unrecorded},
    key_source_is_supported, moved_sentence,
    native::system_credential_made_for,
    native_source_for, resolve_for_db_with, resolve_read_only_with, source_record, Custody,
    CustodyState, KeyId, KeySlot, KeySource, MadeFor, MasterKeyError, PasswordStore,
    ResolverConfig, LOCKED_SENTENCE,
};
use crate::recovery::{has_recovery_key, wrap_file_key_id, RecoveryRowError};
use crate::{cause_code, causes::Code};
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};

/// What a closed vault waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosedState {
    PasswordNeeded,
    /// No key on this computer opens the vault.
    KeyMissing,
    /// The system's own key store is locked or doesn't answer, so nobody can tell whether
    /// the key is there.
    KeyStoreUnavailable,
}

impl ClosedState {
    /// The stable code for why the vault is closed.
    pub fn code(self) -> &'static str {
        match self {
            Self::PasswordNeeded => "password_needed",
            Self::KeyMissing => "key_missing",
            Self::KeyStoreUnavailable => "key_store_unavailable",
        }
    }
}

/// A vault that can't open now, and what a person needs to know to open it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedVault {
    pub state: ClosedState,
    pub source: KeySource,
    has_recovery_key: Option<bool>,
    never_used: bool,
    /// Which folder the key file was made for, if the system encrypted it and it doesn't open.
    made_for: MadeFor,
    scoped: bool,
}

/// The answer to whether the normal start can go on.
#[derive(Debug)]
pub enum StartLook {
    /// The key is there. For the macOS keychain it means that there is an entry: only the
    /// start opens it.
    KeyFound,
    /// There is no selected source, and the store has not been keyed.
    NotSetUp,
    /// The vault can't open. The error is what the start would report.
    Closed(ClosedVault, MasterKeyError),
}

impl ClosedVault {
    /// The value of `metrics.locked` in the vault's health.
    pub fn metric(&self) -> &'static str {
        self.state.code()
    }

    /// What is wrong and what to do about it, for a person. Health, commands and refusals
    /// all use these words.
    pub fn sentence(&self) -> String {
        self.advice(true).1
    }

    /// The same without any path, for a report that a person may send away, or where a long
    /// path would leave no room for the sentence.
    pub fn sentence_without_path(&self) -> String {
        self.advice(false).1
    }

    /// The reason and the English diagnostic come from one decision. Without a path the
    /// sentence fits the 200 characters of the health summary and a `ck doctor` finding.
    pub fn advice(&self, with_path: bool) -> (Code, String) {
        const MISSING: &str = "The vault's key can't be found on this computer";
        match self.state {
            ClosedState::PasswordNeeded => {
                return (cause_code!("password_needed"), LOCKED_SENTENCE.into())
            }
            ClosedState::KeyStoreUnavailable => {
                return (
                    cause_code!("key_store_unavailable"),
                    "This computer's password store is locked or doesn't answer. Unlock it, \
                        then the vault opens by itself."
                        .into(),
                )
            }
            ClosedState::KeyMissing => {}
        }
        // The existing diagnostic suggests recovery even if its availability could not be
        // checked. In that case do not report a recovery key as a fact to an app.
        let suggest_recovery = self.has_recovery_key.unwrap_or(true);
        if let KeySource::OperatorPath { path } = &self.source {
            let key_file = if with_path {
                format!("The vault's key file `{}`", path.display())
            } else {
                "The vault's key file".into()
            };
            let recover = if suggest_recovery {
                ", or run `ck auth recover` with your recovery key"
            } else {
                ""
            };
            let code = if self.has_recovery_key == Some(true) {
                cause_code!("key_file_recoverable")
            } else {
                cause_code!("key_file_missing")
            };
            return (
                code,
                format!(
                    "{key_file} can't be found or doesn't fit this vault. Put it back{recover}."
                ),
            );
        }
        // An open log file keeps Windows from renaming the vault's folder, so there
        // `--replace-empty` doesn't work while the module runs.
        let can_replace = !self.scoped && self.source != KeySource::CredentialManager;
        if self.never_used && can_replace && !suggest_recovery {
            return (
                cause_code!("empty_vault_key_missing"),
                format!(
                    "{MISSING}. Nothing is saved in this vault yet: run `ck auth bootstrap \
                 --replace-empty`."
                ),
            );
        }
        if let MadeFor::Elsewhere(from) = &self.made_for {
            let code = if self.has_recovery_key == Some(true) {
                cause_code!("vault_folder_moved_recoverable")
            } else {
                cause_code!("vault_folder_moved")
            };
            return (
                code,
                moved_sentence(with_path.then_some(from.as_path()), suggest_recovery),
            );
        }
        if suggest_recovery {
            let why = match self.source {
                KeySource::CredentialManager => WINDOWS_RESET,
                KeySource::SystemCredential => FIRMWARE,
                _ => "",
            };
            let code = if self.has_recovery_key.is_some() {
                cause_code!("key_missing_recoverable")
            } else {
                cause_code!("vault_locked")
            };
            return (
                code,
                format!(
                    "{MISSING}.{why} Bring it back with your recovery key: run `ck auth recover`."
                ),
            );
        }
        // No command makes a new vault in the place of one that holds something. All that a
        // person can still do is to bring the key itself back, where a backup has it. After
        // a reset on Windows, a backup has only what Windows can't open any more.
        let rest = match self.source {
            KeySource::SystemCredential => FIRMWARE,
            KeySource::CredentialManager => WINDOWS_RESET,
            _ => " If a backup of this computer has the key, restore it.",
        };
        (
            cause_code!("key_missing_without_recovery"),
            format!(
            "{MISSING}, and this vault has no recovery key.{rest} Without the key, nothing in it \
             can be opened."
        ),
        )
    }
}

const WINDOWS_RESET: &str = " Windows forgets it when somebody else resets your password.";
/// With systemd 256 and 257, a key that the system encrypts on a computer with a TPM also
/// depends on the state of Secure Boot.
const FIRMWARE: &str = " An update of this computer's firmware or of Secure Boot can do this.";

/// Look whether the vault in `data_dir` can get its key now. `flag_path` is the start's own
/// `--key-path`. An error is a fault that no key brought back would mend, or one that can't
/// be judged from here; the normal start reports those.
pub fn look_before_start(
    data_dir: &Path,
    flag_path: Option<&Path>,
) -> Result<StartLook, MasterKeyError> {
    let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
    look(
        data_dir,
        flag_path,
        env_path.as_deref(),
        std::env::consts::OS,
        &KeySource::backend,
    )
}

impl Custody {
    /// Look again with the same custody that selects the backend.
    pub fn look_before_start(&self, flag_path: Option<&Path>) -> Result<StartLook, MasterKeyError> {
        let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
        let result = look_with_custody(
            self.vault_dir(),
            flag_path,
            env_path.as_deref(),
            std::env::consts::OS,
            &|source| self.named_backend(source),
            Some(self),
        );
        self.recheck(self.vault_dir())?;
        result
    }
}

/// Whether somebody holds the vault's writer lease: a running vault, or a command such as
/// `ck auth recover` that may be about to change the key. This asks the operating system
/// and takes no lock, so a command that starts at this moment still gets the lease. A system
/// that can't tell counts as free, because opening the store asks again and refuses.
pub fn store_in_use(data_dir: &Path) -> bool {
    cortexkit_lease::FileLeaseStore::new(data_dir)
        .any_held()
        .unwrap_or(false)
}

fn look(
    data_dir: &Path,
    flag_path: Option<&Path>,
    env_path: Option<&Path>,
    platform: &str,
    backends: Backends,
) -> Result<StartLook, MasterKeyError> {
    look_with_custody(data_dir, flag_path, env_path, platform, backends, None)
}

fn look_with_custody(
    data_dir: &Path,
    flag_path: Option<&Path>,
    env_path: Option<&Path>,
    platform: &str,
    backends: Backends,
    custody: Option<&Custody>,
) -> Result<StartLook, MasterKeyError> {
    let (recorded, requested) = if let Some(custody) = custody {
        let has_override =
            flag_path.is_some() || env_path.is_some_and(|path| !path.as_os_str().is_empty());
        if custody.pending_never_keyed(has_override)? {
            return Ok(StartLook::NotSetUp);
        }
        let requested = custody.recorded_or_requested(flag_path, env_path)?;
        let recorded = match custody.state() {
            CustodyState::Selected(source) => Some(source.clone()),
            _ => None,
        };
        (recorded, requested)
    } else {
        (source_record::read_key_source(data_dir)?, None)
    };
    let names = custody.map(Custody::names).unwrap_or_default();
    let scoped = names.scope().is_some();
    // A vault that only waits for its password is known without its store.
    if recorded == Some(KeySource::Password) {
        let password = PasswordStore::named(names.clone());
        if (!scoped || super::MasterKeyStore::has_entry(&password, data_dir, KeySlot::Current)?)
            && password.is_locked(data_dir)?
        {
            let vault = ClosedVault {
                state: ClosedState::PasswordNeeded,
                source: KeySource::Password,
                has_recovery_key: None,
                never_used: false,
                made_for: MadeFor::Unknown,
                scoped,
            };
            return Ok(StartLook::Closed(vault, MasterKeyError::PasswordNeeded));
        }
    }
    let store = StoreFacts::read(data_dir)?;
    // Without a record and without a sealed store, no key was ever made for this vault.
    if recorded.is_none() && store.sealed_under.is_none() {
        return Ok(StartLook::NotSetUp);
    }
    let closed = |state, source: KeySource, error| {
        let made_for = match source {
            KeySource::SystemCredential => system_credential_made_for(data_dir, &names),
            _ => MadeFor::Unknown,
        };
        let vault = ClosedVault {
            state,
            source,
            has_recovery_key: store.recovery_key,
            never_used: store.never_used,
            made_for,
            scoped,
        };
        StartLook::Closed(vault, error)
    };
    let requested = if custody.is_some() {
        requested
    } else {
        source_record::recorded_or_requested_source(data_dir, flag_path, env_path)?
    };
    let source = match (requested, store.sealed_under) {
        (Some(source), _) => source,
        (None, None) => return Ok(StartLook::NotSetUp),
        // Only macOS has vaults from before the record.
        (None, Some(_)) if native_source_for(platform) == KeySource::Keychain => {
            KeySource::Keychain
        }
        (None, Some(expected)) => {
            return Ok(
                match unrecorded(data_dir, Some(expected), platform, backends) {
                    Unrecorded::Found(_) => StartLook::KeyFound,
                    Unrecorded::Locked => closed(
                        ClosedState::PasswordNeeded,
                        KeySource::Password,
                        MasterKeyError::PasswordNeeded,
                    ),
                    Unrecorded::Missing(source) => closed(
                        ClosedState::KeyMissing,
                        source,
                        MasterKeyError::NoKeyVisible {
                            expected,
                            keychain: false,
                        },
                    ),
                },
            );
        }
    };
    let config = ResolverConfig {
        data_dir: data_dir.into(),
        source,
    };
    let backend = backends(&config.source);
    let found = if config.source == KeySource::Keychain {
        // Opening an entry of a locked login keychain, or one that belongs to another
        // program, can make macOS show the person a window. A closed vault looks again and
        // again, so the window would come back each time. That is why a look here only asks
        // whether there is an entry, which needs no permission. The normal start then opens
        // the entry once. If it can't be opened or doesn't fit, the start fails.
        let there = |slot| {
            // The folder of a Mac's vault can come here with its record. Its key can't.
            // An error is for the start to report.
            if platform != "macos" {
                return Ok(false);
            }
            match backend.has_entry(data_dir, slot) {
                Err(error @ MasterKeyError::KeySourceInvalid(_)) => Err(error),
                result => Ok(result.unwrap_or(true)),
            }
        };
        match store.sealed_under {
            _ if there(KeySlot::Current)? || there(KeySlot::Next)? => Ok(()),
            Some(expected) => Err(MasterKeyError::NoKeyVisible {
                expected,
                keychain: true,
            }),
            None => Err(MasterKeyError::NotBootstrapped),
        }
    } else {
        match (store.sealed_under, custody) {
            (Some(id), Some(custody)) => {
                super::resolve_db_slots(&config, id, backend.as_ref(), || custody.recheck(data_dir))
            }
            (None, Some(_)) => super::resolve_current(&config, None, backend.as_ref()),
            (Some(key_id), None) => resolve_for_db_with(&config, key_id, backend.as_ref()),
            (None, None) => resolve_read_only_with(&config, backend.as_ref()),
        }
        .map(drop)
    };
    let error = match found {
        Ok(()) => return Ok(StartLook::KeyFound),
        Err(error) => error,
    };
    let sealed = store.sealed_under.is_some();
    let Some(state) = closed_state(&error, &config.source, sealed, platform) else {
        return Err(error);
    };
    Ok(closed(state, config.source, error))
}

/// Whether the vault stays closed because of this error, or fails to start.
pub(super) fn closed_state(
    error: &MasterKeyError,
    source: &KeySource,
    sealed: bool,
    platform: &str,
) -> Option<ClosedState> {
    use MasterKeyError as E;
    match error {
        E::PasswordNeeded => Some(ClosedState::PasswordNeeded),
        E::NoKeyVisible { .. } | E::NoSlotMatchesDb { .. } | E::KeyMismatch { .. } => {
            Some(ClosedState::KeyMissing)
        }
        // A store of another system never answers here, and unlocking wouldn't change that.
        E::NativeStoreUnavailable { .. } if key_source_is_supported(source, platform) => {
            Some(match source {
                // Nothing can be unlocked: systemd opens this key only on the computer and
                // for the account that made it. It may also only be slow, so the vault keeps
                // looking.
                KeySource::SystemCredential => ClosedState::KeyMissing,
                _ => ClosedState::KeyStoreUnavailable,
            })
        }
        // A key file on a drive that isn't connected: its folder is gone as well.
        E::KeyPathInvalid(_) if sealed && key_folder_is_gone(source) => {
            Some(ClosedState::KeyMissing)
        }
        _ => None,
    }
}

fn key_folder_is_gone(source: &KeySource) -> bool {
    let KeySource::OperatorPath { path } = source else {
        return false;
    };
    path.parent().is_some_and(|folder| {
        matches!(folder.metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    })
}

/// What the look needs from the store. It stands there in plain text.
struct StoreFacts {
    /// The id of the key that the store is sealed under.
    sealed_under: Option<KeyId>,
    /// Whether a recovery key opens this vault. `None` if the store can't tell.
    recovery_key: Option<bool>,
    never_used: bool,
}

impl StoreFacts {
    /// The connection is closed when this returns, because `ck auth recover` may move the
    /// vault's folder.
    fn read(data_dir: &Path) -> Result<Self, MasterKeyError> {
        let path = data_dir.join("store.db");
        let fault = |error: &dyn std::fmt::Display| source_record::inspection_error(&path, error);
        let Some(uri) = unchanging_uri(&path).map_err(|e| fault(&e))? else {
            return Ok(Self {
                sealed_under: None,
                recovery_key: None,
                never_used: false,
            });
        };
        let read = || -> rusqlite::Result<Self> {
            let conn = open_unchanging(&uri)?;
            let sealed_under = if source_record::has_audit_key(&conn)? {
                crate::usable::read_db_key_id_hex(&conn)?.and_then(|id| KeyId::from_hex(&id))
            } else {
                None
            };
            // A copy of the key that a recovery key opens is enough to recover the vault, even
            // if the store doesn't list the recovery key.
            let has_copy = sealed_under.is_some()
                && std::fs::read_dir(data_dir.join("recovery")).is_ok_and(|entries| {
                    entries
                        .flatten()
                        .any(|file| wrap_file_key_id(&file.file_name()) == sealed_under)
                });
            Ok(Self {
                sealed_under,
                recovery_key: has_copy
                    .then_some(true)
                    .or_else(|| lists_recovery_key(&conn).ok()),
                never_used: crate::store::never_held_anything(data_dir, &conn),
            })
        };
        read().map_err(|e| source_record::sqlite_inspection_error(&path, &e))
    }
}

/// A new vault has no table for recovery keys before its first start.
fn lists_recovery_key(conn: &Connection) -> Result<bool, RecoveryRowError> {
    let has_table: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'vault_secrets')",
        [],
        |row| row.get(0),
    )?;
    Ok(has_table && has_recovery_key(conn)?)
}

/// Whether a recovery key opens the vault in this folder. It tells it also while the vault is
/// closed or runs. `None` if there is no vault, or if its store can't tell. It only reads.
pub fn vault_has_recovery_key(data_dir: &Path) -> Option<bool> {
    StoreFacts::read(data_dir).ok()?.recovery_key
}

/// The URI with which SQLite reads the store's newest state and creates no file. A plain
/// read-only connection would create the `-wal` and `-shm` files that a cleanly closed store
/// doesn't have. `None` if there is no store.
pub(super) fn unchanging_uri(store: &Path) -> std::io::Result<Option<String>> {
    let beside = |suffix: &str| {
        let mut path = store.as_os_str().to_os_string();
        path.push(suffix);
        PathBuf::from(path)
    };
    let len = |path: PathBuf| match path.metadata() {
        Ok(file) => Ok(file.len()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error),
    };
    if !store.try_exists()? {
        return Ok(None);
    }
    let parameters = if len(beside("-wal"))? == 0 {
        // Everything is in the store itself. SQLite then looks for no other file.
        "immutable=1"
    } else if beside("-shm").try_exists()? {
        // Read the newest changes from the log, and build its index in memory.
        "readonly_shm=1"
    } else {
        return Err(std::io::Error::other(
            "its newest changes can't be read without writing",
        ));
    };
    let path = std::path::absolute(store)?;
    let path = path
        .to_str()
        .ok_or_else(|| std::io::Error::other("its path isn't valid Unicode"))?;
    // An encoded backslash keeps every kind of Windows path as it is.
    let mut uri = String::from("file:");
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/:-_.".contains(&byte) {
            uri.push(byte.into());
        } else {
            uri += &format!("%{byte:02X}");
        }
    }
    Ok(Some(format!("{uri}?mode=ro&{parameters}")))
}

pub(super) fn open_unchanging(uri: &str) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    // Closing a reader of SQLite's write-ahead log must not write it back into the store.
    conn.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )?;
    Ok(conn)
}

#[cfg(test)]
#[path = "closed_tests.rs"]
mod tests;
