use super::{
    choice::Backends,
    closed::{closed_state, open_unchanging, unchanging_uri},
    key_source_for_open_store, key_source_is_supported, resolve_for_db_with,
    source_record::{owned_by_vault, recorded_or_requested_source},
    ClosedState, KeyId, KeySource, MasterKeyError, ResolverConfig,
};
use crate::{
    recovery::{read_wrap_file, WrapRead},
    store::{newest_migration_version, EncryptedStore, APPROVER_TAP_KEY_SCHEMA_VERSION},
    usable::read_db_key_id_hex,
};
use rusqlite::Connection;
use std::{fmt, fs, io, path::Path};

/// What could be verified about the key to a stopped vault copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopiedVault {
    /// The resolved key authenticated the sealed audit key, not the rest of the vault.
    Opens,
    Closed {
        state: ClosedState,
        /// The encrypted copy of the vault key has the expected file format. It has not been opened.
        recovery_key: bool,
    },
}

/// Why a stopped vault copy could not be checked. These errors contain no stored values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopiedVaultError {
    WriterActive,
    WriterUnknown,
    StoreMissing,
    StoreUnreadable,
    SchemaUnsupported,
    AuditAnchorInvalid,
    KeySourceUnusable,
    RecoveryUnreadable,
    AuditAuthenticationFailed,
}

impl fmt::Display for CopiedVaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WriterActive => "the copied vault still has a writer",
            Self::WriterUnknown => "could not check for a writer on the copied vault",
            Self::StoreMissing => "the copied vault has no store",
            Self::StoreUnreadable => "could not read the copied vault store without writing",
            Self::SchemaUnsupported => "the copied vault schema is invalid or unsupported",
            Self::AuditAnchorInvalid => "the copied vault audit key is missing or invalid",
            Self::KeySourceUnusable => {
                "could not determine whether the copied vault key is available"
            }
            Self::RecoveryUnreadable => "could not read the copied vault recovery wrap",
            Self::AuditAuthenticationFailed => "could not authenticate the copied vault audit key",
        })
    }
}

impl std::error::Error for CopiedVaultError {}

/// Check a vault copy without starting it or changing the store or key source.
///
/// The caller must stop all writers and keep the copy in place throughout the check.
/// This notices a held writer lease but does not take a lock or prevent another writer.
/// The existing key source may ask the OS for access to a key, but this function does not
/// ask for or try a vault password. It does not migrate or verify other vault records.
pub fn check_copied_vault(data_dir: &Path) -> Result<CopiedVault, CopiedVaultError> {
    let env = std::env::var_os("CK_MASTER_KEY_PATH");
    check(
        data_dir,
        env.as_deref().map(Path::new),
        std::env::consts::OS,
        &KeySource::backend,
        |dir, conn| key_source_for_open_store(dir, None, conn),
    )
}

impl super::Custody {
    /// Check the copy without changing custody or prompting for a vault password.
    pub fn check_copied_vault(&self) -> Result<CopiedVault, CopiedVaultError> {
        let env = std::env::var_os("CK_MASTER_KEY_PATH");
        check_with_custody(
            self.vault_dir(),
            env.as_deref().map(Path::new),
            std::env::consts::OS,
            &|source| self.named_backend(source),
            |_, conn| self.select_source_for_open_store(None, conn),
            Some(self),
        )
    }
}

fn check(
    data_dir: &Path,
    env_path: Option<&Path>,
    platform: &str,
    backends: Backends,
    unrecorded_macos: impl FnOnce(&Path, &Connection) -> Result<KeySource, MasterKeyError>,
) -> Result<CopiedVault, CopiedVaultError> {
    check_with_custody(
        data_dir,
        env_path,
        platform,
        backends,
        unrecorded_macos,
        None,
    )
}

fn check_with_custody(
    data_dir: &Path,
    env_path: Option<&Path>,
    platform: &str,
    backends: Backends,
    unrecorded_macos: impl FnOnce(&Path, &Connection) -> Result<KeySource, MasterKeyError>,
    custody: Option<&super::Custody>,
) -> Result<CopiedVault, CopiedVaultError> {
    use CopiedVaultError as E;

    let recorded = || match custody {
        Some(custody) => custody.recorded_or_requested(None, env_path),
        None => recorded_or_requested_source(data_dir, None, env_path),
    };

    if cortexkit_lease::FileLeaseStore::new(data_dir)
        .any_held()
        .map_err(|_| E::WriterUnknown)?
    {
        return Err(E::WriterActive);
    }
    let path = data_dir.join("store.db");
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(E::StoreMissing),
        _ => return Err(E::StoreUnreadable),
    }
    // An immutable reader ignores a rollback journal, but a nonempty journal may contain
    // the pages needed to undo an interrupted transaction. Refuse instead of recovering it.
    match fs::metadata(data_dir.join("store.db-journal")) {
        Ok(metadata) if metadata.is_file() && metadata.len() == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(E::StoreUnreadable),
    }
    let uri = unchanging_uri(&path)
        .map_err(|_| E::StoreUnreadable)?
        .ok_or(E::StoreMissing)?;
    let mut conn = open_unchanging(&uri).map_err(|_| E::StoreUnreadable)?;
    // Pin the schema, key id and authenticated audit row to the same SQLite snapshot.
    let snapshot = conn.transaction().map_err(|_| E::StoreUnreadable)?;
    if !owned_by_vault(&snapshot).map_err(|_| E::StoreUnreadable)? {
        return Err(E::StoreUnreadable);
    }
    require_supported_schema(&snapshot)?;
    let expected = read_db_key_id_hex(&snapshot)
        .map_err(|_| E::AuditAnchorInvalid)?
        .as_deref()
        .and_then(KeyId::from_hex)
        .ok_or(E::AuditAnchorInvalid)?;

    // The usual selector uses these same override rules. Its unrecorded native search
    // can discard read errors and return a source that would then be probed a second
    // time. Only macOS has an unrecorded default that does not search for the key.
    let source = match recorded().map_err(|_| E::KeySourceUnusable)? {
        Some(source) => source,
        None if platform == "macos" => {
            unrecorded_macos(data_dir, &snapshot).map_err(|_| E::KeySourceUnusable)?
        }
        None => return Err(E::KeySourceUnusable),
    };
    if !key_source_is_supported(&source, platform) {
        return Err(E::KeySourceUnusable);
    }
    let recovery_key = matches!(
        read_wrap_file(data_dir, expected).map_err(|_| E::RecoveryUnreadable)?,
        WrapRead::Present(files) if files.has_header_id(expected)
    );
    let config = ResolverConfig {
        data_dir: data_dir.to_owned(),
        source,
    };
    // This is the slot search used by resolve_for_db_read_only, with the backend
    // supplied separately so tests do not touch the system key store.
    let backend = backends(&config.source);
    let resolved = match custody {
        Some(custody) => super::resolve_db_slots(&config, expected, backend.as_ref(), || {
            custody.recheck(data_dir)
        }),
        None => resolve_for_db_with(&config, expected, backend.as_ref()),
    };
    match resolved {
        Ok(key) => {
            EncryptedStore::authenticate_audit_key_read_only(&snapshot, &key)
                .map_err(|_| E::AuditAuthenticationFailed)?;
            Ok(CopiedVault::Opens)
        }
        Err(error) => {
            let state = copied_closed_state(&error, &config.source, platform, recovery_key)
                .ok_or(E::KeySourceUnusable)?;
            Ok(CopiedVault::Closed {
                state,
                recovery_key,
            })
        }
    }
}

fn require_supported_schema(conn: &Connection) -> Result<(), CopiedVaultError> {
    // Read as u32 directly: casting the SQLite integer could turn a future version
    // into a supported one. The copied-vault check supports schema v0.6.0 and up.
    let version: u32 = conn
        .query_row(
            "SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace = ?1",
            [crate::store::SCHEMA_NAMESPACE],
            |row| row.get(0),
        )
        .map_err(|_| CopiedVaultError::SchemaUnsupported)?;
    if !(APPROVER_TAP_KEY_SCHEMA_VERSION..=newest_migration_version()).contains(&version) {
        return Err(CopiedVaultError::SchemaUnsupported);
    }
    Ok(())
}

fn copied_closed_state(
    error: &MasterKeyError,
    source: &KeySource,
    platform: &str,
    recovery_key: bool,
) -> Option<ClosedState> {
    match (error, source) {
        (MasterKeyError::VaultLocked, KeySource::Keychain) => {
            Some(ClosedState::KeyStoreUnavailable)
        }
        (MasterKeyError::PasswordNeeded, _) if *source != KeySource::Password => None,
        // A credential sealed by the old computer and a service timeout can look alike.
        // Neither proves absence. Offer recovery only if there is a matching file to try.
        (MasterKeyError::NativeStoreUnavailable { .. }, KeySource::SystemCredential) => {
            recovery_key.then_some(ClosedState::KeyStoreUnavailable)
        }
        _ => closed_state(error, source, true, platform),
    }
}

#[cfg(test)]
#[path = "copied_tests.rs"]
mod tests;
