//! The non-secret record of which backend holds the vault's master key, shared
//! by the daemon and operator CLI. A file backend records its absolute path.

use super::{
    choice::{unrecorded_source, Backends},
    custody::{read_source_only, CustodyOperation, CustodyState},
    fsync_parent_dir, write_key_file, KeyId, KeySource, MasterKeyError, RecoveryCustody,
    ResolverConfig,
};
use crate::store::AUDIT_KEY_SECRET_NAME;
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};

const VERSION: &str = "version:1";

fn file_source(path: &Path) -> Result<KeySource, MasterKeyError> {
    Ok(KeySource::OperatorPath {
        path: normalize_file_path(path)?,
    })
}

fn normalize_file_path(path: &Path) -> Result<PathBuf, MasterKeyError> {
    if path.as_os_str().is_empty() {
        return Err(MasterKeyError::KeyPathInvalid(
            "key path must not be empty".into(),
        ));
    }
    let absolute = std::path::absolute(path).map_err(MasterKeyError::Io)?;
    let parent = absolute
        .parent()
        .ok_or_else(|| MasterKeyError::KeyPathInvalid("key path has no parent directory".into()))?;
    let name = absolute
        .file_name()
        .ok_or_else(|| MasterKeyError::KeyPathInvalid("key path must name a file".into()))?;
    // Selection can name a conflicting override even when its directory is absent.
    // The file backend enforces directory existence before loading or provisioning.
    Ok(parent
        .canonicalize()
        .unwrap_or_else(|_| parent.into())
        .join(name))
}

fn name(source: &KeySource) -> Result<String, MasterKeyError> {
    match source {
        KeySource::Keychain
        | KeySource::CredentialManager
        | KeySource::SecretService
        | KeySource::SystemCredential
        | KeySource::Password => Ok(source.name().into()),
        KeySource::OperatorPath { path } => {
            let path = normalize_file_path(path)?;
            let raw = path
                .to_str()
                .filter(|s| !s.contains(['\n', '\r']))
                .ok_or_else(|| {
                    MasterKeyError::KeySourceInvalid(
                        "file path must be UTF-8 without line breaks".into(),
                    )
                })?;
            Ok(format!("file:{raw}"))
        }
    }
}

/// Read a legacy custody choice, or `None` when there is no `key-source`.
/// This compatibility API does not look at the key-name record. Scoped records
/// are errors here: they must never select a legacy key name.
pub fn read_key_source(data_dir: &Path) -> Result<Option<KeySource>, MasterKeyError> {
    read_source_only(data_dir).legacy_source(CustodyOperation::Normal)
}

/// Parse a key-source record without resolving or reading the key it names.
pub fn parse_key_source_record(raw: &str) -> Result<KeySource, MasterKeyError> {
    let mut lines = raw.lines();
    let version = lines.next().unwrap_or("<missing>");
    if version != VERSION {
        return Err(MasterKeyError::KeySourceInvalid(format!(
            "unknown version {version:?}"
        )));
    }
    let backend = lines.next().unwrap_or("<missing>");
    let source = if backend == "keychain" {
        KeySource::Keychain
    } else if backend == "credential-manager" {
        KeySource::CredentialManager
    } else if backend == "secret-service" {
        KeySource::SecretService
    } else if backend == "system-credential" {
        KeySource::SystemCredential
    } else if backend == "password" {
        KeySource::Password
    } else if let Some(raw_path) = backend.strip_prefix("file:") {
        let path = PathBuf::from(raw_path);
        if !path.is_absolute() {
            return Err(MasterKeyError::KeySourceInvalid(format!(
                "file path {raw_path:?} must be absolute"
            )));
        }
        KeySource::OperatorPath { path }
    } else {
        return Err(MasterKeyError::KeySourceInvalid(format!(
            "unknown backend {backend:?}"
        )));
    };
    if lines.next().is_some() {
        return Err(MasterKeyError::KeySourceInvalid(
            "unexpected extra lines".into(),
        ));
    }
    Ok(source)
}

fn agree(recorded: &KeySource, requested: &KeySource) -> Result<(), MasterKeyError> {
    let recorded = name(recorded)?;
    let requested = name(requested)?;
    if recorded != requested {
        return Err(MasterKeyError::KeySourceConflict {
            recorded,
            requested,
        });
    }
    Ok(())
}

/// Select custody using the record and both override names. Different flag and
/// environment paths are refused too, rather than hiding one override's mistake.
pub fn key_source_with_overrides(
    data_dir: &Path,
    flag_path: Option<&Path>,
    env_path: Option<&Path>,
) -> Result<KeySource, MasterKeyError> {
    key_source_with(
        data_dir,
        flag_path,
        env_path,
        std::env::consts::OS,
        &KeySource::backend,
    )
}

fn key_source_with(
    data_dir: &Path,
    flag_path: Option<&Path>,
    env_path: Option<&Path>,
    platform: &str,
    backends: Backends,
) -> Result<KeySource, MasterKeyError> {
    select_source(data_dir, flag_path, env_path, platform, backends, || {
        Ok(inspect_store(data_dir, sealed)?.flatten())
    })
}

/// A store whose records are sealed under some key.
struct Sealed {
    /// The key's id, unless the store can't tell it.
    under: Option<KeyId>,
}

/// Bootstrap opens the database before provisioning a key. Only the sealed audit-key row
/// proves that an unrecorded store was ever opened with a key.
fn sealed(conn: &Connection) -> rusqlite::Result<Option<Sealed>> {
    Ok(has_audit_key(conn)?.then(|| Sealed {
        under: crate::usable::read_db_key_id_read_only(conn),
    }))
}

fn select_source(
    data_dir: &Path,
    flag_path: Option<&Path>,
    env_path: Option<&Path>,
    platform: &str,
    backends: Backends,
    sealed: impl FnOnce() -> Result<Option<Sealed>, MasterKeyError>,
) -> Result<KeySource, MasterKeyError> {
    if let Some(source) = recorded_or_requested_source(data_dir, flag_path, env_path)? {
        return Ok(source);
    }
    Ok(match sealed()? {
        Some(sealed) => unrecorded_source(data_dir, sealed.under, platform, backends),
        None => super::native_source_for(platform),
    })
}

pub(super) fn recorded_or_requested_source(
    data_dir: &Path,
    flag_path: Option<&Path>,
    env_path: Option<&Path>,
) -> Result<Option<KeySource>, MasterKeyError> {
    requested_source(flag_path, env_path, || read_key_source(data_dir))
}

fn requested_source(
    flag_path: Option<&Path>,
    env_path: Option<&Path>,
    recorded: impl FnOnce() -> Result<Option<KeySource>, MasterKeyError>,
) -> Result<Option<KeySource>, MasterKeyError> {
    let flag = flag_path.map(file_source).transpose()?;
    let env = env_path.map(file_source).transpose()?;
    if let (Some(flag), Some(env)) = (&flag, &env) {
        let env_name = name(env)?;
        let flag_name = name(flag)?;
        if env_name != flag_name {
            return Err(MasterKeyError::KeySourceInvalid(format!(
                "CK_MASTER_KEY_PATH requests {env_name}, but --key-path requests {flag_name}; remove the conflicting override"
            )));
        }
    }
    let requested = flag.or(env);
    if let Some(recorded) = recorded()? {
        if let Some(requested) = requested {
            agree(&recorded, &requested)?;
        }
        return Ok(Some(recorded));
    }
    Ok(requested)
}

impl super::Custody {
    /// Validate the records for a command that can inspect the store for its advice.
    pub(super) fn check_lifecycle_records(&self, has_override: bool) -> Result<(), MasterKeyError> {
        if let super::CustodyState::Invalid {
            reason,
            not_this_computer,
            ..
        } = self.state()
        {
            let reason = if *not_this_computer {
                let step = match scoped_store_key_state(self.vault_dir()) {
                    Ok(StoreKeyState::Keyed) => "run `ck auth recover`",
                    Ok(StoreKeyState::NeverKeyed) => {
                        "move key-source out of the vault folder and run `ck auth bootstrap`"
                    }
                    _ => "the store must be readable before you change the record",
                };
                format!("the vault's key record doesn't belong to this computer; {step}")
            } else {
                reason.clone()
            };
            return Err(MasterKeyError::KeySourceInvalid(reason));
        }
        self.check_scoped_override(has_override)?;
        self.recheck(self.vault_dir())
    }

    /// A pending record has no source to open, even if a slot could still hold a key.
    pub(super) fn pending_never_keyed(&self, has_override: bool) -> Result<bool, MasterKeyError> {
        self.check_lifecycle_records(has_override)?;
        if self.state() != &super::CustodyState::Pending {
            return Ok(false);
        }
        let dir = self.vault_dir();
        let state = scoped_store_key_state(dir)?;
        self.recheck(dir)?;
        require_never_keyed_pending(dir, state)?;
        Ok(true)
    }

    /// The key file that the service names at the start, unless it is out of date. Setup
    /// writes that path into the service's settings, and `ck auth key password` moves the key
    /// behind a password and deletes the file without being able to change those settings.
    pub fn key_path_at_start<'a>(&self, named: Option<&'a Path>) -> Option<&'a Path> {
        let path = named?;
        let gone = path
            .symlink_metadata()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
        let behind_password = match (self.scope(), self.state()) {
            (Some(_), super::CustodyState::Selected(source)) => *source == KeySource::Password,
            (Some(_), _) => false,
            (None, _) => matches!(
                read_key_source(self.vault_dir()),
                Ok(Some(KeySource::Password))
            ),
        };
        (!(gone && behind_password)).then_some(path)
    }

    /// Unlike commands that only need the selected source, startup distinguishes a
    /// pending record on an empty store from a store that needs in-place recovery.
    pub fn select_source_for_startup(
        &self,
        flag_path: Option<&Path>,
    ) -> Result<KeySource, MasterKeyError> {
        let has_override = flag_path.is_some()
            || std::env::var_os("CK_MASTER_KEY_PATH").is_some_and(|path| !path.is_empty());
        if self.pending_never_keyed(has_override)? {
            return Err(MasterKeyError::NotBootstrapped);
        }
        self.select_source(flag_path)
    }

    /// Validate custody and any operator override before a load can take a lease or prompt.
    pub fn validate_for_load(&self, flag_path: Option<&Path>) -> Result<(), MasterKeyError> {
        self.check_operation(
            flag_path.is_some()
                || std::env::var_os("CK_MASTER_KEY_PATH").is_some_and(|path| !path.is_empty()),
            CustodyOperation::Normal,
            true,
        )
    }

    pub(super) fn recorded_or_requested(
        &self,
        flag_path: Option<&Path>,
        env_path: Option<&Path>,
    ) -> Result<Option<KeySource>, MasterKeyError> {
        self.check_operation(
            flag_path.is_some() || env_path.is_some_and(|path| !path.as_os_str().is_empty()),
            CustodyOperation::Normal,
            true,
        )?;
        if self.scope().is_some() {
            if let super::CustodyState::Selected(source) = self.state() {
                return Ok(Some(source.clone()));
            }
        }
        // A legacy publication is allowed during the operation, so consult the
        // current v1 record and preserve the ordinary override agreement rules.
        let source = recorded_or_requested_source(self.vault_dir(), flag_path, env_path)?;
        self.recheck(self.vault_dir())?;
        Ok(source)
    }

    /// Select a source, checking the same custody again if legacy discovery probes slots.
    pub fn select_source(&self, flag_path: Option<&Path>) -> Result<KeySource, MasterKeyError> {
        self.select_with_store(flag_path, || {
            Ok(inspect_store(self.vault_dir(), sealed)?.flatten())
        })
    }

    pub fn select_source_for_open_store(
        &self,
        flag_path: Option<&Path>,
        conn: &Connection,
    ) -> Result<KeySource, MasterKeyError> {
        self.select_with_store(flag_path, || {
            sealed(conn).map_err(|e| inspection_error(&self.vault_dir().join("store.db"), &e))
        })
    }

    fn select_with_store(
        &self,
        flag_path: Option<&Path>,
        sealed: impl FnOnce() -> Result<Option<Sealed>, MasterKeyError>,
    ) -> Result<KeySource, MasterKeyError> {
        if let Some(source) = self.recorded_or_requested_env(flag_path)? {
            return Ok(source);
        }
        let platform = std::env::consts::OS;
        let dir = self.vault_dir();
        let source = match sealed()? {
            Some(sealed) => unrecorded_source(dir, sealed.under, platform, &|source| {
                self.named_backend(source)
            }),
            None => super::native_source_for(platform),
        };
        self.recheck(dir)?;
        Ok(source)
    }

    pub(super) fn recorded_or_requested_env(
        &self,
        flag_path: Option<&Path>,
    ) -> Result<Option<KeySource>, MasterKeyError> {
        let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
        self.recorded_or_requested(flag_path, env_path.as_deref())
    }

    /// Select a recorded backend or override without inspecting SQLite or any slot.
    pub fn select_source_without_store(
        &self,
        flag_path: Option<&Path>,
    ) -> Result<KeySource, MasterKeyError> {
        self.recorded_or_requested_env(flag_path)?
            .ok_or_else(no_source_recorded)
    }
}

fn schema_has_object(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = ?1)",
        [name],
        |row| row.get(0),
    )
}

pub(super) fn has_audit_key(conn: &Connection) -> rusqlite::Result<bool> {
    if !schema_has_object(conn, "vault_secrets")? {
        return Ok(false);
    }
    // The sealed audit-key row also holds the plaintext master-key fingerprint.
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM vault_secrets WHERE name = ?1)",
        [AUDIT_KEY_SECRET_NAME],
        |row| row.get(0),
    )
}

/// What a read of the vault database can establish about prior key setup.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StoreKeyState {
    NeverKeyed,
    Keyed,
    Unverified,
}

pub(super) fn require_never_keyed_pending(
    data_dir: &Path,
    state: StoreKeyState,
) -> Result<(), MasterKeyError> {
    match state {
        StoreKeyState::NeverKeyed => Ok(()),
        StoreKeyState::Keyed => Err(MasterKeyError::KeySourceInvalid(
            "this folder holds a vault whose key isn't set up here; run `ck auth recover`".into(),
        )),
        StoreKeyState::Unverified => Err(super::choice::sealed_elsewhere(data_dir, state)),
    }
}

/// The id of the key that the store is sealed under. It stands there in plain text.
pub(super) fn store_key_id(data_dir: &Path) -> Result<Option<KeyId>, MasterKeyError> {
    let id = inspect_store(data_dir, |conn| {
        Ok(crate::usable::read_db_key_id_read_only(conn))
    })?;
    Ok(id.flatten())
}

pub(super) fn owned_by_vault(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT COUNT(*) = 1 AND EXISTS(SELECT 1 FROM cortexkit_owner \
          WHERE id = 1 AND module_id = ?1 AND storage_namespace = ?2) FROM cortexkit_owner",
        [
            crate::contract::MODULE_ID,
            crate::contract::STORAGE_NAMESPACE,
        ],
        |row| row.get(0),
    )
}

pub(super) fn store_key_state(data_dir: &Path) -> Result<StoreKeyState, MasterKeyError> {
    Ok(inspect_store(data_dir, read_store_key_state)?.unwrap_or(StoreKeyState::NeverKeyed))
}

/// Classify a store through an existing read connection, without opening a key slot.
/// The caller is responsible for guarding the read against a concurrent writer.
pub fn read_store_key_state(conn: &Connection) -> rusqlite::Result<StoreKeyState> {
    if has_audit_key(conn)? {
        return Ok(StoreKeyState::Keyed);
    }
    // Missing the audit-key row alone isn't proof of an empty vault. Only
    // the ownership metadata from opening SQLite is expected before bootstrap.
    let has_other_schema: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE NOT (\
             type = 'table' AND name = 'cortexkit_owner'))",
        [],
        |row| row.get(0),
    )?;
    if has_other_schema || (schema_has_object(conn, "cortexkit_owner")? && !owned_by_vault(conn)?) {
        return Ok(StoreKeyState::Unverified);
    }
    Ok(StoreKeyState::NeverKeyed)
}

pub(super) fn scoped_store_key_state(data_dir: &Path) -> Result<StoreKeyState, MasterKeyError> {
    let path = data_dir.join("store.db");
    // try_exists follows links. A dangling link is not proof of an empty vault.
    if std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_symlink())
        && !path.try_exists().map_err(|e| inspection_error(&path, &e))?
    {
        return Ok(StoreKeyState::Unverified);
    }
    store_key_state(data_dir)
}

fn inspect_store<T>(
    data_dir: &Path,
    inspect: impl FnOnce(&Connection) -> rusqlite::Result<T>,
) -> Result<Option<T>, MasterKeyError> {
    let path = data_dir.join("store.db");
    let inspection_error = |error: &dyn std::fmt::Display| inspection_error(&path, error);
    if !path.try_exists().map_err(|e| inspection_error(&e))? {
        return Ok(None);
    }
    // SQLITE_OPEN_READ_ONLY is SQLite's mode=ro: no lease, migrations or database
    // creation. An unreadable store must not become a fresh-vault key choice.
    let run = || -> rusqlite::Result<T> {
        let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let snapshot = conn.unchecked_transaction()?;
        inspect(&snapshot)
    };
    run()
        .map(Some)
        .map_err(|e| sqlite_inspection_error(&path, &e))
}

pub(super) fn inspection_error(path: &Path, error: &dyn std::fmt::Display) -> MasterKeyError {
    MasterKeyError::KeySourceInvalid(inspection_message(path, error))
}

pub(super) fn sqlite_inspection_error(path: &Path, error: &rusqlite::Error) -> MasterKeyError {
    if crate::store::sqlite_error_is_damaged(error) {
        MasterKeyError::StoreDamaged(inspection_message(path, error))
    } else {
        inspection_error(path, error)
    }
}

fn inspection_message(path: &Path, error: &dyn std::fmt::Display) -> String {
    format!(
        "cannot determine whether {} was keyed: {error}",
        path.display()
    )
}

/// The entry points share environment handling as well as record parsing.
pub fn key_source(data_dir: &Path, flag_path: Option<&Path>) -> Result<KeySource, MasterKeyError> {
    let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
    key_source_with_overrides(data_dir, flag_path, env_path.as_deref())
}

/// Select custody without opening another connection to inspect an unrecorded store.
pub fn key_source_for_open_store(
    data_dir: &Path,
    flag_path: Option<&Path>,
    conn: &Connection,
) -> Result<KeySource, MasterKeyError> {
    let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
    select_source(
        data_dir,
        flag_path,
        env_path.as_deref(),
        std::env::consts::OS,
        &KeySource::backend,
        || sealed(conn).map_err(|e| inspection_error(&data_dir.join("store.db"), &e)),
    )
}

/// Select custody for online commands that must never open the store. A running
/// vault records its source during startup; without a record or explicit override,
/// refuse rather than inspecting SQLite to infer a legacy vault's backend.
pub fn key_source_without_store(
    data_dir: &Path,
    flag_path: Option<&Path>,
) -> Result<KeySource, MasterKeyError> {
    let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
    key_source_without_store_with_overrides(data_dir, flag_path, env_path.as_deref())
}

fn key_source_without_store_with_overrides(
    data_dir: &Path,
    flag_path: Option<&Path>,
    env_path: Option<&Path>,
) -> Result<KeySource, MasterKeyError> {
    recorded_or_requested_source(data_dir, flag_path, env_path)?.ok_or_else(no_source_recorded)
}

fn no_source_recorded() -> MasterKeyError {
    MasterKeyError::KeySourceInvalid(
        "no key source is recorded; start the vault or specify --key-path".into(),
    )
}

pub(super) fn check_record(config: &ResolverConfig) -> Result<bool, MasterKeyError> {
    if let Some(recorded) = read_key_source(&config.data_dir)? {
        agree(&recorded, &config.source)?;
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn record_migration(config: &ResolverConfig) -> Result<(), MasterKeyError> {
    if config.data_dir.join("store.db").exists() {
        record_source(&config.data_dir, &config.source)?;
    }
    Ok(())
}

/// Publish a complete record without replacing another resolver's choice. Normal
/// daemon/offline CLI writes hold the store lease, but routed CLI preflight loads
/// do not. A create-only hard link makes those concurrent migrations safe too.
pub(super) fn record_source(data_dir: &Path, source: &KeySource) -> Result<(), MasterKeyError> {
    record_source_checked(data_dir, source, || read_key_source(data_dir).map(drop))
}

pub(super) fn record_source_checked(
    data_dir: &Path,
    source: &KeySource,
    check: impl Fn() -> Result<(), MasterKeyError>,
) -> Result<(), MasterKeyError> {
    check()?;
    let config = ResolverConfig {
        data_dir: data_dir.into(),
        source: source.clone(),
    };
    if let Some(recorded) = read_key_source(data_dir)? {
        agree(&recorded, source)?;
        return fsync_parent_dir(&data_dir.join("key-source")).map_err(MasterKeyError::Io);
    }
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).map_err(|_| MasterKeyError::Csprng)?;
    let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = data_dir.join(format!(".key-source.{suffix}.tmp"));
    let record = format!("{VERSION}\n{}\n", name(source)?);
    write_key_file(&tmp, record.as_bytes())?;
    let path = data_dir.join("key-source");
    #[cfg(windows)]
    subc_os::windows_acl::verify_private_dir(data_dir).map_err(MasterKeyError::Io)?;
    let published =
        check().and_then(|()| std::fs::hard_link(&tmp, &path).map_err(MasterKeyError::Io));
    let cleanup = std::fs::remove_file(&tmp);
    match published {
        Ok(()) => {}
        Err(MasterKeyError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            check_record(&config)?;
        }
        Err(e) => return Err(e),
    }
    cleanup.map_err(MasterKeyError::Io)?;
    fsync_parent_dir(&path).map_err(MasterKeyError::Io)?;
    Ok(())
}

impl RecoveryCustody {
    /// Publish this computer's custody after confirming Current, under the writer lease.
    /// The copied record is not a custody authority; it is read only to avoid rewriting it
    /// when it already names the selected backend.
    pub fn replace_source_record(&self) -> Result<(), MasterKeyError> {
        if let Some(custody) = &self.custody {
            let dir = &self.config.data_dir;
            if !self.is_scoped() {
                return replace_source_checked(dir, &self.config.source, || custody.recheck(dir));
            }
            custody.recheck(dir)?;
            if custody.state() == &CustodyState::Selected(self.config.source.clone()) {
                // A failed parent flush can leave a selected record visible to a retry.
                super::setup::fsync_record_parent(&dir.join("key-source"))?;
                return custody.recheck(dir);
            }
            return super::setup::publish_selection(
                custody,
                &self.config.source,
                super::setup::fsync_record_parent,
            )
            .map(drop);
        }
        replace_source(&self.config.data_dir, &self.config.source)
    }
}

/// Replace the record as a whole. The caller holds the writer lease and has read the key
/// back from the store that the new record names.
pub(super) fn replace_source(data_dir: &Path, source: &KeySource) -> Result<(), MasterKeyError> {
    replace_source_checked(data_dir, source, || Ok(()))
}

pub(super) fn replace_source_checked(
    data_dir: &Path,
    source: &KeySource,
    check: impl Fn() -> Result<(), MasterKeyError>,
) -> Result<(), MasterKeyError> {
    check()?;
    let requested = name(source)?;
    if read_source_only(data_dir)
        .legacy_source(CustodyOperation::Recovery)?
        .as_ref()
        .and_then(|recorded| name(recorded).ok())
        .as_ref()
        == Some(&requested)
    {
        return Ok(());
    }

    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).map_err(|_| MasterKeyError::Csprng)?;
    let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let temp = data_dir.join(format!(".key-source.{suffix}.tmp"));
    let dest = data_dir.join("key-source");
    #[cfg(windows)]
    let mut file = {
        subc_os::windows_acl::verify_private_dir(data_dir).map_err(MasterKeyError::Io)?;
        subc_os::windows_acl::create_private_file(&temp).map_err(MasterKeyError::Io)?
    };
    #[cfg(not(windows))]
    let mut file = {
        let mut options = std::fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(MasterKeyError::Io)?
    };

    use std::io::Write;
    let written = writeln!(file, "{VERSION}\n{requested}").and_then(|()| file.sync_all());
    drop(file);
    let published = written.map_err(MasterKeyError::Io).and_then(|()| {
        check()?;
        read_source_only(data_dir).legacy_source(CustodyOperation::Recovery)?;
        cortexkit_lease::durable_replace(&temp, &dest).map_err(MasterKeyError::Io)
    });
    if published.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    published
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::MasterKey;
    use crate::resolver::{
        bootstrap, memory_stores::Stores, native_source_for, resolve, resolve_for_db,
        resolve_for_startup, resolve_with_backend, KeySlot, MasterKeyStore,
    };
    use crate::store::EncryptedStore;
    use crate::test_support::open_ready_sqlite;
    use crate::test_support::TestTempDir;
    use cortexkit_store::{open_sqlite, Isolation, SqliteStore, StorageBackend, StorageDescriptor};

    fn fixture(tag: &str) -> (TestTempDir, ResolverConfig) {
        let root = TestTempDir::new(format!("ck-cred-{tag}-{}", std::process::id()));
        let canonical_root = root.canonicalize().unwrap();
        let data_dir = canonical_root.join("vault");
        std::fs::create_dir_all(&data_dir).unwrap();
        let config = ResolverConfig {
            data_dir,
            source: KeySource::OperatorPath {
                path: canonical_root.join("master.key"),
            },
        };
        (root, config)
    }

    /// The choice on a computer whose key stores are all empty.
    fn key_source_for_platform(
        data_dir: &Path,
        flag_path: Option<&Path>,
        env_path: Option<&Path>,
        platform: &str,
    ) -> Result<KeySource, MasterKeyError> {
        let stores = Stores::new(&[]);
        key_source_with(data_dir, flag_path, env_path, platform, &|source| {
            stores.backend(source)
        })
    }

    fn descriptor(data_dir: &Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: data_dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn migrated_store(data_dir: &Path) -> SqliteStore {
        let store = open_ready_sqlite(&descriptor(data_dir)).unwrap();
        EncryptedStore::migrate(&store).unwrap();
        store
    }

    fn write_keyed_store(data_dir: &Path, key: MasterKey) {
        EncryptedStore::open(migrated_store(data_dir), key).unwrap();
    }

    #[test]
    fn online_key_source_needs_a_record_or_override_without_inspecting_sqlite() {
        let (root, config) = fixture("online-key-source");
        std::fs::write(config.data_dir.join("store.db"), b"not SQLite").unwrap();
        let path = root.join("master.key");
        let online =
            |flag, env| key_source_without_store_with_overrides(&config.data_dir, flag, env);
        let error = online(None, None).unwrap_err();
        assert!(matches!(error, MasterKeyError::KeySourceInvalid(_)));
        assert!(error.to_string().contains("no key source is recorded"));
        assert_eq!(online(None, Some(&path)).unwrap(), config.source);
        record_source(&config.data_dir, &config.source).unwrap();
        assert_eq!(online(None, None).unwrap(), config.source);
        let other_path = root.join("other.key");
        assert!(matches!(
            online(Some(&other_path), None),
            Err(MasterKeyError::KeySourceConflict { .. })
        ));
    }

    #[test]
    fn recorded_never_keyed_vault_can_resume_initial_bootstrap() {
        let (_root, config) = fixture("resume-first-bootstrap");
        let store = open_sqlite(&descriptor(&config.data_dir)).unwrap();
        record_source(&config.data_dir, &config.source).unwrap();
        let db_key_id = EncryptedStore::read_db_key_id(&store).unwrap();
        assert!(db_key_id.is_none());

        let startup_error = resolve_for_startup(&config, db_key_id).unwrap_err();
        assert!(
            matches!(startup_error, MasterKeyError::SetupIncomplete { .. }),
            "{startup_error}"
        );
        let message = startup_error.to_string();
        assert!(
            message.contains("the first vault setup did not finish"),
            "{message}"
        );
        assert!(
            message.contains("this vault holds no credentials yet"),
            "{message}"
        );
        assert!(message.contains("ck auth bootstrap"), "{message}");

        let provisioned = bootstrap(&config).expect("retry provisions the absent key");
        let loaded = resolve_for_startup(&config, db_key_id).expect("startup can read the key");
        assert_eq!(loaded.key_id(), provisioned.key_id());
    }

    #[test]
    fn recorded_keyed_vault_with_missing_current_refuses_to_write_a_new_key() {
        let (_root, config) = fixture("missing-key-on-keyed-vault");
        let key = MasterKey::generate().unwrap();
        let db_key_id = key.key_id();
        write_keyed_store(&config.data_dir, key);
        record_source(&config.data_dir, &config.source).unwrap();

        let error =
            bootstrap(&config).expect_err("must not replace a missing key on a keyed vault");
        let message = error.to_string();
        assert!(message.contains("restore the original key"), "{message}");
        assert!(
            matches!(resolve(&config, None), Err(MasterKeyError::NotBootstrapped)),
            "bootstrap must leave the recorded key store empty"
        );
        let startup_error = resolve_for_startup(&config, Some(db_key_id)).unwrap_err();
        assert!(matches!(startup_error, MasterKeyError::NoKeyVisible { .. }));
        let message = startup_error.to_string();
        assert!(message.contains("restore the original key"), "{message}");
        assert!(!message.contains("ck auth bootstrap"), "{message}");
    }

    #[test]
    fn recorded_vault_with_unverified_database_is_not_fresh() {
        for state in ["corrupt", "unexpected-schema"] {
            let (_root, config) = fixture(state);
            record_source(&config.data_dir, &config.source).unwrap();
            let db = config.data_dir.join("store.db");
            if state == "corrupt" {
                std::fs::write(&db, b"not a SQLite database").unwrap();
            } else {
                Connection::open(&db)
                    .unwrap()
                    .execute_batch("CREATE TABLE read_grants (id INTEGER)")
                    .unwrap();
            }

            assert!(bootstrap(&config).is_err(), "{state}");
            assert!(
                matches!(resolve(&config, None), Err(MasterKeyError::NotBootstrapped)),
                "{state}"
            );
            let error = resolve_for_startup(&config, None).unwrap_err();
            assert!(
                !matches!(error, MasterKeyError::SetupIncomplete { .. }),
                "{state}"
            );
        }
    }

    #[test]
    fn key_source_record_round_trips_file_and_keychain() {
        let (_root, config) = fixture("source-roundtrip");
        bootstrap(&config).unwrap();
        assert_eq!(
            read_key_source(&config.data_dir).unwrap(),
            Some(config.source.clone())
        );
        assert_eq!(
            std::fs::read_to_string(config.data_dir.join("key-source")).unwrap(),
            format!(
                "version:1\nfile:{}\n",
                match &config.source {
                    KeySource::OperatorPath { path } => path
                        .parent()
                        .unwrap()
                        .canonicalize()
                        .unwrap()
                        .join(path.file_name().unwrap())
                        .display()
                        .to_string(),
                    _ => unreachable!(),
                }
            )
        );
        let other = config.data_dir.join("other");
        std::fs::create_dir(&other).unwrap();
        record_source(&other, &KeySource::Keychain).unwrap();
        assert_eq!(read_key_source(&other).unwrap(), Some(KeySource::Keychain));
    }

    #[test]
    fn native_source_records_round_trip_and_refuse_file_overrides() {
        let (root, config) = fixture("native-records");
        let path = root.join("operator.key");
        for (source, name) in [
            (KeySource::CredentialManager, "credential-manager"),
            (KeySource::SecretService, "secret-service"),
            (KeySource::SystemCredential, "system-credential"),
        ] {
            let dir = config.data_dir.join(name);
            std::fs::create_dir(&dir).unwrap();
            record_source(&dir, &source).unwrap();
            // A record is authoritative; selection need not inspect the database.
            std::fs::write(dir.join("store.db"), b"not a database").unwrap();
            assert_eq!(
                std::fs::read_to_string(dir.join("key-source")).unwrap(),
                format!("version:1\n{name}\n")
            );
            for platform in ["macos", "linux", "windows"] {
                assert_eq!(
                    key_source_for_platform(&dir, None, None, platform).unwrap(),
                    source
                );
                for (flag, env) in [(Some(path.as_path()), None), (None, Some(path.as_path()))] {
                    let error = key_source_for_platform(&dir, flag, env, platform).unwrap_err();
                    assert!(matches!(error, MasterKeyError::KeySourceConflict { .. }));
                    assert!(error.to_string().contains(name));
                }
            }
        }
    }

    /// Only macOS has vaults from before the record. Elsewhere such a store came back from a
    /// backup, which never has the record, so its key is in one of this system's own ways.
    #[test]
    fn a_sealed_store_without_a_record_is_a_macs_only_on_macos() {
        let (_root, config) = fixture("native-default");
        write_keyed_store(&config.data_dir, MasterKey::from_bytes([7; 32]));
        for platform in ["macos", "linux", "windows"] {
            let source = key_source_for_platform(&config.data_dir, None, None, platform).unwrap();
            assert_eq!(source, native_source_for(platform));
            let KeySource::OperatorPath { path } = &config.source else {
                unreachable!()
            };
            for (flag, env) in [(Some(path.as_path()), None), (None, Some(path.as_path()))] {
                assert_eq!(
                    key_source_for_platform(&config.data_dir, flag, env, platform).unwrap(),
                    config.source
                );
            }
        }
        assert!(!config.data_dir.join("key-source").exists());
    }

    #[test]
    fn never_keyed_databases_use_each_platforms_native_source_without_writes() {
        for state in ["missing", "zero-byte", "empty", "unmigrated", "schema"] {
            let (_root, config) = fixture(&format!("native-fresh-{state}"));
            let db = config.data_dir.join("store.db");
            // Keep the migrated store's lease held: source selection must inspect
            // the schema without acquiring the single-writer lease itself.
            let _schema_store = if state == "schema" {
                Some(migrated_store(&config.data_dir))
            } else {
                None
            };
            match state {
                "missing" => {}
                "zero-byte" => std::fs::write(&db, []).unwrap(),
                "empty" => Connection::open(&db)
                    .unwrap()
                    .execute_batch("VACUUM")
                    .unwrap(),
                "unmigrated" => Connection::open(&db)
                    .unwrap()
                    .execute_batch("CREATE TABLE unrelated (value TEXT)")
                    .unwrap(),
                "schema" => {}
                _ => unreachable!(),
            }
            let before = std::fs::read(&db).ok();
            let files = || {
                let mut names: Vec<_> = std::fs::read_dir(&config.data_dir)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name())
                    .collect();
                names.sort();
                names
            };
            let before_files = files();
            for (platform, expected) in [
                ("macos", KeySource::Keychain),
                ("linux", KeySource::SecretService),
                ("windows", KeySource::CredentialManager),
            ] {
                assert_eq!(
                    key_source_for_platform(&config.data_dir, None, None, platform).unwrap(),
                    expected,
                    "{state} on {platform}"
                );
            }
            assert_eq!(std::fs::read(&db).ok(), before, "{state}");
            assert_eq!(files(), before_files, "{state}");
        }
    }

    #[test]
    fn unrecorded_database_inspection_errors_fail_closed() {
        for state in ["corrupt", "directory", "bad-schema"] {
            let (_root, config) = fixture(&format!("native-unreadable-{state}"));
            let db = config.data_dir.join("store.db");
            match state {
                "corrupt" => std::fs::write(&db, b"not a database").unwrap(),
                "directory" => std::fs::create_dir(&db).unwrap(),
                "bad-schema" => Connection::open(&db)
                    .unwrap()
                    .execute_batch("CREATE TABLE vault_secrets (wrong_column TEXT)")
                    .unwrap(),
                _ => unreachable!(),
            }
            for platform in ["macos", "linux", "windows"] {
                let error =
                    key_source_for_platform(&config.data_dir, None, None, platform).unwrap_err();
                if state == "corrupt" {
                    assert!(matches!(error, MasterKeyError::StoreDamaged(_)));
                } else {
                    assert!(matches!(error, MasterKeyError::KeySourceInvalid(_)));
                }
                let message = error.to_string();
                assert!(
                    message.contains("cannot determine whether")
                        && message.contains("store.db")
                        && message.contains("was keyed:"),
                    "{message}"
                );
            }
            assert!(!config.data_dir.join("key-source").exists());
        }
    }

    #[test]
    fn unavailable_native_bootstrap_never_uses_existing_key_file() {
        struct Unavailable;
        impl MasterKeyStore for Unavailable {
            fn load_slot(&self, _: &Path, _: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
                Err(MasterKeyError::NativeStoreUnavailable {
                    backend: "secret-service",
                    reason: "no session bus".into(),
                })
            }
            fn store_slot(
                &self,
                _: &Path,
                _: KeySlot,
                _: &MasterKey,
            ) -> Result<(), MasterKeyError> {
                panic!("must not write after native store refusal")
            }
            fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
                panic!("must not clear after native store refusal")
            }
        }
        let (_root, mut config) = fixture("native-no-fallback");
        let file_key = bootstrap(&config).unwrap();
        let file_source = config.source.clone();
        std::fs::remove_file(config.data_dir.join("key-source")).unwrap();
        config.source = super::super::native_source_for(std::env::consts::OS);
        let error = super::super::bootstrap_with_backend(&config, &Unavailable).unwrap_err();
        assert!(matches!(
            error,
            MasterKeyError::NativeStoreUnavailable { .. }
        ));
        assert!(error.to_string().contains("ck auth bootstrap"));
        assert!(!config.data_dir.join("key-source").exists());
        assert_eq!(
            file_source
                .backend()
                .load_slot(&config.data_dir, KeySlot::Current)
                .unwrap()
                .unwrap()
                .key_id(),
            file_key.key_id()
        );
    }

    #[test]
    fn key_source_override_must_agree_with_record() {
        let (root, config) = fixture("source-conflict");
        bootstrap(&config).unwrap();
        let KeySource::OperatorPath { path } = &config.source else {
            unreachable!()
        };
        assert_eq!(
            key_source_with_overrides(&config.data_dir, Some(path), Some(path)).unwrap(),
            config.source
        );
        let different = root.join("different.key");
        let error = key_source_with_overrides(&config.data_dir, Some(&different), None)
            .unwrap_err()
            .to_string();
        // Match on the file names: both paths are canonicalised, which on Windows adds
        // a `\\?\` verbatim prefix, so the full input paths don't appear verbatim.
        let names = |p: &Path| p.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            error.contains("key-source records file:")
                && error.contains(&names(path))
                && error.contains(&names(&different)),
            "{error}"
        );
        let other = root.join("keychain-vault");
        std::fs::create_dir(&other).unwrap();
        record_source(&other, &KeySource::Keychain).unwrap();
        let error = key_source_with_overrides(&other, None, Some(path))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("keychain") && error.contains(&path.display().to_string()),
            "{error}"
        );
        let error =
            key_source_with_overrides(&root.join("no-record"), Some(path), Some(&different))
                .unwrap_err()
                .to_string();
        assert!(
            error.contains("CK_MASTER_KEY_PATH")
                && error.contains("--key-path")
                && !error.contains("records"),
            "{error}"
        );
    }

    #[test]
    fn key_source_unknown_backend_and_version_are_named() {
        let (_root, config) = fixture("source-unknown");
        for (raw, expected) in [
            ("version:99\nkeychain\n", "version:99"),
            ("version:1\nunknown-native-store\n", "unknown-native-store"),
        ] {
            std::fs::write(config.data_dir.join("key-source"), raw).unwrap();
            let error = key_source_with_overrides(&config.data_dir, None, None)
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn migration_records_file_only_after_successful_load() {
        let (_root, config) = fixture("source-migrate-file");
        std::fs::write(config.data_dir.join("store.db"), []).unwrap();
        assert!(resolve(&config, None).is_err());
        assert!(!config.data_dir.join("key-source").exists());
        let key = bootstrap(&config).unwrap();
        let key_id = key.key_id();
        write_keyed_store(&config.data_dir, key);
        std::fs::remove_file(config.data_dir.join("key-source")).unwrap();
        let wrong_id = MasterKey::from_bytes([17; 32]).key_id();
        assert!(resolve_for_db(&config, wrong_id).is_err());
        assert!(!config.data_dir.join("key-source").exists());
        assert_eq!(resolve_for_db(&config, key_id).unwrap().key_id(), key_id);
        assert_eq!(
            read_key_source(&config.data_dir).unwrap(),
            Some(config.source.clone())
        );
        resolve(&config, None).unwrap();
    }

    struct TestKeychain {
        available: bool,
    }
    impl MasterKeyStore for TestKeychain {
        fn load_slot(&self, _: &Path, _: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
            if self.available {
                Ok(Some(MasterKey::from_bytes([7; 32])))
            } else {
                Err(MasterKeyError::VaultLocked)
            }
        }
        fn store_slot(&self, _: &Path, _: KeySlot, _: &MasterKey) -> Result<(), MasterKeyError> {
            unreachable!()
        }
        fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
            unreachable!()
        }
    }

    #[test]
    fn migration_records_keychain_only_after_successful_load() {
        let (_root, mut config) = fixture("source-migrate-keychain");
        config.source = KeySource::Keychain;
        write_keyed_store(&config.data_dir, MasterKey::from_bytes([7; 32]));
        assert!(resolve_with_backend(&config, None, &TestKeychain { available: false }).is_err());
        assert!(!config.data_dir.join("key-source").exists());
        resolve_with_backend(&config, None, &TestKeychain { available: true }).unwrap();
        assert_eq!(
            read_key_source(&config.data_dir).unwrap(),
            Some(KeySource::Keychain)
        );
    }

    #[test]
    fn concurrent_migrations_never_replace_a_record() {
        let (_root, config) = fixture("source-race");
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let config = config.clone();
                std::thread::spawn(move || record_source(&config.data_dir, &config.source))
            })
            .collect();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
        assert_eq!(
            read_key_source(&config.data_dir).unwrap(),
            Some(config.source.clone())
        );
        assert!(record_source(&config.data_dir, &KeySource::Keychain).is_err());
        assert_eq!(
            read_key_source(&config.data_dir).unwrap(),
            Some(config.source)
        );
        for iteration in 0..16 {
            let data_dir = config.data_dir.join(format!("conflict-{iteration}"));
            std::fs::create_dir(&data_dir).unwrap();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let handles: Vec<_> = [
                KeySource::Keychain,
                KeySource::OperatorPath {
                    path: config.data_dir.parent().unwrap().join("other.key"),
                },
            ]
            .into_iter()
            .map(|source| {
                let data_dir = data_dir.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let result = record_source(&data_dir, &source);
                    (source, result)
                })
            })
            .collect();
            let results: Vec<_> = handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect();
            assert_eq!(
                results.iter().filter(|(_, result)| result.is_ok()).count(),
                1
            );
            let (winner, _) = results.iter().find(|(_, result)| result.is_ok()).unwrap();
            assert_eq!(read_key_source(&data_dir).unwrap().as_ref(), Some(winner));
        }
    }

    /// Runs on every OS: checks each OS's default store (macOS keychain, Windows
    /// Credential Manager, Linux Secret Service) and that creating a key in another
    /// OS's store is refused.
    #[test]
    fn fresh_bootstrap_without_path_names_both_override_remedies() {
        use crate::resolver::refuse_unsupported_bootstrap;
        let error = refuse_unsupported_bootstrap(&KeySource::Keychain, false, "linux")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("--key-path") && error.contains("CK_MASTER_KEY_PATH"),
            "{error}"
        );
        for (platform, source) in [
            ("macos", KeySource::Keychain),
            ("windows", KeySource::CredentialManager),
            ("linux", KeySource::SecretService),
        ] {
            assert_eq!(super::super::native_source_for(platform), source);
            assert!(refuse_unsupported_bootstrap(&source, false, platform).is_ok());
            assert!(refuse_unsupported_bootstrap(&source, false, "unsupported-os").is_err());
            assert!(refuse_unsupported_bootstrap(&source, true, "unsupported-os").is_ok());
        }
        let (_root, config) = fixture("source-file-any-os");
        assert!(refuse_unsupported_bootstrap(&config.source, false, "unsupported-os").is_ok());
        #[cfg(not(target_os = "macos"))]
        {
            let (_root, mut config) = fixture("source-platform-default");
            config.source = KeySource::Keychain;
            assert!(bootstrap(&config).is_err());
            assert!(!config.data_dir.join("key-source").exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn checked_key_file_refuses_mode_0644() {
        use std::os::unix::fs::PermissionsExt;
        let (_root, config) = fixture("source-mode");
        bootstrap(&config).unwrap();
        let KeySource::OperatorPath { path } = &config.source else {
            unreachable!()
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = resolve(&config, None).unwrap_err().to_string();
        assert!(
            error.contains("chmod 600") && error.contains(&path.display().to_string()),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn checked_key_file_refuses_symlink_and_nonregular_file() {
        let (root, mut config) = fixture("source-symlink");
        bootstrap(&config).unwrap();
        let KeySource::OperatorPath { path } = &config.source else {
            unreachable!()
        };
        let link = root.join("link.key");
        std::os::unix::fs::symlink(path, &link).unwrap();
        config.source = KeySource::OperatorPath { path: link };
        let error = resolve(&config, None).unwrap_err().to_string();
        assert!(
            error.contains("regular file") && error.contains("symlink"),
            "{error}"
        );
        config.source = KeySource::OperatorPath {
            path: root.to_path_buf(),
        };
        assert!(resolve(&config, None)
            .unwrap_err()
            .to_string()
            .contains("regular file"));
    }

    #[cfg(unix)]
    #[test]
    fn checked_key_file_refuses_another_owner_when_chown_is_permitted() {
        use std::os::unix::fs::MetadataExt;
        let (_root, config) = fixture("source-owner");
        bootstrap(&config).unwrap();
        let KeySource::OperatorPath { path } = &config.source else {
            unreachable!()
        };
        let uid = std::fs::metadata(path).unwrap().uid();
        // Only root can change a file's owner. When chown fails, the test prints a
        // skip line and returns instead of passing silently.
        if std::os::unix::fs::chown(path, Some(uid.wrapping_add(1)), None).is_err() {
            eprintln!(
                "SKIPPING owner refusal: cannot chown {} to another uid",
                path.display()
            );
            return;
        }
        let error = resolve(&config, None).unwrap_err().to_string();
        assert!(
            error.contains("chown") && error.contains("effective uid"),
            "{error}"
        );
    }
}
