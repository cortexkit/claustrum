//! Which way a vault without a key gets one: the first that this computer can use without
//! a person, found by really trying it. Setting up a vault and recovering one both ask here.
//!
//! A vault that has a key keeps its way. Nothing here ever moves a key.

use super::{
    ensure_vault_dir, native_source_for, source_record, KeyId, KeySlot, KeySource, MasterKey,
    MasterKeyError, MasterKeyStore, RecoveryCustody, RecoveryCustodyError, ResolverConfig,
    StoreKeyState,
};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

/// Makes the store for a source. Tests hand in stores of their own.
pub(super) type Backends<'a> = &'a dyn Fn(&KeySource) -> Box<dyn MasterKeyStore>;

#[derive(Debug)]
pub struct KeyChoice {
    /// `None` when no way works by itself, so that only a password is left.
    pub source: Option<KeySource>,
    /// Whether the vault has its key already.
    pub existing: bool,
    /// The ways that were tried and don't work here, in the order they were tried.
    pub refused: Vec<RefusedSource>,
}

#[derive(Debug)]
pub struct RefusedSource {
    pub source: KeySource,
    pub reason: MasterKeyError,
}

impl KeyChoice {
    /// Why the first way isn't the one that is used, as one sentence for a person.
    pub fn why(&self) -> Option<String> {
        let mut reasons = self.refused.iter().map(|refused| {
            let reason = refused.reason.to_string();
            match refused.source {
                KeySource::SystemCredential
                    if ["has no systemd-creds", "unrecognized option"]
                        .iter()
                        .any(|old| reason.contains(old)) =>
                {
                    "this Linux has no systemd credentials for accounts"
                }
                KeySource::SystemCredential => {
                    "the system could not encrypt a test key for this account"
                }
                _ => "no keyring is open",
            }
        });
        let first = reasons.next()?;
        let mut sentence = first[..1].to_uppercase() + &first[1..];
        for reason in reasons {
            sentence += ", and ";
            sentence += reason;
        }
        Some(sentence + ".")
    }
}

/// The ways that need no person, best first.
pub(super) fn sources_for(platform: &str) -> Vec<KeySource> {
    let mut sources = vec![native_source_for(platform)];
    if platform == "linux" {
        sources.push(KeySource::SystemCredential);
    }
    sources
}

/// Find how the vault at `data_dir` keeps its key, or how it can. A trial writes, reads
/// and deletes a value of its own under a name of its own, and nothing else is written.
pub fn choose_key_source(
    data_dir: &Path,
    flag_path: Option<&Path>,
) -> Result<KeyChoice, MasterKeyError> {
    let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
    choose(
        data_dir,
        flag_path,
        env_path.as_deref(),
        std::env::consts::OS,
        &KeySource::backend,
    )
}

pub(super) fn choose(
    data_dir: &Path,
    flag_path: Option<&Path>,
    env_path: Option<&Path>,
    platform: &str,
    backends: Backends,
) -> Result<KeyChoice, MasterKeyError> {
    choose_with_custody(data_dir, flag_path, env_path, platform, backends, None)
}

impl super::Custody {
    /// Check setup eligibility without accepting scoped custody or using legacy names
    /// if a matching key-name record appears during discovery.
    pub fn choose_legacy(&self, flag_path: Option<&Path>) -> Result<KeyChoice, MasterKeyError> {
        let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
        self.require_legacy(
            flag_path.is_some()
                || env_path
                    .as_ref()
                    .is_some_and(|path| !path.as_os_str().is_empty()),
            super::CustodyOperation::Normal,
        )?;
        let dir = self.vault_dir();
        let result = choose_with_custody(
            dir,
            flag_path,
            env_path.as_deref(),
            std::env::consts::OS,
            &KeySource::backend,
            Some(self),
        );
        self.recheck(dir)?;
        result
    }
}

fn choose_with_custody(
    data_dir: &Path,
    flag_path: Option<&Path>,
    env_path: Option<&Path>,
    platform: &str,
    backends: Backends,
    custody: Option<&super::Custody>,
) -> Result<KeyChoice, MasterKeyError> {
    let slot_backend = |source: &KeySource| match custody {
        Some(custody) => custody.named_backend(source),
        None => backends(source),
    };
    let state = source_record::store_key_state(data_dir)?;
    let found = |source, existing| KeyChoice {
        source: Some(source),
        existing,
        refused: Vec::new(),
    };
    if let Some(source) =
        source_record::recorded_or_requested_source(data_dir, flag_path, env_path)?
    {
        let recorded = source_record::read_key_source(data_dir)?.is_some();
        let existing = state != StoreKeyState::NeverKeyed
            || match slot_backend(&source).load_slot(data_dir, KeySlot::Current) {
                Ok(key) => key.is_some(),
                // A record says that there is a key. That it can't be read now, or that a
                // named key file can't be used, is for the command that needs it to report.
                Err(_) => recorded,
            };
        return Ok(found(source, existing));
    }
    if state != StoreKeyState::NeverKeyed {
        let source = if native_source_for(platform) == KeySource::Keychain {
            let source = KeySource::Keychain;
            (platform == "macos" && has_key(slot_backend(&source).as_ref(), data_dir)?)
                .then_some(source)
        } else if state == StoreKeyState::Unverified {
            None
        } else {
            match unrecorded(
                data_dir,
                source_record::store_key_id(data_dir)?,
                platform,
                &slot_backend,
            ) {
                Unrecorded::Found(source) => Some(source),
                Unrecorded::Locked => Some(KeySource::Password),
                Unrecorded::Missing(_) => None,
            }
        };
        return source
            .map(|source| found(source, true))
            .ok_or_else(|| sealed_elsewhere(data_dir, state));
    }
    let mut refused = Vec::new();
    for source in sources_for(platform) {
        let backend = backends(&source);
        match try_store(backend.as_ref(), data_dir) {
            Ok(()) => {
                let existing =
                    data_dir.exists() && has_key(slot_backend(&source).as_ref(), data_dir)?;
                return Ok(KeyChoice {
                    source: Some(source),
                    existing,
                    refused,
                });
            }
            // Elsewhere the system's own store is the only way.
            Err(error) if platform != "linux" => return Err(error),
            Err(reason) => refused.push(RefusedSource { source, reason }),
        }
    }
    Ok(KeyChoice {
        source: None,
        existing: false,
        refused,
    })
}

/// Where a sealed vault without a `key-source` record has its key.
#[derive(Debug, PartialEq)]
pub(super) enum Unrecorded {
    /// The key is there and opens now.
    Found(KeySource),
    /// There is a file behind a password. Whose key is in it shows once somebody enters it.
    Locked,
    /// No key here opens the vault. The source is where it most likely was.
    Missing(KeySource),
}

/// Look for the key of a sealed vault without a record in every way that this system has.
/// A backup never has the record, so a vault that came back from one is such a vault. This
/// only reads, and no way asks a person anything. It isn't for macOS, where such a vault is
/// older than the record and has its key in the keychain, which could show a window.
///
/// Nothing is recorded here: the start records the source after it opened the key.
pub(super) fn unrecorded(
    data_dir: &Path,
    key_id: Option<KeyId>,
    platform: &str,
    backends: Backends,
) -> Unrecorded {
    let mut sources = sources_for(platform);
    if platform == "linux" {
        sources.push(KeySource::Password);
    }
    let (mut locked, mut unopenable) = (false, false);
    for source in sources {
        let backend = backends(&source);
        for slot in [KeySlot::Current, KeySlot::Next] {
            match backend.load_slot(data_dir, slot) {
                Ok(Some(key)) if Some(key.key_id()) == key_id => return Unrecorded::Found(source),
                Err(MasterKeyError::PasswordNeeded) => locked = true,
                // This way says so only of a key file that is there and doesn't open.
                Err(MasterKeyError::NativeStoreUnavailable { .. })
                    if source == KeySource::SystemCredential =>
                {
                    unopenable = true;
                }
                _ => {}
            }
        }
    }
    if locked {
        Unrecorded::Locked
    } else if unopenable {
        Unrecorded::Missing(KeySource::SystemCredential)
    } else {
        Unrecorded::Missing(native_source_for(platform))
    }
}

/// The source to use for a sealed vault without a record, also on macOS.
pub(super) fn unrecorded_source(
    data_dir: &Path,
    key_id: Option<KeyId>,
    platform: &str,
    backends: Backends,
) -> KeySource {
    if native_source_for(platform) == KeySource::Keychain {
        return KeySource::Keychain;
    }
    match unrecorded(data_dir, key_id, platform, backends) {
        Unrecorded::Found(source) | Unrecorded::Missing(source) => source,
        Unrecorded::Locked => KeySource::Password,
    }
}

/// Where the vault keeps its key, and whether the key can be read now. `None` for a vault
/// without one. Changes nothing.
#[allow(clippy::type_complexity)]
pub fn key_status(
    data_dir: &Path,
    flag_path: Option<&Path>,
) -> Result<Option<(KeySource, Result<(), MasterKeyError>)>, MasterKeyError> {
    let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
    let source =
        source_record::recorded_or_requested_source(data_dir, flag_path, env_path.as_deref())?;
    let key_id = source_record::store_key_id(data_dir)?;
    let source = match (source, key_id) {
        (Some(source), _) => source,
        (None, None) => return Ok(None),
        (None, key_id) => {
            unrecorded_source(data_dir, key_id, std::env::consts::OS, &KeySource::backend)
        }
    };
    let config = ResolverConfig {
        data_dir: data_dir.into(),
        source,
    };
    let open = match key_id {
        Some(key_id) => super::resolve_for_db_read_only(&config, key_id),
        None => super::resolve_read_only(&config),
    };
    Ok(Some((config.source, open.map(drop))))
}

impl super::Custody {
    /// Look at the recorded backend with this operation's names, without migrating custody.
    #[allow(clippy::type_complexity)]
    pub fn key_status(
        &self,
        flag_path: Option<&Path>,
    ) -> Result<Option<(KeySource, Result<(), MasterKeyError>)>, MasterKeyError> {
        let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
        let has_override = flag_path.is_some()
            || env_path
                .as_ref()
                .is_some_and(|path| !path.as_os_str().is_empty());
        if self.pending_never_keyed(has_override)? {
            return Ok(None);
        }
        let source = self.recorded_or_requested(flag_path, env_path.as_deref())?;
        let data_dir = self.vault_dir();
        let key_id = source_record::store_key_id(data_dir)?;
        let source = match (source, key_id) {
            (Some(source), _) => source,
            (None, None) => return Ok(None),
            (None, key_id) => {
                unrecorded_source(data_dir, key_id, std::env::consts::OS, &|source| {
                    self.named_backend(source)
                })
            }
        };
        let config = ResolverConfig {
            data_dir: data_dir.to_owned(),
            source,
        };
        let open = self.resolve_read_only(&config, key_id).map(drop);
        let open = if self.scope().is_some()
            && key_id.is_none()
            && matches!(open, Err(MasterKeyError::NotBootstrapped))
            && matches!(
                source_record::scoped_store_key_state(data_dir),
                Ok(StoreKeyState::NeverKeyed)
            ) {
            super::setup::check_scoped_next(self, &config.source).and(open)
        } else {
            open
        };
        self.recheck(data_dir)?;
        Ok(Some((config.source, open)))
    }
}

pub(super) fn sealed_elsewhere(data_dir: &Path, state: StoreKeyState) -> MasterKeyError {
    if state == StoreKeyState::Unverified {
        return MasterKeyError::KeyStoreUnwritable(
            "could not confirm that the vault has never been keyed; no new key was written".into(),
        );
    }
    MasterKeyError::StoreAlreadySealed(data_dir.into())
}

fn has_key(backend: &dyn MasterKeyStore, data_dir: &Path) -> Result<bool, MasterKeyError> {
    Ok(backend.load_slot(data_dir, KeySlot::Current)?.is_some())
}

/// Store a random value for a vault that doesn't exist, read it back and delete it. The
/// value and everything made for it are removed whatever happens.
pub(super) fn try_store(
    backend: &dyn MasterKeyStore,
    data_dir: &Path,
) -> Result<(), MasterKeyError> {
    let place = TrialVault::beside(data_dir)?;
    let value = MasterKey::generate().map_err(|_| MasterKeyError::Csprng)?;
    let tried = backend
        .store_slot(&place.path, KeySlot::Current, &value)
        .and_then(|()| backend.load_slot(&place.path, KeySlot::Current))
        .and_then(|read| match read {
            Some(read) if bool::from(read.as_bytes().ct_eq(value.as_bytes())) => Ok(()),
            _ => Err(MasterKeyError::KeyStoreUnwritable(
                "a test value could not be read back".into(),
            )),
        });
    let removed = backend.clear_slot(&place.path, KeySlot::Current);
    tried.and(removed)
}

/// Show that a new vault's key can be written to the key file `path`, which doesn't exist
/// yet. The trial uses a hidden name beside it, so that a stop can't leave a file that a
/// vault would take for its key.
pub fn try_key_file(data_dir: &Path, path: &Path) -> Result<(), MasterKeyError> {
    source_record::read_key_source(data_dir)?;
    let name = path
        .file_name()
        .ok_or_else(|| MasterKeyError::KeyPathInvalid("the key file must have a name".into()))?;
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).map_err(|_| MasterKeyError::Csprng)?;
    let mut trial = std::ffi::OsString::from(".");
    trial.push(name);
    trial.push(format!("-check-{:016x}", u64::from_be_bytes(nonce)));
    let source = KeySource::OperatorPath {
        path: path.with_file_name(trial),
    };
    try_store(source.backend().as_ref(), data_dir)
}

/// An empty folder beside the vault's. The name of a stored key comes from the vault's
/// folder, so this gives the trial a name that no vault has, in the place that counts.
pub(super) struct TrialVault {
    pub(super) path: PathBuf,
    /// Folders above it that weren't there, the deepest first.
    made: Vec<PathBuf>,
}

impl TrialVault {
    pub(super) fn beside(data_dir: &Path) -> Result<Self, MasterKeyError> {
        let data_dir = std::path::absolute(data_dir).map_err(MasterKeyError::Io)?;
        let name = data_dir.file_name().ok_or_else(|| {
            MasterKeyError::KeyPathInvalid("the vault's folder must have a name".into())
        })?;
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).map_err(|_| MasterKeyError::Csprng)?;
        let mut trial = std::ffi::OsString::from(".");
        trial.push(name);
        trial.push(format!("-check-{:016x}", u64::from_be_bytes(nonce)));
        let made = data_dir
            .ancestors()
            .skip(1)
            .take_while(|folder| !folder.exists())
            .map(Path::to_path_buf)
            .collect();
        let place = Self {
            path: data_dir.with_file_name(trial),
            made,
        };
        ensure_vault_dir(&place.path)?;
        Ok(place)
    }
}

impl Drop for TrialVault {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
        for folder in &self.made {
            // Refused by the system if somebody has put something into it meanwhile.
            let _ = std::fs::remove_dir(folder);
        }
    }
}

impl super::Custody {
    /// Leave an ordinary unscoped vault alone when its recorded key still opens it.
    /// A slot error can mean recovery is needed; a custody change ends the operation.
    pub fn recorded_custody(
        &self,
        key_id: KeyId,
    ) -> Result<Option<RecoveryCustody>, MasterKeyError> {
        use super::CustodyState::Selected;

        let (None, Selected(source)) = (self.scope(), self.state()) else {
            return Ok(None);
        };
        let config = ResolverConfig {
            data_dir: self.vault_dir().to_owned(),
            source: source.clone(),
        };
        match self.resolve_read_only(&config, Some(key_id)) {
            Ok(_) => Ok(Some(RecoveryCustody {
                config,
                current_matches: true,
                new_password: None,
                custody: Some(self.clone()),
                needs_password: false,
            })),
            Err(error @ MasterKeyError::KeySourceInvalid(_)) => Err(error),
            Err(_) => Ok(None),
        }
    }
}

/// Where a recovered key goes, after checking that no other key is there. The caller must
/// hold the writer lease and must have checked the operator path before taking it.
/// A copied `key-source` describes the old computer, not this destination.
pub fn preflight_recovery_custody(
    data_dir: &Path,
    key_path: Option<&Path>,
    key_id: KeyId,
) -> Result<RecoveryCustody, RecoveryCustodyError> {
    custody(data_dir, key_path, Some(key_id))
}

/// The same check before the vault is there and its key id is known, so that a recovery
/// that can't end well stops before it downloads anything: any key counts as another
/// vault's. It leaves no folder behind.
pub fn look_at_recovery_custody(
    data_dir: &Path,
    key_path: Option<&Path>,
) -> Result<(), RecoveryCustodyError> {
    let there = data_dir.exists();
    let looked = custody(data_dir, key_path, None).map(drop);
    if !there {
        let _ = std::fs::remove_dir(data_dir);
    }
    looked
}

fn custody(
    data_dir: &Path,
    key_path: Option<&Path>,
    key_id: Option<KeyId>,
) -> Result<RecoveryCustody, RecoveryCustodyError> {
    use RecoveryCustodyError::Unavailable;

    super::custody::read_source_only(data_dir)
        .legacy_source(super::CustodyOperation::Recovery)
        .map_err(|_| Unavailable)?;
    ensure_vault_dir(data_dir).map_err(|_| Unavailable)?;
    let platform = std::env::consts::OS;
    let (source, current_matches) = match key_path {
        Some(path) => {
            let source = KeySource::OperatorPath {
                path: std::path::absolute(path).map_err(|_| Unavailable)?,
            };
            let matches = inspect_recovery_slots(source.backend().as_ref(), data_dir, key_id)?;
            (source, matches)
        }
        None => recovery_source(data_dir, key_id, sources_for(platform), &KeySource::backend)?,
    };
    if !super::key_source_is_supported(&source, platform) {
        return Err(Unavailable);
    }
    Ok(RecoveryCustody {
        config: ResolverConfig {
            data_dir: data_dir.to_owned(),
            source,
        },
        current_matches,
        new_password: None,
        custody: None,
        needs_password: false,
    })
}

/// The way that has the vault's key already, or else the first that works.
pub(super) fn recovery_source(
    data_dir: &Path,
    key_id: Option<KeyId>,
    sources: Vec<KeySource>,
    backends: Backends,
) -> Result<(KeySource, bool), RecoveryCustodyError> {
    let only_way = sources.len() == 1;
    let mut free = Vec::new();
    for source in sources {
        // Every way is looked at before one is chosen. A key of another vault in any of
        // them must not be passed over.
        let backend = backends(&source);
        match inspect_recovery_slots(backend.as_ref(), data_dir, key_id) {
            Ok(true) => return Ok((source, true)),
            Ok(false) => free.push(source),
            // A home folder copied from another computer brings a key file that only the
            // other computer can open. Recovery is the way out of that, so it doesn't
            // stand in the way if the system does encrypt and open a key of its own.
            Err(RecoveryCustodyError::Unavailable)
                if source == KeySource::SystemCredential
                    && only_unopenable(backend.as_ref(), data_dir) =>
            {
                free.push(source);
            }
            Err(RecoveryCustodyError::Unavailable) => {}
            Err(error) => return Err(error),
        }
    }
    if !only_way {
        // A password store that is open and has this key already stays in use. A locked one
        // says nothing about its key: if no other way is left, the caller asks a person for
        // a new password, and the locked file is kept aside.
        match inspect_recovery_slots(backends(&KeySource::Password).as_ref(), data_dir, key_id) {
            Ok(true) => return Ok((KeySource::Password, true)),
            Ok(false) | Err(RecoveryCustodyError::Unavailable) => {}
            Err(error) => return Err(error),
        }
    }
    free.into_iter()
        .find(|source| only_way || try_store(backends(source).as_ref(), data_dir).is_ok())
        .map(|source| (source, false))
        .ok_or(RecoveryCustodyError::Unavailable)
}

fn only_unopenable(backend: &dyn MasterKeyStore, data_dir: &Path) -> bool {
    [KeySlot::Current, KeySlot::Next].into_iter().all(|slot| {
        matches!(
            backend.load_slot(data_dir, slot),
            Ok(None) | Err(MasterKeyError::NativeStoreUnavailable { .. })
        )
    })
}

pub(super) fn inspect_recovery_slots(
    backend: &dyn MasterKeyStore,
    data_dir: &Path,
    key_id: Option<KeyId>,
) -> Result<bool, RecoveryCustodyError> {
    let read = |slot| {
        backend
            .load_slot(data_dir, slot)
            .map(|key| key.map(|key| key.key_id()))
            .map_err(|_| RecoveryCustodyError::Unavailable)
    };
    let current = read(KeySlot::Current)?;
    // A matching Current doesn't make it safe to ignore Next: an aborted rotation
    // may have left a different key there that recovery must not overwrite.
    let next = read(KeySlot::Next)?;
    if [current, next]
        .into_iter()
        .flatten()
        .any(|id| Some(id) != key_id)
    {
        return Err(RecoveryCustodyError::Occupied);
    }
    Ok(current.is_some())
}

#[cfg(test)]
#[path = "choice_tests.rs"]
mod tests;
