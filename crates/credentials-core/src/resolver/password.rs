//! The key store `password`, for a Linux server whose system can't encrypt the master key.
//!
//! The person's password derives a wrapping key. It seals the master key in one file beside
//! the vault's folder, and stays in the kernel's key memory until the computer restarts.
//! Without it the vault is locked, and [`MasterKeyError::PasswordNeeded`] says so.
//!
//! Every change writes the file as a whole, after the wrapping key that opens it is in the
//! key memory, so a stop at any point leaves a file and a key that belong together.

use super::{key_folder, KeySlot, KeySource, KeychainCli, MasterKeyError, MasterKeyStore};
use super::{source_record, RecoveryCustody, RecoveryCustodyError, ResolverConfig};
use crate::key::{KeyId, MasterKey};
use crate::secret::Secret;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

mod key_memory;
mod sealed_file;
use key_memory::KeyMemory;
use sealed_file::{Cost, Kdf, SealedFile, MAX_FILE_BYTES};

const FILE_NAME: &str = "sealed-key.json";
/// Where a recovery keeps the file it replaces: its keys may be unknown.
const REPLACED_FILE_NAME: &str = "sealed-key.replaced.json";
const WRAPPING_KEY_BYTES: usize = 32;
/// The only rule for a new password, counted in characters after normalization.
pub const MIN_PASSWORD_CHARS: usize = 12;
const SLOTS: [KeySlot; 2] = [KeySlot::Current, KeySlot::Next];

type WrappingKey = Secret<[u8; WRAPPING_KEY_BYTES]>;

/// A password as a person entered it, in one Unicode form (NFC), so that the same
/// characters typed on another keyboard derive the same key.
#[derive(Clone, Debug)]
pub struct VaultPassword(Secret<String>);

impl VaultPassword {
    /// A password that was set earlier. It has no length rule: a short one is just wrong.
    pub fn entered(password: &Secret<String>) -> Self {
        let text = password.expose();
        // NFC makes UTF-8 text at most three times as long. Reserving that much means
        // that the buffer never moves and leaves an unscrubbed copy behind.
        let mut normal = Zeroizing::new(String::with_capacity(text.len() * 3));
        icu_normalizer::ComposingNormalizerBorrowed::new_nfc()
            .normalize_to(text, &mut *normal)
            .expect("writing to a string can't fail");
        Self(Secret::new(std::mem::take(&mut *normal)))
    }

    /// A password that a person sets now.
    pub fn new(password: &Secret<String>) -> Result<Self, MasterKeyError> {
        let password = Self::entered(password);
        if password.0.expose().chars().count() < MIN_PASSWORD_CHARS {
            return Err(MasterKeyError::PasswordTooShort);
        }
        Ok(password)
    }

    fn bytes(&self) -> &[u8] {
        self.0.expose().as_bytes()
    }
}

/// A new password with its salt and the wrapping key it derives. Nothing is written yet.
pub struct NewPassword {
    kdf: Kdf,
    wrapping: WrappingKey,
}

impl NewPassword {
    pub fn derive(password: &VaultPassword) -> Result<Self, MasterKeyError> {
        Self::with_cost(password, Cost::for_this_computer())
    }

    fn with_cost(password: &VaultPassword, cost: Cost) -> Result<Self, MasterKeyError> {
        let kdf = Kdf::with_random_salt(cost)?;
        let wrapping = kdf.derive(password)?;
        Ok(Self { kdf, wrapping })
    }
}

/// The points at which a change can stop. Tests stop at each and check that the vault
/// still opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    KeyRemembered,
    FileReplaced,
    SourceReplaced,
}

/// The two-slot store. All its secrets come from the key memory and the sealed file.
pub struct PasswordStore {
    memory: Box<dyn KeyMemory>,
}

/// Held while a sealed key file is read, changed and replaced, so that two commands can't
/// drop each other's change. The vault itself only reads the file, and needs no lock.
struct FolderLock {
    folder: PathBuf,
    #[cfg(unix)]
    _lock: std::fs::File,
}

impl FolderLock {
    fn take(data_dir: &Path) -> Result<Self, MasterKeyError> {
        let folder = key_folder::ensure(data_dir)?;
        #[cfg(unix)]
        {
            let lock = std::fs::File::open(&folder).map_err(MasterKeyError::Io)?;
            lock.lock().map_err(MasterKeyError::Io)?;
            Ok(Self {
                folder,
                _lock: lock,
            })
        }
        #[cfg(not(unix))]
        Ok(Self { folder })
    }

    fn replace_file(&self, name: &str, bytes: &[u8]) -> Result<(), MasterKeyError> {
        let temp = self.folder.join(format!(".{name}.tmp"));
        // A stopped write can leave this name behind, and the lock is ours.
        match std::fs::remove_file(&temp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(MasterKeyError::Io(e))
            }
            _ => {}
        }
        super::write_key_file(&temp, bytes)?;
        cortexkit_lease::durable_replace(&temp, &self.folder.join(name)).map_err(|e| {
            let _ = std::fs::remove_file(&temp);
            MasterKeyError::KeyStoreUnwritable(e.to_string())
        })
    }
}

fn read_file(data_dir: &Path) -> Result<Option<SealedFile>, MasterKeyError> {
    let folder = key_folder::path_for(data_dir)?;
    match key_folder::check(&folder) {
        Err(MasterKeyError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        result => result?,
    }
    match super::read_owner_only_file(&folder.join(FILE_NAME), MAX_FILE_BYTES) {
        Ok(bytes) => SealedFile::parse(&bytes).map(Some),
        Err(MasterKeyError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn same_key(a: &MasterKey, b: &MasterKey) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn no_password_set() -> MasterKeyError {
    MasterKeyError::KeyStoreUnwritable(
        "this vault has no password yet; set one with `ck auth key password`".into(),
    )
}

impl PasswordStore {
    /// The store over this computer's own key memory.
    pub fn system() -> Self {
        Self {
            memory: key_memory::system(),
        }
    }

    fn remembered(
        &self,
        service: &str,
        file: &SealedFile,
    ) -> Result<Option<WrappingKey>, MasterKeyError> {
        self.memory.get(&file.kdf.memory_name(service)?)
    }

    /// Whether the vault only waits for its password. A missing file, an empty file or a
    /// key memory that refuses the call are other faults, and no password helps there.
    pub fn is_locked(&self, data_dir: &Path) -> Result<bool, MasterKeyError> {
        let Some(file) = read_file(data_dir)?.filter(|file| !file.is_empty()) else {
            return Ok(false);
        };
        let service = KeychainCli::service_for(data_dir)?;
        Ok(self.remembered(&service, &file)?.is_none())
    }

    /// Put the password's wrapping key into the key memory, if it opens the master key.
    /// `expected` is the key that the vault's records are sealed under, when known.
    pub fn unlock(
        &self,
        data_dir: &Path,
        password: &VaultPassword,
        expected: Option<KeyId>,
    ) -> Result<(), MasterKeyError> {
        let service = KeychainCli::service_for(data_dir)?;
        let file = read_file(data_dir)?
            .filter(|file| !file.is_empty())
            .ok_or(MasterKeyError::NotBootstrapped)?;
        let wrapping = file.kdf.derive(password)?;
        let keys: Vec<_> = SLOTS
            .into_iter()
            .filter_map(|slot| file.open(&service, slot, &wrapping))
            .collect();
        if keys.is_empty() {
            return Err(MasterKeyError::WrongPassword);
        }
        if let Some(expected) = expected.filter(|id| keys.iter().all(|key| key.key_id() != *id)) {
            return Err(MasterKeyError::NoSlotMatchesDb { expected });
        }
        self.remember(&file.kdf.memory_name(&service)?, &wrapping)
    }

    /// What a restart of the computer does to an open vault: its wrapping key is gone.
    #[cfg(any(test, feature = "test-support"))]
    pub fn restart_computer_for_test(&self, data_dir: &Path) {
        let service = KeychainCli::service_for(data_dir).unwrap();
        let file = read_file(data_dir).unwrap().unwrap();
        self.memory
            .forget(&file.kdf.memory_name(&service).unwrap())
            .unwrap();
    }

    /// Store a wrapping key and read it back, so a key memory that keeps nothing is
    /// noticed before a file depends on it.
    fn remember(&self, name: &str, wrapping: &WrappingKey) -> Result<(), MasterKeyError> {
        self.memory.put(name, wrapping)?;
        match self.memory.get(name)? {
            Some(kept) if kept.expose().ct_eq(wrapping.expose()).into() => Ok(()),
            _ => Err(MasterKeyError::KeyMemoryUnavailable(
                "it didn't keep the key".into(),
            )),
        }
    }

    /// Write a whole new sealed file under a new password, and read it back.
    fn publish(
        &self,
        data_dir: &Path,
        lock: &FolderLock,
        new: &NewPassword,
        keys: [Option<&MasterKey>; 2],
        step: &mut dyn FnMut(Step),
    ) -> Result<(), MasterKeyError> {
        let service = KeychainCli::service_for(data_dir)?;
        let name = new.kdf.memory_name(&service)?;
        let mut file = SealedFile::new(new.kdf.clone());
        for (slot, key) in SLOTS.into_iter().zip(keys) {
            if let Some(key) = key {
                file.seal(&service, slot, &new.wrapping, key)?;
            }
        }
        self.remember(&name, &new.wrapping)?;
        step(Step::KeyRemembered);
        if let Err(error) = lock.replace_file(FILE_NAME, &file.to_bytes()) {
            // The replace can fail after the new file is visible. Then the file needs
            // the new wrapping key, so only drop a key that no file uses.
            if !matches!(read_file(data_dir), Ok(Some(stored)) if stored == file) {
                let _ = self.memory.forget(&name);
            }
            return Err(error);
        }
        step(Step::FileReplaced);
        for (slot, key) in SLOTS.into_iter().zip(keys) {
            let stored = self.load_slot(data_dir, slot)?;
            let same = match (&stored, key) {
                (Some(stored), Some(key)) => same_key(stored, key),
                (None, None) => true,
                _ => false,
            };
            if !same {
                return Err(MasterKeyError::KeyStoreUnwritable(
                    "the sealed key didn't match the key just written".into(),
                ));
            }
        }
        Ok(())
    }

    /// Seal the same master keys under a new password. The old password proves that the
    /// person may do it, even while the vault is open. A wrong one changes nothing.
    pub fn change_password(
        &self,
        data_dir: &Path,
        old: &VaultPassword,
        new: &VaultPassword,
    ) -> Result<(), MasterKeyError> {
        self.change_password_with(data_dir, old, new, Cost::for_this_computer(), &mut |_| {})
    }

    fn change_password_with(
        &self,
        data_dir: &Path,
        old: &VaultPassword,
        new: &VaultPassword,
        cost: Cost,
        step: &mut dyn FnMut(Step),
    ) -> Result<(), MasterKeyError> {
        let service = KeychainCli::service_for(data_dir)?;
        let lock = FolderLock::take(data_dir)?;
        let file = read_file(data_dir)?
            .filter(|file| !file.is_empty())
            .ok_or(MasterKeyError::NotBootstrapped)?;
        let wrapping = file.kdf.derive(old)?;
        let keys = SLOTS.map(|slot| file.open(&service, slot, &wrapping));
        if keys.iter().all(Option::is_none) {
            return Err(MasterKeyError::WrongPassword);
        }
        // A slot that doesn't open would be lost by the rewrite.
        if SLOTS
            .iter()
            .zip(&keys)
            .any(|(slot, key)| file.has(*slot) && key.is_none())
        {
            return Err(damaged());
        }
        let new = NewPassword::with_cost(new, cost)?;
        self.publish(
            data_dir,
            &lock,
            &new,
            [keys[0].as_ref(), keys[1].as_ref()],
            step,
        )?;
        // Nothing uses the old wrapping key any more. If it stays, it opens no file, and
        // the next restart of the computer removes it.
        let _ = self.memory.forget(&file.kdf.memory_name(&service)?);
        Ok(())
    }

    /// First run: generate a master key under this password. An existing key is never
    /// replaced. The caller holds the store lease.
    pub fn bootstrap(
        &self,
        data_dir: &Path,
        password: &VaultPassword,
    ) -> Result<MasterKey, MasterKeyError> {
        self.bootstrap_with(data_dir, password, Cost::for_this_computer())
    }

    fn bootstrap_with(
        &self,
        data_dir: &Path,
        password: &VaultPassword,
        cost: Cost,
    ) -> Result<MasterKey, MasterKeyError> {
        let config = ResolverConfig {
            data_dir: data_dir.into(),
            source: KeySource::Password,
        };
        super::ensure_vault_dir(data_dir)?;
        let recorded = source_record::check_record(&config)?;
        let existing = read_file(data_dir)?.filter(|file| !file.is_empty());
        if recorded && existing.is_some() {
            return Err(already_provisioned());
        }
        if source_record::store_key_state(data_dir)? != source_record::StoreKeyState::NeverKeyed {
            return Err(MasterKeyError::KeyStoreUnwritable(
                "this vault already has a master key in another place; no new key was written"
                    .into(),
            ));
        }
        if existing.is_some() {
            // A first setup stopped before it recorded the source. Its key has sealed
            // nothing yet: use it if this password opens it, otherwise start over.
            match self.unlock(data_dir, password, None) {
                Ok(()) => return Err(already_provisioned()),
                Err(MasterKeyError::WrongPassword) => {}
                Err(error) => return Err(error),
            }
        }
        let new = NewPassword::with_cost(password, cost)?;
        let key = MasterKey::generate().map_err(|_| MasterKeyError::Csprng)?;
        let lock = FolderLock::take(data_dir)?;
        self.publish(data_dir, &lock, &new, [Some(&key), None], &mut |_| {})?;
        source_record::record_source(data_dir, &KeySource::Password)?;
        Ok(key)
    }

    /// Move a vault's key from another store to this one. The caller holds the store
    /// lease, so no rotation runs. The old key is deleted last; if that fails, the vault
    /// opens with its password, and the outcome says why the old key is still there.
    pub fn move_from(
        &self,
        config: &ResolverConfig,
        expected: Option<KeyId>,
        password: &VaultPassword,
    ) -> Result<MoveOutcome, MasterKeyError> {
        self.move_from_with(
            config,
            config.source.backend().as_ref(),
            expected,
            password,
            Cost::for_this_computer(),
            &mut |_| {},
        )
    }

    fn move_from_with(
        &self,
        config: &ResolverConfig,
        old: &dyn MasterKeyStore,
        expected: Option<KeyId>,
        password: &VaultPassword,
        cost: Cost,
        step: &mut dyn FnMut(Step),
    ) -> Result<MoveOutcome, MasterKeyError> {
        let data_dir = &config.data_dir;
        // Both slots move: after a stopped rotation the vault may open only with Next.
        let current = old.load_slot(data_dir, KeySlot::Current)?;
        let next = old.load_slot(data_dir, KeySlot::Next)?;
        match expected {
            Some(expected)
                if [&current, &next]
                    .into_iter()
                    .flatten()
                    .all(|key| key.key_id() != expected) =>
            {
                return Err(MasterKeyError::NoSlotMatchesDb { expected });
            }
            None if current.is_none() => return Err(MasterKeyError::NotBootstrapped),
            _ => {}
        }
        let new = NewPassword::with_cost(password, cost)?;
        let lock = FolderLock::take(data_dir)?;
        self.publish(
            data_dir,
            &lock,
            &new,
            [current.as_ref(), next.as_ref()],
            step,
        )?;
        source_record::replace_source(data_dir, &KeySource::Password)?;
        step(Step::SourceReplaced);
        let deleted = SLOTS.map(|slot| old.clear_slot(data_dir, slot));
        Ok(MoveOutcome {
            old_key_left: deleted.into_iter().find_map(Result::err),
        })
    }
}

/// What a move to a password left behind.
pub struct MoveOutcome {
    /// Why the key in the old store could not be deleted.
    pub old_key_left: Option<MasterKeyError>,
}

fn already_provisioned() -> MasterKeyError {
    MasterKeyError::KeyAlreadyProvisioned("this vault already has a password".into())
}

fn damaged() -> MasterKeyError {
    MasterKeyError::InvalidKeyMaterial(
        "sealed-key.json was changed or damaged: a sealed key in it doesn't open".into(),
    )
}

impl MasterKeyStore for PasswordStore {
    fn load_slot(
        &self,
        data_dir: &Path,
        slot: KeySlot,
    ) -> Result<Option<MasterKey>, MasterKeyError> {
        let service = KeychainCli::service_for(data_dir)?;
        let mut file = read_file(data_dir)?;
        loop {
            let Some(found) = file.filter(|file| file.has(slot)) else {
                return Ok(None);
            };
            if let Some(wrapping) = self.remembered(&service, &found)? {
                return found
                    .open(&service, slot, &wrapping)
                    .map(Some)
                    .ok_or_else(damaged);
            }
            // A password change removes the old wrapping key right after it replaces the
            // file. If that happened between the two reads, read the new file.
            let again = read_file(data_dir)?;
            if again.as_ref() == Some(&found) {
                return Err(MasterKeyError::PasswordNeeded);
            }
            file = again;
        }
    }

    fn store_slot(
        &self,
        data_dir: &Path,
        slot: KeySlot,
        key: &MasterKey,
    ) -> Result<(), MasterKeyError> {
        let service = KeychainCli::service_for(data_dir)?;
        let lock = FolderLock::take(data_dir)?;
        let mut file = read_file(data_dir)?.ok_or_else(no_password_set)?;
        let wrapping = self
            .remembered(&service, &file)?
            .ok_or(MasterKeyError::PasswordNeeded)?;
        // All slots must open with the one password.
        if !file.is_empty()
            && SLOTS
                .into_iter()
                .all(|slot| file.open(&service, slot, &wrapping).is_none())
        {
            return Err(damaged());
        }
        file.seal(&service, slot, &wrapping, key)?;
        lock.replace_file(FILE_NAME, &file.to_bytes())?;
        match self.load_slot(data_dir, slot)? {
            Some(stored) if same_key(&stored, key) => Ok(()),
            _ => Err(MasterKeyError::KeyStoreUnwritable(
                "the sealed key didn't match the key just written".into(),
            )),
        }
    }

    fn clear_slot(&self, data_dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError> {
        if !read_file(data_dir)?.is_some_and(|file| file.has(slot)) {
            return Ok(());
        }
        let lock = FolderLock::take(data_dir)?;
        let Some(mut file) = read_file(data_dir)? else {
            return Ok(());
        };
        file.clear(slot);
        lock.replace_file(FILE_NAME, &file.to_bytes())
    }
}

/// The custody for a recovery onto this computer when its password store already holds the
/// recovered key and is open, so there is nothing to ask. `None` otherwise.
pub(super) fn matching_custody(data_dir: &Path, key_id: KeyId) -> Option<RecoveryCustody> {
    let current = PasswordStore::system()
        .load_slot(data_dir, KeySlot::Current)
        .ok()??;
    (current.key_id() == key_id).then(|| custody(data_dir, None))
}

fn custody(data_dir: &Path, new_password: Option<NewPassword>) -> RecoveryCustody {
    RecoveryCustody {
        config: ResolverConfig {
            data_dir: data_dir.to_owned(),
            source: KeySource::Password,
        },
        current_matches: new_password.is_none(),
        new_password,
    }
}

impl RecoveryCustody {
    /// Put the recovered key behind a new password. Nothing is written before
    /// [`RecoveryCustody::install_current`].
    pub fn with_new_password(
        data_dir: &Path,
        password: &VaultPassword,
    ) -> Result<Self, MasterKeyError> {
        Ok(custody(data_dir, Some(NewPassword::derive(password)?)))
    }
}

/// Install a recovered key under a new password. An earlier sealed file may belong to a
/// password that nobody knows any more, so its keys can't be compared with this one. It
/// is kept beside the new file instead of being deleted.
pub(crate) fn install_recovered(
    data_dir: &Path,
    new: &NewPassword,
    key: &MasterKey,
) -> Result<(), RecoveryCustodyError> {
    let install = || {
        let lock = FolderLock::take(data_dir)?;
        let path = lock.folder.join(FILE_NAME);
        match super::read_owner_only_file(&path, MAX_FILE_BYTES) {
            Ok(bytes) => lock.replace_file(REPLACED_FILE_NAME, &bytes)?,
            Err(MasterKeyError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        PasswordStore::system().publish(data_dir, &lock, new, [Some(key), None], &mut |_| {})
    };
    install().map_err(|_: MasterKeyError| RecoveryCustodyError::Unavailable)
}

#[cfg(test)]
mod tests;
