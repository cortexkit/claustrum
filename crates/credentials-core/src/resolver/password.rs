//! The key store `password`, for a Linux server whose system can't encrypt the master key.
//!
//! The person's password derives a wrapping key. It seals the master key in one file beside
//! the vault's folder, and stays in the kernel's key memory until the computer restarts.
//! Without it the vault is locked, and [`MasterKeyError::PasswordNeeded`] says so.
//!
//! Every change writes the file as a whole, after the wrapping key that opens it is in the
//! key memory, so a stop at any point leaves a file and a key that belong together.

use super::choice::{unrecorded, Backends, Unrecorded};
use super::{source_record, Custody, RecoveryCustody, RecoveryCustodyError, ResolverConfig};
use super::{KeySlot, KeySource, KeychainCli, MadeFor, MasterKeyError, MasterKeyStore, SlotNames};
use crate::key::{KeyId, MasterKey};
use crate::secret::Secret;
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(unix)]
use super::key_folder::KeyFolder;

mod key_memory;
mod sealed_file;
use key_memory::KeyMemory;
#[cfg(not(unix))]
use no_key_folder::KeyFolder;
use sealed_file::{Cost, Kdf, SealedFile, MAX_FILE_BYTES};

const FILE_NAME: &str = "sealed-key.json";
const WRAPPING_KEY_BYTES: usize = 32;
/// The only rule for a new password, counted in characters after normalization.
pub const MIN_PASSWORD_CHARS: usize = 12;
const SLOTS: [KeySlot; 2] = [KeySlot::Current, KeySlot::Next];

type WrappingKey = Secret<[u8; WRAPPING_KEY_BYTES]>;

/// A password as a person entered it, in the composed Unicode form (Normalization Form C),
/// so that the same characters typed on another keyboard derive the same key.
#[derive(Clone, Debug)]
pub struct VaultPassword(Secret<String>);

impl VaultPassword {
    /// A password that was set earlier. It has no length rule: a short one is just wrong.
    pub fn entered(password: &Secret<String>) -> Self {
        let text = password.expose();
        // The composed form makes UTF-8 text at most three times as long. Reserving that much means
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
    names: SlotNames,
}

/// Held while a sealed key file is read, changed and replaced, so that two commands can't
/// drop each other's change. The vault itself only reads the file, and needs no lock.
pub(super) struct FolderLock {
    folder: KeyFolder,
    _lock: std::fs::File,
}

impl FolderLock {
    fn take(data_dir: &Path) -> Result<Self, MasterKeyError> {
        let folder = KeyFolder::for_vault(data_dir)?;
        let _lock = folder.lock()?;
        Ok(Self { folder, _lock })
    }
}

fn read_file(data_dir: &Path) -> Result<Option<SealedFile>, MasterKeyError> {
    read_named_file(data_dir, FILE_NAME)
}

fn read_named_file(data_dir: &Path, name: &str) -> Result<Option<SealedFile>, MasterKeyError> {
    KeyFolder::for_vault(data_dir)?
        .read(name, MAX_FILE_BYTES)?
        .map(|bytes| SealedFile::parse(&bytes))
        .transpose()
}

fn read_bytes(data_dir: &Path) -> Result<Option<Vec<u8>>, MasterKeyError> {
    KeyFolder::for_vault(data_dir)?.read(FILE_NAME, MAX_FILE_BYTES)
}

fn wrong_named_password(data_dir: &Path, name: &str) -> MasterKeyError {
    let folder = KeyFolder::for_vault(data_dir);
    MasterKeyError::WrongPassword(folder.map_or(MadeFor::Unknown, |f| f.made_for(name)))
}

/// Copy the sealed file of the vault in `from` for the folder `to`, and read it back. The
/// file is copied as it is, also while it is locked. It names the vault's folder in what it
/// seals, so it opens only after the vault has its old folder name back.
///
/// The returned lock keeps a password change from replacing the file before
/// [`remove_sealed_file`] removes it. `None` when there is no file.
pub(super) fn copy_sealed_file(
    here: &Custody,
    there: &Custody,
) -> Result<Option<FolderLock>, MasterKeyError> {
    let from = here.vault_dir();
    let to = there.vault_dir();
    here.recheck(from)?;
    if read_bytes(from)?.is_none() {
        return Ok(None);
    }
    let lock = FolderLock::take(from)?;
    here.recheck(from)?;
    let Some(bytes) = lock.folder.read(FILE_NAME, MAX_FILE_BYTES)? else {
        return Ok(None);
    };
    here.recheck(from)?;
    there.recheck(to)?;
    KeyFolder::for_vault(to)?.copy_from(&lock.folder, FILE_NAME, FILE_NAME, &bytes)?;
    there.recheck(to)?;
    if read_bytes(to)?.as_ref() != Some(&bytes) {
        return Err(MasterKeyError::KeyStoreUnwritable(
            "the copied sealed key could not be read back".into(),
        ));
    }
    Ok(Some(lock))
}

/// Remove the sealed file that [`copy_sealed_file`] copied. The vault has moved, so its
/// old folder may be gone.
pub(super) fn remove_sealed_file(lock: &FolderLock) -> Result<(), MasterKeyError> {
    lock.folder.remove(FILE_NAME)
}

/// Take back a copy that [`copy_sealed_file`] made for the folder `to`.
pub(super) fn remove_sealed_copy(to: &Path) -> Result<(), MasterKeyError> {
    KeyFolder::for_vault(to)?.remove(FILE_NAME)
}

/// Remove the sealed file stored for `data_dir` if one of `earlier` has the very same one:
/// then a move stopped before it could remove it. Any other file stays.
pub(super) fn remove_file_that_moved(
    custody: &Custody,
    earlier: &[Custody],
) -> Result<(), MasterKeyError> {
    let data_dir = custody.vault_dir();
    let moved = |here: &Vec<u8>| {
        earlier.iter().find(|aside| {
            let dir = aside.vault_dir();
            aside.recheck(dir).is_ok() && matches!(read_bytes(dir), Ok(Some(kept)) if kept == *here)
        })
    };
    custody.recheck(data_dir)?;
    if !matches!(read_bytes(data_dir), Ok(Some(here)) if moved(&here).is_some()) {
        return Ok(());
    }
    let lock = FolderLock::take(data_dir)?;
    custody.recheck(data_dir)?;
    if let Some(here) = lock.folder.read(FILE_NAME, MAX_FILE_BYTES)? {
        if let Some(aside) = moved(&here) {
            #[cfg(all(test, unix))]
            tests::BEFORE_REMOVING_MOVED_FILE.with(|hook| {
                if let Some(run) = hook.take() {
                    run();
                }
            });
            aside.recheck(aside.vault_dir())?;
            custody.recheck(data_dir)?;
            remove_sealed_file(&lock)?;
        }
    }
    Ok(())
}

/// Only Linux uses this store. Other builds compile it, and find no file.
#[cfg(not(unix))]
mod no_key_folder {
    use super::*;

    pub(super) struct KeyFolder;

    fn unsupported<T>() -> Result<T, MasterKeyError> {
        Err(MasterKeyError::KeyStoreUnwritable(
            "only Linux keeps a key behind a password".into(),
        ))
    }

    impl KeyFolder {
        pub(super) fn for_vault(_: &Path) -> Result<Self, MasterKeyError> {
            Ok(Self)
        }
        pub(super) fn read(&self, _: &str, _: u64) -> Result<Option<Vec<u8>>, MasterKeyError> {
            Ok(None)
        }
        pub(super) fn replace_checked(
            &self,
            _: &str,
            _: &[u8],
            _: impl Fn() -> Result<(), MasterKeyError>,
        ) -> Result<(), MasterKeyError> {
            unsupported()
        }
        pub(super) fn copy_from(
            &self,
            _: &Self,
            _: &str,
            _: &str,
            _: &[u8],
        ) -> Result<(), MasterKeyError> {
            unsupported()
        }
        pub(super) fn made_for(&self, _: &str) -> MadeFor {
            MadeFor::Unknown
        }
        pub(super) fn lock(&self) -> Result<std::fs::File, MasterKeyError> {
            unsupported()
        }
        pub(super) fn remove(&self, _: &str) -> Result<(), MasterKeyError> {
            Ok(())
        }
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
        Self::named(SlotNames::default())
    }

    pub(super) fn named(names: SlotNames) -> Self {
        Self {
            memory: key_memory::system(),
            names,
        }
    }

    fn file_name(&self) -> String {
        self.names.file("sealed-key", ".json")
    }

    fn read_file(&self, dir: &Path) -> Result<Option<SealedFile>, MasterKeyError> {
        self.names.check(dir)?;
        read_named_file(dir, &self.file_name())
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
        self.names.check_normal(data_dir)?;
        let Some(file) = self.read_file(data_dir)?.filter(|file| !file.is_empty()) else {
            return Ok(false);
        };
        let service = self.names.service(data_dir)?;
        let remembered = self.remembered(&service, &file);
        self.names.check(data_dir)?;
        Ok(remembered?.is_none())
    }

    /// Put the password's wrapping key into the key memory, if it opens the master key.
    /// `expected` is the key that the vault's records are sealed under, when known.
    pub fn unlock(
        &self,
        data_dir: &Path,
        password: &VaultPassword,
        expected: Option<KeyId>,
    ) -> Result<(), MasterKeyError> {
        self.names.check_normal(data_dir)?;
        let service = self.names.service(data_dir)?;
        let file = self
            .read_file(data_dir)?
            .filter(|file| !file.is_empty())
            .ok_or(MasterKeyError::NotBootstrapped)?;
        let wrapping = file.kdf.derive(password)?;
        let mut keys = Vec::new();
        for slot in SLOTS {
            self.names.check(data_dir)?;
            keys.extend(file.open(&service, slot, &wrapping));
        }
        if keys.is_empty() {
            return Err(wrong_named_password(data_dir, &self.file_name()));
        }
        if let Some(expected) = expected.filter(|id| keys.iter().all(|key| key.key_id() != *id)) {
            return Err(MasterKeyError::NoSlotMatchesDb { expected });
        }
        self.remember(data_dir, &file.kdf.memory_name(&service)?, &wrapping)
    }

    /// What a restart of the computer does to an open vault: its wrapping key is gone.
    #[cfg(any(test, feature = "test-support"))]
    pub fn restart_computer_for_test(&self, data_dir: &Path) {
        let service = self.names.service(data_dir).unwrap();
        let file = self.read_file(data_dir).unwrap().unwrap();
        self.memory
            .forget(&file.kdf.memory_name(&service).unwrap())
            .unwrap();
    }

    /// Store a wrapping key and read it back, so a key memory that keeps nothing is
    /// noticed before a file depends on it.
    fn remember(
        &self,
        dir: &Path,
        name: &str,
        wrapping: &WrappingKey,
    ) -> Result<(), MasterKeyError> {
        self.names.check(dir)?;
        self.memory.put(name, wrapping)?;
        self.names.check(dir)?;
        let kept = self.memory.get(name)?;
        self.names.check(dir)?;
        match kept {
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
        let service = self.names.service(data_dir)?;
        let name = new.kdf.memory_name(&service)?;
        let mut file = SealedFile::new(new.kdf.clone());
        for (slot, key) in SLOTS.into_iter().zip(keys) {
            if let Some(key) = key {
                file.seal(&service, slot, &new.wrapping, key)?;
            }
        }
        self.remember(data_dir, &name, &new.wrapping)?;
        step(Step::KeyRemembered);
        self.names.check(data_dir)?;
        if let Err(error) = lock
            .folder
            .replace_checked(&self.file_name(), &file.to_bytes(), || {
                self.names.check(data_dir)
            })
        {
            // The replace can fail after the new file is visible. Then the file needs
            // the new wrapping key, so only drop a key that no file uses.
            if matches!(self.read_file(data_dir), Ok(stored) if stored.as_ref() != Some(&file)) {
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
        self.names.check_normal(data_dir)?;
        let service = self.names.service(data_dir)?;
        let lock = FolderLock::take(data_dir)?;
        let file = self
            .read_file(data_dir)?
            .filter(|file| !file.is_empty())
            .ok_or(MasterKeyError::NotBootstrapped)?;
        let wrapping = file.kdf.derive(old)?;
        self.names.check(data_dir)?;
        let current = file.open(&service, KeySlot::Current, &wrapping);
        self.names.check(data_dir)?;
        let keys = [current, file.open(&service, KeySlot::Next, &wrapping)];
        if keys.iter().all(Option::is_none) {
            return Err(wrong_named_password(data_dir, &self.file_name()));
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
        self.names.check(data_dir)?;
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
        let backends = |source: &KeySource| match self.names.custody() {
            Some(custody) => custody.named_backend(source),
            None => source.backend(),
        };
        self.bootstrap_using(
            data_dir,
            password,
            Cost::for_this_computer(),
            std::env::consts::OS,
            &backends,
        )
    }

    fn bootstrap_using(
        &self,
        data_dir: &Path,
        password: &VaultPassword,
        cost: Cost,
        platform: &str,
        backends: Backends<'_>,
    ) -> Result<MasterKey, MasterKeyError> {
        self.names.check_normal(data_dir)?;
        if unrecorded_file(data_dir, platform, backends, &self.names)? {
            // A first setup stopped before it recorded the source. Its key has sealed
            // nothing yet: use it if this password opens it, otherwise start over.
            match self.unlock(data_dir, password, None) {
                Ok(()) => return Err(already_provisioned()),
                Err(MasterKeyError::WrongPassword(_)) => {}
                Err(error) => return Err(error),
            }
        }
        self.first_key(data_dir, &NewPassword::with_cost(password, cost)?)
    }

    fn first_key(&self, data_dir: &Path, new: &NewPassword) -> Result<MasterKey, MasterKeyError> {
        self.names.check_normal(data_dir)?;
        let key = MasterKey::generate().map_err(|_| MasterKeyError::Csprng)?;
        let lock = FolderLock::take(data_dir)?;
        self.publish(data_dir, &lock, new, [Some(&key), None], &mut |_| {})?;
        source_record::record_source_checked(data_dir, &KeySource::Password, || {
            self.names.check_normal(data_dir)
        })?;
        Ok(key)
    }

    /// The scoped source is already durable. Recheck the file under its own lock:
    /// first setup must not replace any sealed slot, even one that does not open.
    pub(super) fn first_scoped_key(
        &self,
        data_dir: &Path,
        new: &NewPassword,
    ) -> Result<MasterKey, MasterKeyError> {
        self.names.check(data_dir)?;
        let lock = FolderLock::take(data_dir)?;
        if self
            .read_file(data_dir)?
            .is_some_and(|file| !file.is_empty())
        {
            return Err(MasterKeyError::KeyStoreUnwritable(
                "the scoped password slots changed during setup; try again".into(),
            ));
        }
        let key = MasterKey::generate().map_err(|_| MasterKeyError::Csprng)?;
        self.publish(data_dir, &lock, new, [Some(&key), None], &mut |_| {})?;
        Ok(key)
    }

    /// Derive a new password and show that this computer can keep a key behind it, before
    /// anything of the vault in `data_dir` is touched. The trial seals a random value under
    /// a folder name that no vault has, and removes it whatever happens.
    pub fn try_new_password(
        &self,
        data_dir: &Path,
        password: &VaultPassword,
    ) -> Result<NewPassword, MasterKeyError> {
        self.try_new_password_with(data_dir, password, Cost::for_this_computer())
    }

    fn try_new_password_with(
        &self,
        data_dir: &Path,
        password: &VaultPassword,
        cost: Cost,
    ) -> Result<NewPassword, MasterKeyError> {
        source_record::read_key_source(data_dir)?;
        let new = NewPassword::with_cost(password, cost)?;
        self.try_prepared_password(data_dir, &new)?;
        Ok(new)
    }

    /// Eligibility only needs to prove that a new wrapping key can be kept and a
    /// file sealed with it. The person's password is not needed to do that.
    pub(super) fn try_setup(&self, data_dir: &Path) -> Result<(), MasterKeyError> {
        let mut bytes = Zeroizing::new([0; WRAPPING_KEY_BYTES]);
        getrandom::getrandom(bytes.as_mut()).map_err(|_| MasterKeyError::Csprng)?;
        self.try_prepared_password(
            data_dir,
            &NewPassword {
                kdf: Kdf::with_random_salt(Cost::for_this_computer())?,
                wrapping: Secret::new(*bytes),
            },
        )
    }

    fn try_prepared_password(
        &self,
        data_dir: &Path,
        new: &NewPassword,
    ) -> Result<(), MasterKeyError> {
        let value = MasterKey::generate().map_err(|_| MasterKeyError::Csprng)?;
        let trial = super::choice::TrialVault::beside(data_dir)?;
        let name = new
            .kdf
            .memory_name(&KeychainCli::service_for(&trial.path, None)?)?;
        let tried = FolderLock::take(&trial.path).and_then(|lock| {
            self.publish(&trial.path, &lock, new, [Some(&value), None], &mut |_| {})
        });
        let forgotten = self.memory.forget(&name);
        let removed = remove_sealed_copy(&trial.path);
        tried.and(forgotten).and(removed)
    }

    /// First run with a password from [`PasswordStore::try_new_password`]. It refuses if
    /// there is any key already. The caller holds the store lease.
    pub fn bootstrap_tried(
        &self,
        data_dir: &Path,
        new: &NewPassword,
    ) -> Result<MasterKey, MasterKeyError> {
        let backends = |source: &KeySource| match self.names.custody() {
            Some(custody) => custody.named_backend(source),
            None => source.backend(),
        };
        if unrecorded_file(data_dir, std::env::consts::OS, &backends, &self.names)? {
            return Err(already_provisioned());
        }
        self.first_key(data_dir, new)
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
        let backend = match self.names.custody() {
            Some(custody) => {
                custody.require_legacy(false, super::CustodyOperation::Normal)?;
                custody.named_backend(&config.source)
            }
            None => config.source.backend(),
        };
        self.move_from_with(
            config,
            backend.as_ref(),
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
        source_record::read_key_source(data_dir)?;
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
        source_record::replace_source_checked(data_dir, &KeySource::Password, || {
            self.names.check_normal(data_dir)
        })?;
        step(Step::SourceReplaced);
        let deleted = SLOTS.map(|slot| old.clear_slot(data_dir, slot));
        Ok(MoveOutcome {
            old_key_left: deleted.into_iter().find_map(Result::err),
        })
    }
}

/// Check that the vault in `data_dir` may get its first key. `true` when a first setup
/// stopped after it wrote a sealed file and before it recorded the source.
fn unrecorded_file(
    data_dir: &Path,
    platform: &str,
    backends: Backends<'_>,
    names: &SlotNames,
) -> Result<bool, MasterKeyError> {
    let config = ResolverConfig {
        data_dir: data_dir.into(),
        source: KeySource::Password,
    };
    names.check_normal(data_dir)?;
    super::ensure_vault_dir(data_dir)?;
    let recorded = source_record::check_record(&config)?;
    names.check_normal(data_dir)?;
    let existing = read_file(data_dir)?.is_some_and(|file| !file.is_empty());
    if recorded && existing {
        return Err(already_provisioned());
    }
    let state = source_record::store_key_state(data_dir)?;
    if state != source_record::StoreKeyState::NeverKeyed {
        if state == source_record::StoreKeyState::Keyed {
            // A backup never has the record, so a vault that came back from one lacks it. Its
            // key can still be here.
            let key_id = source_record::store_key_id(data_dir)?;
            let looked = unrecorded(data_dir, key_id, platform, backends);
            names.check_normal(data_dir)?;
            match looked {
                Unrecorded::Locked | Unrecorded::Found(KeySource::Password) => {
                    return Err(already_provisioned())
                }
                Unrecorded::Found(_) => {
                    return Err(MasterKeyError::KeyAlreadyProvisioned(
                        "this vault's key is on this computer, without a password; to put it \
                         behind one, run `ck auth key password`"
                            .into(),
                    ))
                }
                Unrecorded::Missing(_) => {}
            }
        }
        return Err(super::choice::sealed_elsewhere(data_dir, state));
    }
    Ok(existing)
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
        let service = self.names.service(data_dir)?;
        let mut file = self.read_file(data_dir)?;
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
            let again = self.read_file(data_dir)?;
            if again.as_ref() == Some(&found) {
                return Err(MasterKeyError::PasswordNeeded);
            }
            file = again;
        }
    }

    fn has_entry(&self, data_dir: &Path, slot: KeySlot) -> Result<bool, MasterKeyError> {
        Ok(self.read_file(data_dir)?.is_some_and(|file| file.has(slot)))
    }

    fn store_slot(
        &self,
        data_dir: &Path,
        slot: KeySlot,
        key: &MasterKey,
    ) -> Result<(), MasterKeyError> {
        let service = self.names.service(data_dir)?;
        let lock = FolderLock::take(data_dir)?;
        let mut file = self.read_file(data_dir)?.ok_or_else(no_password_set)?;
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
        self.names.check(data_dir)?;
        lock.folder
            .replace_checked(&self.file_name(), &file.to_bytes(), || {
                self.names.check(data_dir)
            })?;
        match self.load_slot(data_dir, slot)? {
            Some(stored) if same_key(&stored, key) => Ok(()),
            _ => Err(MasterKeyError::KeyStoreUnwritable(
                "the sealed key didn't match the key just written".into(),
            )),
        }
    }

    fn clear_slot(&self, data_dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError> {
        if !self.read_file(data_dir)?.is_some_and(|file| file.has(slot)) {
            return Ok(());
        }
        let lock = FolderLock::take(data_dir)?;
        let Some(mut file) = self.read_file(data_dir)? else {
            return Ok(());
        };
        file.clear(slot);
        self.names.check(data_dir)?;
        lock.folder
            .replace_checked(&self.file_name(), &file.to_bytes(), || {
                self.names.check(data_dir)
            })
    }
}

impl RecoveryCustody {
    /// Put the recovered key behind a new password. Nothing is written before
    /// [`RecoveryCustody::install_current`].
    pub fn with_new_password(
        data_dir: &Path,
        password: &VaultPassword,
    ) -> Result<Self, MasterKeyError> {
        super::custody::read_source_only(data_dir)
            .legacy_source(super::CustodyOperation::Recovery)?;
        Ok(Self::with_derived_password(
            data_dir,
            NewPassword::derive(password)?,
        ))
    }

    fn with_derived_password(data_dir: &Path, new_password: NewPassword) -> Self {
        Self {
            config: ResolverConfig {
                data_dir: data_dir.to_owned(),
                source: KeySource::Password,
            },
            current_matches: false,
            new_password: Some(new_password),
            custody: None,
            needs_password: false,
        }
    }
}

#[cfg(target_os = "linux")]
impl PasswordStore {
    pub(super) fn install_scoped_recovered(
        &self,
        data_dir: &Path,
        new: &NewPassword,
        key: &MasterKey,
    ) -> Result<(), RecoveryCustodyError> {
        use super::recovery_custody::{recovery_slot, RecoverySlot};
        use RecoveryCustodyError::{CustodyChanged, Unavailable};

        let convert = |error| match error {
            MasterKeyError::KeySourceInvalid(_) => CustodyChanged,
            _ => Unavailable,
        };
        self.names.check(data_dir).map_err(convert)?;
        let lock = FolderLock::take(data_dir).map_err(convert)?;
        let read = |slot| recovery_slot(&KeySource::Password, key, self.load_slot(data_dir, slot));
        let current = read(KeySlot::Current)?;
        let next = read(KeySlot::Next)?;
        if [current, next].contains(&RecoverySlot::Unavailable) {
            return Err(Unavailable);
        }
        if current == RecoverySlot::Matching {
            return Ok(());
        }
        if next == RecoverySlot::Matching {
            // A readable Next appeared after preflight. Do not discard it under a new password.
            return Err(Unavailable);
        }
        let name = self.file_name();
        let replaced = self.names.file("sealed-key", ".replaced.json");
        self.names.check(data_dir).map_err(convert)?;
        if let Some(bytes) = lock.folder.read(&name, MAX_FILE_BYTES).map_err(convert)? {
            lock.folder
                .copy_from_checked(&lock.folder, &name, &replaced, &bytes, || {
                    self.names.check(data_dir)
                })
                .map_err(convert)?;
        }
        self.publish(data_dir, &lock, new, [Some(key), None], &mut |_| {})
            .map_err(convert)
    }
}

/// Install a recovered key under a new password. An earlier sealed file may belong to a
/// password that nobody knows any more, so its keys can't be compared with this one. It
/// is kept beside the new file instead of being deleted.
pub(crate) fn install_recovered(
    data_dir: &Path,
    new: &NewPassword,
    key: &MasterKey,
    custody: Option<&super::Custody>,
) -> Result<(), RecoveryCustodyError> {
    let install = || {
        let check = || match custody {
            Some(custody) => custody.recheck(data_dir),
            None => Ok(()),
        };
        check()?;
        super::custody::read_source_only(data_dir)
            .legacy_source(super::CustodyOperation::Recovery)?;
        let lock = FolderLock::take(data_dir)?;
        let store =
            PasswordStore::named(custody.map_or_else(SlotNames::default, super::Custody::names));
        let name = store.file_name();
        let replaced = store.names.file("sealed-key", ".replaced.json");
        check()?;
        if let Some(bytes) = lock.folder.read(&name, MAX_FILE_BYTES)? {
            check()?;
            lock.folder
                .copy_from(&lock.folder, &name, &replaced, &bytes)?;
        }
        store.publish(data_dir, &lock, new, [Some(key), None], &mut |_| {})
    };
    install().map_err(|error| match error {
        MasterKeyError::KeySourceInvalid(_) if custody.is_some() => {
            RecoveryCustodyError::CustodyChanged
        }
        _ => RecoveryCustodyError::Unavailable,
    })
}

// Windows has no key folder, so there is nothing to test there.
#[cfg(all(test, unix))]
mod tests;
