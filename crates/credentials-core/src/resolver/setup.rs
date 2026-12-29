//! Select and provision a scoped vault without discovering keys under legacy names.

use super::{
    choice::{sealed_elsewhere, sources_for, try_store},
    source_record::{scoped_store_key_state, store_key_id},
    Custody, CustodyState, KeyChoice, KeyId, KeySlot, KeySource, KeychainCli, MasterKey,
    MasterKeyError, RefusedSource, ResolverConfig, SourceObject, StoreKeyState, VaultPassword,
};
use cortexkit_store::{
    acquire_store_lease, Isolation, StorageBackend, StorageDescriptor, StoreError, StoreLease,
};
use std::{
    fs,
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;

pub enum SetupOutcome {
    Provisioned {
        source: KeySource,
        key: MasterKey,
    },
    Kept {
        source: KeySource,
        key_id: Option<KeyId>,
    },
}

enum Entry {
    Readable(MasterKey),
    Locked,
}

enum Slot {
    Empty,
    Occupied(Entry),
    Unusable(MasterKeyError),
}

struct SetupChoice {
    source: KeySource,
    existing: Option<Existing>,
    refused: Vec<RefusedSource>,
}

#[derive(Clone, Copy)]
struct Existing(Option<KeyId>);

impl From<&Entry> for Existing {
    fn from(entry: &Entry) -> Self {
        Self(match entry {
            Entry::Readable(key) => Some(key.key_id()),
            Entry::Locked => None,
        })
    }
}

/// A selection made with the writer lease for this vault held. Keeping the lease
/// borrowed also covers any time the caller spends getting a new password.
pub struct ScopedSetup<'a> {
    custody: Custody,
    choice: SetupChoice,
    _lease: &'a ScopedSetupLease,
}

/// A writer lease bound to the vault for which setup acquired it.
pub struct ScopedSetupLease {
    dir: PathBuf,
    _lease: StoreLease,
}

impl Custody {
    pub fn validate_scoped_setup(&self, flag_path: Option<&Path>) -> Result<(), MasterKeyError> {
        if let CustodyState::Invalid {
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
        let dir = self.vault_dir();
        self.recheck(dir)?;
        if self.scope().is_none() {
            return Err(MasterKeyError::KeySourceInvalid(
                "setup requires scoped custody".into(),
            ));
        }
        if flag_path.is_some()
            || std::env::var_os("CK_MASTER_KEY_PATH").is_some_and(|path| !path.is_empty())
        {
            return Err(MasterKeyError::KeySourceConflict {
                recorded: "a scoped vault".into(),
                requested: "an operator key file".into(),
            });
        }
        Ok(())
    }

    /// Simulate scoped setup without taking a lease or publishing any records.
    pub fn choose_scoped_setup(
        &self,
        flag_path: Option<&Path>,
        explicit_password: bool,
    ) -> Result<KeyChoice, MasterKeyError> {
        self.validate_scoped_setup(flag_path)?;
        let state = store_state(self)?;
        let _folder = InspectFolder::open(self.vault_dir())?;
        let choice = select(self, state, explicit_password)?;
        Ok(KeyChoice {
            source: Some(choice.source),
            existing: choice.existing.is_some(),
            refused: choice.refused,
        })
    }

    /// Select again under the writer lease for this vault, not from a preflight result.
    pub fn plan_scoped_setup<'a>(
        &self,
        flag_path: Option<&Path>,
        explicit_password: bool,
        lease: &'a ScopedSetupLease,
    ) -> Result<ScopedSetup<'a>, MasterKeyError> {
        self.validate_scoped_setup(flag_path)?;
        if self.vault_dir() != lease.dir {
            return Err(MasterKeyError::KeySourceInvalid(
                "the setup lease is for another vault folder".into(),
            ));
        }
        let choice = select(self, store_state(self)?, explicit_password)?;
        Ok(ScopedSetup {
            custody: self.clone(),
            choice,
            _lease: lease,
        })
    }

    /// Take the normal vault lease without opening or creating the store database.
    pub fn acquire_setup_lease(&self) -> Result<ScopedSetupLease, StoreError> {
        let dir = self.vault_dir();
        let db = dir.join("store.db");
        let path = db.to_str().ok_or_else(|| {
            StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the vault store path must be UTF-8",
            ))
        })?;
        let lease = acquire_store_lease(&StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite { path: path.into() },
        })?;
        Ok(ScopedSetupLease {
            dir: dir.into(),
            _lease: lease,
        })
    }
}

fn store_state(custody: &Custody) -> Result<StoreKeyState, MasterKeyError> {
    let dir = custody.vault_dir();
    let state = match scoped_store_key_state(dir) {
        Err(_) if matches!(custody.state(), CustodyState::Selected(_)) => StoreKeyState::Unverified,
        result => result?,
    };
    if custody.state() == &CustodyState::Pending {
        match state {
            StoreKeyState::NeverKeyed => {}
            StoreKeyState::Keyed => {
                return Err(MasterKeyError::KeySourceInvalid(
                    "this folder holds a vault whose key isn't set up here; run `ck auth recover`"
                        .into(),
                ))
            }
            StoreKeyState::Unverified => return Err(sealed_elsewhere(dir, state)),
        }
    }
    Ok(state)
}

/// Restore the canonical path for a scoped lookup after loss of the vault folder.
/// Only remove a folder made by this call, and only while it is still empty.
struct InspectFolder<'a>(Option<&'a Path>);

impl<'a> InspectFolder<'a> {
    fn open(dir: &'a Path) -> Result<Self, MasterKeyError> {
        if dir.is_dir() {
            return Ok(Self(None));
        }
        #[cfg(not(windows))]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        #[cfg(not(windows))]
        builder.create(dir).map_err(MasterKeyError::Io)?;
        #[cfg(windows)]
        subc_os::windows_acl::create_private_dir(dir).map_err(MasterKeyError::Io)?;
        Ok(Self(Some(dir)))
    }
}

impl Drop for InspectFolder<'_> {
    fn drop(&mut self) {
        if let Some(dir) = self.0 {
            let _ = fs::remove_dir(dir);
        }
    }
}

fn look(
    custody: &Custody,
    source: &KeySource,
    slot: KeySlot,
    pending: bool,
) -> Result<Slot, MasterKeyError> {
    let dir = custody.vault_dir();
    custody.recheck(dir)?;
    #[cfg(target_os = "linux")]
    if source == &KeySource::SecretService {
        let result = super::SecretService::named(custody.names()).look_slot(dir, slot);
        custody.recheck(dir)?;
        return secret_service_slot(
            result,
            pending,
            matches!(custody.source_object(), SourceObject::Regular(_)),
        );
    }
    let _ = pending;
    match custody.named_backend(source).load_slot(dir, slot) {
        Ok(key) => Ok(slot_entry(key)),
        Err(MasterKeyError::PasswordNeeded) if source == &KeySource::Password => {
            // An empty slot returns None before the backend tries to retrieve the key
            // that the computer remembers after unlock.
            Ok(Slot::Occupied(Entry::Locked))
        }
        Err(error) => Err(named_error(source, error)),
    }
}

#[cfg(target_os = "linux")]
fn secret_service_slot(
    result: Result<Option<MasterKey>, super::native::linux::LookupError>,
    pending: bool,
    has_marker: bool,
) -> Result<Slot, MasterKeyError> {
    use super::native::linux::{LookupError, LookupFailure};
    match result {
        Ok(key) => Ok(slot_entry(key)),
        Err(LookupError(LookupFailure::Unavailable, error)) if pending => Ok(Slot::Unusable(error)),
        Err(LookupError(LookupFailure::CollectionLocked | LookupFailure::NoReply, error))
            if pending && has_marker =>
        {
            Ok(Slot::Unusable(error))
        }
        Err(LookupError(_, error)) => Err(named_error(&KeySource::SecretService, error)),
    }
}

fn slot_entry(key: Option<MasterKey>) -> Slot {
    key.map_or(Slot::Empty, |key| Slot::Occupied(Entry::Readable(key)))
}

fn named_error(source: &KeySource, error: MasterKeyError) -> MasterKeyError {
    match error {
        MasterKeyError::KeySourceInvalid(_) | MasterKeyError::NativeStoreUnavailable { .. } => {
            error
        }
        _ => MasterKeyError::NativeStoreUnavailable {
            backend: source.name(),
            reason: error.to_string(),
        },
    }
}

fn select(
    custody: &Custody,
    state: StoreKeyState,
    explicit_password: bool,
) -> Result<SetupChoice, MasterKeyError> {
    let platform = std::env::consts::OS;
    let dir = custody.vault_dir();
    custody.recheck(dir)?;
    if let CustodyState::Selected(source) = custody.state() {
        let existing = match state {
            StoreKeyState::Keyed => {
                let expected = store_key_id(dir)?.ok_or_else(|| sealed_elsewhere(dir, state))?;
                let config = ResolverConfig {
                    data_dir: dir.into(),
                    source: source.clone(),
                };
                match custody.resolve_read_only(&config, Some(expected)) {
                    Ok(key) => Some(Existing(Some(key.key_id()))),
                    Err(MasterKeyError::PasswordNeeded) => Some(Existing(None)),
                    Err(
                        MasterKeyError::NoKeyVisible { .. }
                        | MasterKeyError::NoSlotMatchesDb { .. },
                    ) => {
                        return Err(sealed_elsewhere(dir, state));
                    }
                    Err(error) => return Err(named_error(source, error)),
                }
            }
            StoreKeyState::Unverified => {
                let slot = look(custody, source, KeySlot::Current, false);
                custody.recheck(dir)?;
                match slot {
                    Ok(Slot::Occupied(entry)) => Some(Existing::from(&entry)),
                    _ => return Err(sealed_elsewhere(dir, state)),
                }
            }
            StoreKeyState::NeverKeyed => {
                let existing = only_selected(custody, source)?;
                if existing.is_none() {
                    if explicit_password && source != &KeySource::Password {
                        return Err(MasterKeyError::KeySourceInvalid(format!(
                            "setup already selected {}; run plain `ck auth bootstrap` to finish without a password, then use `ck auth key password` to set one",
                            source.name(),
                        )));
                    }
                    trial(custody, source)?;
                }
                existing
            }
        };
        return Ok(SetupChoice {
            source: source.clone(),
            existing,
            refused: Vec::new(),
        });
    }

    let mut sources = sources_for(platform);
    if platform == "linux" {
        sources.push(KeySource::Password);
    }
    select_pending(
        custody,
        sources,
        explicit_password,
        |source, slot| look(custody, source, slot, true),
        |source| trial(custody, source),
    )
}

fn only_selected(
    custody: &Custody,
    source: &KeySource,
) -> Result<Option<Existing>, MasterKeyError> {
    let current = look(custody, source, KeySlot::Current, false)?;
    let next = look(custody, source, KeySlot::Next, false)?;
    match (current, next) {
        (Slot::Occupied(entry), _) => Ok(Some(Existing::from(&entry))),
        (_, Slot::Occupied(_)) => Err(occupied_error(custody, &[(source.clone(), KeySlot::Next)])?),
        _ => Ok(None),
    }
}

fn select_pending(
    custody: &Custody,
    sources: Vec<KeySource>,
    explicit_password: bool,
    mut look: impl FnMut(&KeySource, KeySlot) -> Result<Slot, MasterKeyError>,
    mut trial: impl FnMut(&KeySource) -> Result<(), MasterKeyError>,
) -> Result<SetupChoice, MasterKeyError> {
    let mut refused = Vec::new();
    let mut free = Vec::new();
    let mut currents = Vec::new();
    let mut occupied = Vec::new();
    for source in sources {
        let current = look(&source, KeySlot::Current)?;
        let next = look(&source, KeySlot::Next)?;
        if matches!(&next, Slot::Occupied(_)) {
            occupied.push((source.clone(), KeySlot::Next));
        }
        match (current, next) {
            (Slot::Occupied(entry), _) => {
                occupied.push((source.clone(), KeySlot::Current));
                currents.push((source, entry));
            }
            (Slot::Empty, Slot::Empty) => free.push(source),
            (Slot::Unusable(reason), _) | (_, Slot::Unusable(reason)) => {
                refused.push(RefusedSource { source, reason })
            }
            (Slot::Empty, Slot::Occupied(_)) => {}
        }
    }
    if let Some((source, first)) = currents.first() {
        if currents
            .iter()
            .skip(1)
            .any(|(_, entry)| match (first, entry) {
                (Entry::Readable(a), Entry::Readable(b)) => {
                    !bool::from(a.as_bytes().ct_eq(b.as_bytes()))
                }
                _ => true,
            })
        {
            return Err(occupied_error(custody, &occupied)?);
        }
        return Ok(SetupChoice {
            source: source.clone(),
            existing: Some(Existing::from(first)),
            refused,
        });
    }
    if !occupied.is_empty() {
        return Err(occupied_error(custody, &occupied)?);
    }

    if explicit_password {
        free.retain(|source| source == &KeySource::Password);
    }
    let only_way = free.len() == 1;
    for source in free {
        match trial(&source) {
            Ok(()) => {
                return Ok(SetupChoice {
                    source,
                    existing: None,
                    refused,
                })
            }
            Err(error @ MasterKeyError::KeySourceInvalid(_)) => return Err(error),
            Err(error) if only_way || source == KeySource::Password => return Err(error),
            Err(reason) => refused.push(RefusedSource { source, reason }),
        }
    }
    Err(refused.into_iter().next().map_or_else(
        || MasterKeyError::KeyStoreUnwritable("no key store can be used here".into()),
        |refusal| refusal.reason,
    ))
}

fn trial(custody: &Custody, source: &KeySource) -> Result<(), MasterKeyError> {
    let dir = custody.vault_dir();
    custody.recheck(dir)?;
    // Trial paths have their own service, key folder and password memory name.
    let tried = if source == &KeySource::Password {
        super::PasswordStore::system().try_setup(dir)
    } else {
        try_store(source.backend().as_ref(), dir)
    };
    custody.recheck(dir)?;
    tried.map_err(|error| named_error(source, error))
}

fn occupied_error(
    custody: &Custody,
    slots: &[(KeySource, KeySlot)],
) -> Result<MasterKeyError, MasterKeyError> {
    let service = custody.names().service(custody.vault_dir())?;
    let mut entries = Vec::new();
    for (source, slot) in slots {
        let account = KeychainCli::account_for(*slot);
        let entry = match source {
            KeySource::SystemCredential => format!(
                "move {} out of claustrum-key",
                custody.names().file(&account, ".cred")
            ),
            KeySource::Password => format!(
                "move {} out of claustrum-key",
                custody.names().file("sealed-key", ".json")
            ),
            _ => format!("remove the entry {service}/{account}"),
        };
        let entry = format!("{}: {entry}", source.name());
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    Ok(MasterKeyError::KeySourceInvalid(format!(
        "scoped key entries need attention before setup; for each one you no longer need, {}. Then run `ck auth bootstrap` again",
        entries.join("; "),
    )))
}

impl ScopedSetup<'_> {
    pub fn needs_password(&self) -> bool {
        self.choice.source == KeySource::Password && self.choice.existing.is_none()
    }

    pub fn finish(self, password: Option<&VaultPassword>) -> Result<SetupOutcome, MasterKeyError> {
        self.finish_with(password, fsync_record_parent)
    }

    fn finish_with(
        self,
        password: Option<&VaultPassword>,
        flush: impl Fn(&Path) -> Result<(), MasterKeyError>,
    ) -> Result<SetupOutcome, MasterKeyError> {
        let Self {
            custody,
            choice,
            _lease,
        } = self;
        let dir = custody.vault_dir();
        let SetupChoice {
            source, existing, ..
        } = choice;
        let pending = custody.state() == &CustodyState::Pending;
        let new_password = if existing.is_none() && source == KeySource::Password {
            Some(super::NewPassword::derive(
                password.ok_or(MasterKeyError::PasswordNeeded)?,
            )?)
        } else {
            None
        };

        if existing.is_none() || pending {
            let state = store_state(&custody)?;
            if state != StoreKeyState::NeverKeyed {
                return Err(sealed_elsewhere(dir, state));
            }
        }
        let selected = if pending {
            publish_selection(&custody, &source, &flush)?
        } else {
            let adopting_locked_password = source == KeySource::Password
                && matches!(existing, Some(Existing(None)))
                && store_state(&custody)? == StoreKeyState::NeverKeyed;
            if existing.is_none() || adopting_locked_password {
                // The selected key-source can be visible even if flushing its parent
                // failed. Flush again before provisioning a key or reporting adoption.
                custody.recheck(dir)?;
                flush(&dir.join("key-source"))?;
            }
            custody.recheck(dir)?;
            custody.clone()
        };
        if let Some(Existing(key_id)) = existing {
            return Ok(SetupOutcome::Kept { source, key_id });
        }
        if only_selected(&selected, &source)?.is_some() {
            return Err(MasterKeyError::KeyStoreUnwritable(
                "the scoped key slots changed during setup; try again".into(),
            ));
        }
        let key = if let Some(new_password) = new_password {
            selected
                .password_store()?
                .first_scoped_key(dir, &new_password)?
        } else {
            let key = MasterKey::generate().map_err(|_| MasterKeyError::Csprng)?;
            selected
                .backend(&source)?
                .store_slot(dir, KeySlot::Current, &key)?;
            key
        };
        selected.recheck(dir)?;
        Ok(SetupOutcome::Provisioned { source, key })
    }
}

/// Only setup under the lease can call this transition. In particular,
/// record_source's unleased migration can never replace a pending record.
fn publish_selection(
    custody: &Custody,
    source: &KeySource,
    flush: impl Fn(&Path) -> Result<(), MasterKeyError>,
) -> Result<Custody, MasterKeyError> {
    let dir = custody.vault_dir();
    let scope = custody.scope().expect("scoped setup has a scope");
    let bytes = super::encode_key_source_v2(scope, Some(source))?;
    let dest = dir.join("key-source");
    let mut nonce = [0; 16];
    getrandom::getrandom(&mut nonce).map_err(|_| MasterKeyError::Csprng)?;
    let temp = dir.join(format!(
        ".key-source.{:032x}.tmp",
        u128::from_be_bytes(nonce)
    ));
    let published = super::write_key_file(&temp, &bytes).and_then(|()| {
        custody.recheck(dir)?;
        if matches!(custody.source_object(), SourceObject::Absent) {
            fs::hard_link(&temp, &dest).map_err(MasterKeyError::Io)?;
            fs::remove_file(&temp).map_err(MasterKeyError::Io)?;
        } else {
            cortexkit_lease::durable_replace(&temp, &dest).map_err(MasterKeyError::Io)?;
        }
        flush(&dest)
    });
    if published.is_err() {
        let _ = fs::remove_file(&temp);
    }
    published?;
    custody.read_setup_publication(source, bytes)
}

fn fsync_record_parent(path: &Path) -> Result<(), MasterKeyError> {
    super::fsync_parent_dir(path).map_err(MasterKeyError::Io)
}

#[cfg(test)]
#[path = "setup_tests.rs"]
mod tests;
