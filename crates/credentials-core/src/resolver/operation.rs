//! Keep the custody decision with the operation that uses it, even when it tries
//! two slots or comes back to the key store after updating the database.

use super::*;

#[derive(Clone, Default)]
pub(super) struct SlotNames(Option<Custody>);

impl SlotNames {
    pub(super) fn custody(&self) -> Option<&Custody> {
        self.0.as_ref()
    }

    pub(super) fn check_normal(&self, dir: &Path) -> Result<(), MasterKeyError> {
        match &self.0 {
            Some(custody) => custody.recheck(dir),
            None => read_key_source(dir).map(drop),
        }
    }

    pub(super) fn check(&self, dir: &Path) -> Result<(), MasterKeyError> {
        match &self.0 {
            Some(custody) => custody.recheck(dir),
            None => custody::read_source_only(dir).refuse_scoped(),
        }
    }

    pub(super) fn service(&self, dir: &Path) -> Result<String, MasterKeyError> {
        self.check(dir)?;
        KeychainCli::service_for(dir, self.scope())
    }

    pub(super) fn scope(&self) -> Option<KeyScope> {
        self.0.as_ref().and_then(Custody::scope)
    }

    pub(super) fn file(&self, stem: &str, extension: &str) -> String {
        match self.scope() {
            Some(scope) => format!("{stem}-{scope}{extension}"),
            None => format!("{stem}{extension}"),
        }
    }
}

struct CheckedStore<'a> {
    custody: Custody,
    inner: Box<dyn MasterKeyStore + 'a>,
}

impl CheckedStore<'_> {
    fn checked<T>(
        &self,
        dir: &Path,
        call: impl FnOnce(&dyn MasterKeyStore) -> Result<T, MasterKeyError>,
    ) -> Result<T, MasterKeyError> {
        self.custody.recheck(dir)?;
        let result = call(self.inner.as_ref());
        self.custody.recheck(dir)?;
        result
    }
}

impl MasterKeyStore for CheckedStore<'_> {
    fn load_slot(&self, dir: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        self.checked(dir, |store| store.load_slot(dir, slot))
    }

    fn has_entry(&self, dir: &Path, slot: KeySlot) -> Result<bool, MasterKeyError> {
        self.checked(dir, |store| store.has_entry(dir, slot))
    }

    fn store_slot(&self, dir: &Path, slot: KeySlot, key: &MasterKey) -> Result<(), MasterKeyError> {
        self.checked(dir, |store| store.store_slot(dir, slot, key))
    }

    fn clear_slot(&self, dir: &Path, slot: KeySlot) -> Result<(), MasterKeyError> {
        self.checked(dir, |store| store.clear_slot(dir, slot))
    }
}

impl Custody {
    fn slot_names(&self, source: &KeySource) -> Result<SlotNames, MasterKeyError> {
        self.check_operation(
            matches!(source, KeySource::OperatorPath { .. }),
            CustodyOperation::Normal,
            true,
        )?;
        if self.scope().is_some() && self.state() != &CustodyState::Selected(source.clone()) {
            return Err(MasterKeyError::KeySourceInvalid(
                "the requested backend is not the selected key source".into(),
            ));
        }
        Ok(SlotNames(Some(self.clone())))
    }

    /// Build a backend bound to the custody checked for this operation.
    pub fn backend(&self, source: &KeySource) -> Result<Box<dyn MasterKeyStore>, MasterKeyError> {
        let names = self.slot_names(source)?;
        Ok(self.guard_backend(source.backend_named(names)))
    }

    /// Internal callers have already selected or validated the source.
    pub(super) fn named_backend(&self, source: &KeySource) -> Box<dyn MasterKeyStore> {
        #[cfg(test)]
        if let Some(store) = super::recovery_custody::guard_tests::stand_in(source) {
            return self.guard_backend(store);
        }
        self.guard_backend(source.backend_named(SlotNames(Some(self.clone()))))
    }

    pub(super) fn names(&self) -> SlotNames {
        SlotNames(Some(self.clone()))
    }

    /// Bootstrap is not yet a scoped operation. Keep checking both records during
    /// legacy provisioning rather than treating an earlier refusal check as a lease.
    pub fn bootstrap_legacy(&self, config: &ResolverConfig) -> Result<MasterKey, MasterKeyError> {
        self.require_legacy(
            matches!(config.source, KeySource::OperatorPath { .. }),
            CustodyOperation::Normal,
        )?;
        self.recheck(&config.data_dir)?;
        let result = bootstrap_slots(
            config,
            self.named_backend(&config.source).as_ref(),
            Some(self),
        );
        self.recheck(&config.data_dir)?;
        result
    }

    /// Try an operator file under an isolated trial name before moving an empty vault.
    pub fn try_legacy_key_file(&self, path: &Path) -> Result<(), MasterKeyError> {
        self.require_legacy(true, CustodyOperation::Normal)?;
        let result = try_key_file(self.vault_dir(), path);
        self.recheck(self.vault_dir())?;
        result
    }

    pub(super) fn guard_backend(&self, inner: Box<dyn MasterKeyStore>) -> Box<dyn MasterKeyStore> {
        Box::new(CheckedStore {
            custody: self.clone(),
            inner,
        })
    }

    /// Construct the password backend for operations that need a typed password API.
    pub fn password_store(&self) -> Result<PasswordStore, MasterKeyError> {
        Ok(PasswordStore::named(self.slot_names(&KeySource::Password)?))
    }

    pub fn resolve_read_only(
        &self,
        config: &ResolverConfig,
        key_id: Option<KeyId>,
    ) -> Result<MasterKey, MasterKeyError> {
        let backend = self.backend(&config.source)?;
        match key_id {
            Some(id) => resolve_db_slots(config, id, backend.as_ref(), || {
                self.recheck(&config.data_dir)
            }),
            None => {
                self.recheck(&config.data_dir)?;
                resolve_dir_exists(config)?;
                resolve_current(config, None, backend.as_ref())
            }
        }
    }

    pub fn resolve(
        &self,
        config: &ResolverConfig,
        key_id: Option<KeyId>,
    ) -> Result<MasterKey, MasterKeyError> {
        self.recheck(&config.data_dir)?;
        let exists = key_id.is_some() || resolve_dir_exists(config)?;
        if exists {
            ensure_vault_dir(&config.data_dir)?;
        }
        let key = self.resolve_read_only(config, key_id)?;
        if exists {
            self.record_resolved_key_source(config)?;
        }
        Ok(key)
    }

    /// A scoped load requires a selected backend and therefore already has a record.
    /// Unscoped discovery can find an existing key with no record to name its backend.
    pub fn record_resolved_key_source(
        &self,
        config: &ResolverConfig,
    ) -> Result<(), MasterKeyError> {
        self.slot_names(&config.source)?;
        self.recheck(&config.data_dir)?;
        ensure_vault_dir(&config.data_dir)?;
        if self.scope().is_none() && config.data_dir.join("store.db").exists() {
            source_record::record_source_checked(&config.data_dir, &config.source, || {
                self.recheck(&config.data_dir)
            })?;
        }
        self.recheck(&config.data_dir)
    }

    pub fn resolve_for_startup(
        &self,
        config: &ResolverConfig,
        key_id: Option<KeyId>,
    ) -> Result<MasterKey, MasterKeyError> {
        self.recheck(&config.data_dir)?;
        if self.pending_never_keyed(matches!(config.source, KeySource::OperatorPath { .. }))? {
            return Err(MasterKeyError::NotBootstrapped);
        }
        match self.resolve(config, key_id) {
            Err(MasterKeyError::NotBootstrapped)
                if key_id.is_none() && matches!(self.state(), CustodyState::Selected(_)) =>
            {
                let state = if self.scope().is_some() {
                    source_record::scoped_store_key_state(&config.data_dir)?
                } else {
                    source_record::store_key_state(&config.data_dir)?
                };
                if state != StoreKeyState::NeverKeyed {
                    return Err(MasterKeyError::NotBootstrapped);
                }
                if self.scope().is_some() {
                    setup::check_scoped_next(self, &config.source)?;
                }
                Err(MasterKeyError::SetupIncomplete {
                    keychain: matches!(config.source, KeySource::Keychain),
                })
            }
            result => result,
        }
    }

    pub fn heal_pending_rotation(
        &self,
        config: &ResolverConfig,
        key_id: KeyId,
    ) -> Result<(), MasterKeyError> {
        let backend = self.backend(&config.source)?;
        self.recheck(&config.data_dir)?;
        heal_rotation_slots(config, key_id, backend.as_ref())
    }

    pub fn stage_next(
        &self,
        config: &ResolverConfig,
        key: &MasterKey,
    ) -> Result<(), MasterKeyError> {
        let backend = self.backend(&config.source)?;
        self.recheck(&config.data_dir)?;
        ensure_vault_dir(&config.data_dir)?;
        backend.store_slot(&config.data_dir, KeySlot::Next, key)
    }

    pub fn promote_next(&self, config: &ResolverConfig) -> Result<(), MasterKeyError> {
        let backend = self.backend(&config.source)?;
        self.recheck(&config.data_dir)?;
        ensure_vault_dir(&config.data_dir)?;
        promote_slots(&config.data_dir, backend.as_ref())
    }
}

#[cfg(test)]
#[path = "operation_tests.rs"]
mod tests;
