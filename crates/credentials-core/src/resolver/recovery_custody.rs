use super::*;

pub(crate) fn scoped_recovery_store_state(
    custody: &Custody,
) -> Result<StoreKeyState, MasterKeyError> {
    source_record::scoped_store_key_state(custody.vault_dir())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RecoverySlot {
    Empty,
    Matching,
    Unopenable,
    Unavailable,
}

pub(super) fn recovery_slot(
    source: &KeySource,
    expected: &MasterKey,
    read: Result<Option<MasterKey>, MasterKeyError>,
) -> Result<RecoverySlot, RecoveryCustodyError> {
    match read {
        Ok(None) => Ok(RecoverySlot::Empty),
        Ok(Some(key)) if bool::from(key.as_bytes().ct_eq(expected.as_bytes())) => {
            Ok(RecoverySlot::Matching)
        }
        Ok(Some(_)) => Err(RecoveryCustodyError::Occupied),
        Err(MasterKeyError::KeySourceInvalid(_)) => Err(RecoveryCustodyError::CustodyChanged),
        Err(MasterKeyError::PasswordNeeded) if source == &KeySource::Password => {
            Ok(RecoverySlot::Unopenable)
        }
        Err(MasterKeyError::NativeStoreUnavailable { .. })
            if source == &KeySource::SystemCredential =>
        {
            Ok(RecoverySlot::Unopenable)
        }
        Err(_) => Ok(RecoverySlot::Unavailable),
    }
}

fn recovery_slots(
    backend: &dyn MasterKeyStore,
    dir: &Path,
    source: &KeySource,
    expected: &MasterKey,
) -> Result<[RecoverySlot; 2], RecoveryCustodyError> {
    let read = |slot| recovery_slot(source, expected, backend.load_slot(dir, slot));
    // A slot that won't open does not excuse a different readable key in the other one.
    Ok([read(KeySlot::Current)?, read(KeySlot::Next)?])
}

pub(crate) fn select_scoped_recovery(
    custody: &Custody,
    expected: &MasterKey,
) -> Result<RecoveryCustody, RecoveryCustodyError> {
    let platform = std::env::consts::OS;
    let mut sources = choice::sources_for(platform);
    if platform == "linux" {
        sources.push(KeySource::Password);
    }
    select_scoped_recovery_from(custody, expected, sources)
}

pub(crate) fn select_scoped_recovery_from(
    custody: &Custody,
    expected: &MasterKey,
    sources: Vec<KeySource>,
) -> Result<RecoveryCustody, RecoveryCustodyError> {
    let selected = match custody.state() {
        CustodyState::Selected(source) => Some(source),
        _ => None,
    };
    select(
        custody,
        expected,
        sources,
        selected,
        &|source| custody.named_backend(source),
        |source| choice::try_store(source.backend().as_ref(), custody.vault_dir()).is_ok(),
    )
}

fn select(
    custody: &Custody,
    expected: &MasterKey,
    sources: Vec<KeySource>,
    selected: Option<&KeySource>,
    backend: &dyn Fn(&KeySource) -> Box<dyn MasterKeyStore>,
    trial: impl Fn(&KeySource) -> bool,
) -> Result<RecoveryCustody, RecoveryCustodyError> {
    use RecoverySlot::*;

    let dir = custody.vault_dir();
    let only_way = sources.len() == 1;
    let mut matching = None;
    let mut free = Vec::new();
    for source in sources {
        let [current, next] = recovery_slots(backend(&source).as_ref(), dir, &source, expected)?;
        if [current, next].contains(&Unavailable) {
            continue;
        }
        let is_password = source == KeySource::Password;
        let needs_password = is_password && next != Matching && current != Matching;
        if current == Matching {
            if matching.is_none() || selected == Some(&source) {
                matching = Some((source, true, false));
            }
        } else {
            free.push((source, false, needs_password));
        }
    }
    let (source, current_matches, needs_password) = if let Some(matching) = matching {
        matching
    } else {
        let mut found = None;
        for choice in free {
            let source = &choice.0;
            if source == &KeySource::Password || only_way {
                found = Some(choice);
                break;
            }
            custody
                .recheck(dir)
                .map_err(|_| RecoveryCustodyError::CustodyChanged)?;
            // The trial writes under a temporary folder's service, not in this vault's slots.
            let works = trial(source);
            custody
                .recheck(dir)
                .map_err(|_| RecoveryCustodyError::CustodyChanged)?;
            if works {
                found = Some(choice);
                break;
            }
        }
        found.ok_or(RecoveryCustodyError::Unavailable)?
    };
    custody
        .recheck(dir)
        .map_err(|_| RecoveryCustodyError::CustodyChanged)?;
    Ok(RecoveryCustody {
        config: ResolverConfig {
            data_dir: dir.to_owned(),
            source,
        },
        current_matches,
        new_password: None,
        custody: Some(custody.clone()),
        needs_password,
    })
}

impl RecoveryCustody {
    pub fn is_scoped(&self) -> bool {
        self.custody.as_ref().and_then(Custody::scope).is_some()
    }

    /// Recheck both records so a newly scoped vault stops using legacy slot names.
    pub fn bind_legacy_custody(&mut self, custody: Custody) -> Result<(), MasterKeyError> {
        custody.require_legacy(false, CustodyOperation::Recovery)?;
        custody.recheck(&self.config.data_dir)?;
        self.custody = Some(custody);
        Ok(())
    }

    pub fn needs_new_password(&self) -> bool {
        self.needs_password
    }

    pub fn set_new_password(&mut self, password: &VaultPassword) -> Result<(), MasterKeyError> {
        if !self.needs_password {
            return Err(MasterKeyError::KeySourceInvalid(
                "the selected recovery source does not need a new password".into(),
            ));
        }
        self.new_password = Some(NewPassword::derive(password)?);
        Ok(())
    }

    pub(crate) fn install_scoped(
        &self,
        custody: &Custody,
        key: &MasterKey,
    ) -> Result<(), RecoveryCustodyError> {
        use RecoveryCustodyError::{CustodyChanged, Unavailable};

        let dir = &self.config.data_dir;
        let source = &self.config.source;
        let backend = custody.named_backend(source);
        let [current, next] = recovery_slots(backend.as_ref(), dir, source, key)?;
        if [current, next].contains(&RecoverySlot::Unavailable) {
            return Err(Unavailable);
        }
        if current != RecoverySlot::Matching {
            // If preflight found Current, its disappearance is not permission to install.
            if self.current_matches {
                return Err(Unavailable);
            }
            let install = || {
                #[cfg(target_os = "linux")]
                if source == &KeySource::SystemCredential {
                    return SystemCredential::named(custody.names()).install_recovered(dir, key);
                }
                #[cfg(target_os = "linux")]
                if let Some(password) = &self.new_password {
                    return PasswordStore::named(custody.names())
                        .install_scoped_recovered(dir, password, key);
                }
                if self.needs_password {
                    return Err(Unavailable);
                }
                backend
                    .store_slot(dir, KeySlot::Current, key)
                    .map_err(|error| match error {
                        MasterKeyError::KeySourceInvalid(_) => CustodyChanged,
                        _ => Unavailable,
                    })
            };
            install()?;
        }
        self.verify_scoped_current(custody, key)
    }

    pub(crate) fn verify_scoped_current(
        &self,
        custody: &Custody,
        key: &MasterKey,
    ) -> Result<(), RecoveryCustodyError> {
        let source = &self.config.source;
        let backend = custody.named_backend(source);
        match recovery_slots(backend.as_ref(), &self.config.data_dir, source, key)? {
            [RecoverySlot::Matching, next] if next != RecoverySlot::Unavailable => Ok(()),
            _ => Err(RecoveryCustodyError::Unavailable),
        }
    }
}

#[cfg(test)]
#[path = "recovery_custody_guard_tests.rs"]
pub(super) mod guard_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestTempDir;

    #[test]
    fn scoped_recovery_considers_other_ways_before_committing_to_a_free_one() {
        use super::super::memory_stores::{Fails, Stores};

        let root = TestTempDir::new("recover-scoped-ways");
        let home = root.canonicalize().unwrap();
        let dir = home.join("cortexkit/claustrum");
        std::fs::create_dir_all(&dir).unwrap();
        let scope = KeyScope::from_bytes([0x61; 16]);
        let pending = encode_key_source_v2(scope, None).unwrap();
        std::fs::write(dir.join("key-source"), &pending).unwrap();
        let custody = Custody::read(&dir, &home);
        let correct = MasterKey::from_bytes([0x45; 32]);
        let preferred = KeySource::SecretService;
        let other = KeySource::SystemCredential;
        let find = |stores: &Stores| {
            let backend = |source: &KeySource| stores.backend(source);
            select(
                &custody,
                &correct,
                vec![preferred.clone(), other.clone()],
                None,
                &backend,
                |_| panic!("a matching or different key must decide before a trial"),
            )
        };
        let stores = Stores::new(&[]);
        stores.put(&other, &dir, KeySlot::Current, 0x45);
        let found = find(&stores).unwrap();
        assert_eq!(found.config.source, other);
        assert!(found.current_matches);

        for slot in [KeySlot::Current, KeySlot::Next] {
            let stores = Stores::new(&[]);
            stores.put(&other, &dir, slot, 0x46);
            assert!(matches!(find(&stores), Err(RecoveryCustodyError::Occupied)));
        }

        // Even a match in the preferred way must not hide a different readable key.
        let stores = Stores::new(&[("system-credential", Fails::LoadFor(dir.clone()))]);
        stores.put(&preferred, &dir, KeySlot::Current, 0x45);
        assert_eq!(find(&stores).unwrap().config.source, preferred);
        let stores = Stores::new(&[]);
        stores.put(&preferred, &dir, KeySlot::Current, 0x45);
        stores.put(&other, &dir, KeySlot::Next, 0x46);
        assert!(matches!(find(&stores), Err(RecoveryCustodyError::Occupied)));
        assert_eq!(std::fs::read(dir.join("key-source")).unwrap(), pending);
    }
}
