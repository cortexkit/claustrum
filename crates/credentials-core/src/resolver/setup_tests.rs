use super::*;
use crate::{resolver::KeyScope, test_support::TestTempDir};

const SCOPE: KeyScope = KeyScope::from_bytes([0x19; 16]);

struct Vault {
    _root: TestTempDir,
    dir: PathBuf,
    custody: Custody,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("setup-select-{label}-{}", std::process::id()));
        let home = root.canonicalize().unwrap();
        let dir = home.join("cortexkit/claustrum");
        super::super::ensure_vault_dir(&dir).unwrap();
        fs::write(
            dir.join("key-source"),
            super::super::encode_key_source_v2(SCOPE, None).unwrap(),
        )
        .unwrap();
        let custody = Custody::read(&dir, &home);
        assert_eq!(custody.state(), &CustodyState::Pending);
        Self {
            _root: root,
            dir,
            custody,
        }
    }

    fn plan<'a>(&self, lease: &'a ScopedSetupLease, custody: Custody) -> ScopedSetup<'a> {
        // The failure controls don't need to try any of the computer's own stores.
        assert_eq!(lease.dir, self.dir);
        ScopedSetup {
            custody,
            choice: SetupChoice {
                source: KeySource::SystemCredential,
                existing: None,
                refused: vec![],
            },
            _lease: lease,
        }
    }
}

fn readable(byte: u8) -> Slot {
    Slot::Occupied(Entry::Readable(MasterKey::from_bytes([byte; 32])))
}

fn ways() -> Vec<KeySource> {
    vec![
        KeySource::SecretService,
        KeySource::SystemCredential,
        KeySource::Password,
    ]
}

#[test]
fn pending_selection_adopts_the_first_of_equal_readable_currents_and_ignores_next() {
    let vault = Vault::new("same-current");
    for ss_current in [true, false] {
        let mut looked = Vec::new();
        let selected = select_pending(
            &vault.custody,
            ways(),
            true,
            |source, slot| {
                looked.push((source.clone(), slot));
                Ok(match (source, slot) {
                    (KeySource::SecretService, KeySlot::Current) if ss_current => readable(3),
                    (KeySource::SystemCredential | KeySource::Password, KeySlot::Current) => {
                        readable(3)
                    }
                    (KeySource::SecretService | KeySource::SystemCredential, KeySlot::Next) => {
                        readable(5)
                    }
                    (KeySource::Password, KeySlot::Next) => Slot::Occupied(Entry::Locked),
                    _ => Slot::Empty,
                })
            },
            |_| panic!("a Current avoids all trials"),
        )
        .unwrap();
        assert_eq!(
            selected.source,
            if ss_current {
                KeySource::SecretService
            } else {
                KeySource::SystemCredential
            }
        );
        assert_eq!(
            selected.existing.unwrap().0,
            Some(MasterKey::from_bytes([3; 32]).key_id())
        );
        assert_eq!(
            looked,
            ways()
                .into_iter()
                .flat_map(|source| [(source.clone(), KeySlot::Current), (source, KeySlot::Next),])
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn pending_selection_names_different_currents_or_locked_password_and_never_tries_to_replace_them() {
    let vault = Vault::new("mixed-current");
    let service = KeychainCli::service_for(&vault.dir, Some(SCOPE)).unwrap();
    for locked in [true, false] {
        let result = select_pending(
            &vault.custody,
            ways(),
            false,
            |source, slot| {
                Ok(match (source, slot) {
                    (KeySource::SecretService, KeySlot::Current) => readable(3),
                    (KeySource::SystemCredential, KeySlot::Current) if !locked => readable(5),
                    (KeySource::Password, KeySlot::Current) if locked => {
                        Slot::Occupied(Entry::Locked)
                    }
                    _ => Slot::Empty,
                })
            },
            |_| panic!("conflict must precede trials"),
        );
        assert!(matches!(result, Err(MasterKeyError::KeySourceInvalid(text))
            if text.contains(&format!("secret-service: remove the entry {service}/master-key"))
              && text.contains(&if locked { format!("sealed-key-{SCOPE}.json") } else { format!("master-key-{SCOPE}.cred") })
              && text.contains("move") && text.contains("claustrum-key") && text.contains("ck auth bootstrap")));
    }
}

#[test]
fn a_locked_next_never_counts_as_current_and_an_unclear_way_wins_before_trials() {
    let vault = Vault::new("locked-next");
    let result = select_pending(
        &vault.custody,
        ways(),
        false,
        |source, slot| {
            Ok(if source == &KeySource::Password && slot == KeySlot::Next {
                Slot::Occupied(Entry::Locked)
            } else {
                Slot::Empty
            })
        },
        |_| panic!("Next alone refuses before trials"),
    );
    assert!(
        matches!(result, Err(MasterKeyError::KeySourceInvalid(text)) if text.contains(&format!("sealed-key-{SCOPE}.json")))
    );

    let result = select_pending(
        &vault.custody,
        ways(),
        false,
        |source, slot| match (source, slot) {
            (KeySource::SecretService, KeySlot::Current) => Ok(readable(3)),
            (KeySource::SystemCredential, KeySlot::Next) => {
                Err(MasterKeyError::NativeStoreUnavailable {
                    backend: "system-credential",
                    reason: "the file can't open".into(),
                })
            }
            _ => Ok(Slot::Empty),
        },
        |_| panic!("an unclear way refuses before trials"),
    );
    assert!(
        matches!(result, Err(MasterKeyError::NativeStoreUnavailable { backend: "system-credential", reason }) if reason == "the file can't open")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_sealed_file_with_only_a_locked_next_refuses_setup_without_writes() {
    use super::super::{encode_key_source_v2, MasterKeyStore, NewPassword};
    use crate::secret::Secret;

    let vault = Vault::new("sealed-next");
    let marker = vault.dir.join("key-source");
    let lease = vault.custody.acquire_setup_lease().unwrap();
    let selected =
        publish_selection(&vault.custody, &KeySource::Password, fsync_record_parent).unwrap();
    let store = selected.password_store().unwrap();
    let password =
        VaultPassword::new(&Secret::new("synthetic next slot passphrase".into())).unwrap();
    let derived = NewPassword::derive(&password).unwrap();
    store.first_scoped_key(&vault.dir, &derived).unwrap();
    let next = MasterKey::from_bytes([0x21; 32]);
    store.store_slot(&vault.dir, KeySlot::Next, &next).unwrap();
    store.clear_slot(&vault.dir, KeySlot::Current).unwrap();
    assert_eq!(
        store
            .load_slot(&vault.dir, KeySlot::Next)
            .unwrap()
            .unwrap()
            .key_id(),
        next.key_id()
    );
    store.restart_computer_for_test(&vault.dir);
    assert!(store.is_locked(&vault.dir).unwrap());
    assert!(store
        .load_slot(&vault.dir, KeySlot::Current)
        .unwrap()
        .is_none());
    assert!(matches!(
        store.load_slot(&vault.dir, KeySlot::Next),
        Err(MasterKeyError::PasswordNeeded)
    ));

    let file_name = format!("sealed-key-{SCOPE}.json");
    let file = vault.dir.with_file_name("claustrum-key").join(&file_name);
    let sealed = fs::read(&file).unwrap();
    let modified = fs::metadata(&file).unwrap().modified().unwrap();
    let check_error = |error| {
        assert!(matches!(error, MasterKeyError::KeySourceInvalid(text)
            if text.contains(&file_name) && text.contains("claustrum-key") && text.contains("ck auth bootstrap")));
    };
    let selected_bytes = fs::read(&marker).unwrap();
    let config = ResolverConfig {
        data_dir: vault.dir.clone(),
        source: KeySource::Password,
    };
    check_error(selected.resolve_for_startup(&config, None).unwrap_err());
    // No password brings a Current back, so the start must not ask for one.
    assert!(!matches!(
        selected.look_before_start(None),
        Ok(super::super::closed::StartLook::Closed(
            _,
            MasterKeyError::PasswordNeeded
        ))
    ));
    let (source, open) = selected.key_status(None).unwrap().unwrap();
    assert_eq!(source, KeySource::Password);
    check_error(open.unwrap_err());
    check_error(selected.choose_scoped_setup(None, false).unwrap_err());
    let Err(error) = selected.plan_scoped_setup(None, true, &lease) else {
        panic!("a supplied password must not make a Next-only file eligible for setup");
    };
    check_error(error);
    assert_eq!(fs::read(&marker).unwrap(), selected_bytes);

    let pending_bytes = encode_key_source_v2(SCOPE, None).unwrap();
    fs::write(&marker, &pending_bytes).unwrap();
    let pending = Custody::read(&vault.dir, &vault._root);
    let Err(error) = select_pending(
        &pending,
        vec![KeySource::Password],
        true,
        |source, slot| look(&pending, source, slot, true),
        |_| panic!("the Next is already enough to refuse before a trial"),
    ) else {
        panic!("pending selection must also refuse a Next-only file");
    };
    check_error(error);
    assert_eq!(fs::read(&marker).unwrap(), pending_bytes);
    assert!(fs::read(&file).unwrap() == sealed);
    assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), modified);
    assert!(!vault.dir.join("store.db").exists());

    // A keyed store can open with Next, but a locked Next by itself is not a
    // Current that bootstrap can report as existing.
    drop(lease);
    fs::write(&marker, &selected_bytes).unwrap();
    super::super::memory_stores::seal(&vault.dir, 0x21);
    let selected = Custody::read(&vault.dir, &vault._root);
    assert!(matches!(
        selected.choose_scoped_setup(None, false),
        Err(MasterKeyError::PasswordNeeded)
    ));
    assert_eq!(fs::read(&marker).unwrap(), selected_bytes);
    assert!(fs::read(&file).unwrap() == sealed);
}

#[cfg(target_os = "linux")]
#[test]
fn only_collection_lock_or_silence_is_excused_by_a_pending_marker() {
    use super::super::native::linux::{LookupError, LookupFailure};
    for (failure, reason) in [
        (LookupFailure::Unavailable, "the bus is absent"),
        (
            LookupFailure::Unavailable,
            "there is no Secret Service on the bus",
        ),
        (
            LookupFailure::Unavailable,
            "no default collection is provisioned",
        ),
        (
            LookupFailure::CollectionLocked,
            "default collection is locked",
        ),
        (LookupFailure::NoReply, "the collection did not answer"),
        (LookupFailure::Unclear, "master-key item is locked"),
        (
            LookupFailure::Unclear,
            "multiple items match the vault slot",
        ),
        (
            LookupFailure::Unclear,
            "invalid plain-session secret response",
        ),
    ] {
        for marker in [false, true] {
            let result = secret_service_slot(
                Err(LookupError(
                    failure,
                    MasterKeyError::NativeStoreUnavailable {
                        backend: "secret-service",
                        reason: reason.into(),
                    },
                )),
                true,
                marker,
            );
            let passed_over = failure == LookupFailure::Unavailable
                || marker
                    && matches!(
                        failure,
                        LookupFailure::CollectionLocked | LookupFailure::NoReply
                    );
            if passed_over {
                assert!(matches!(result, Ok(Slot::Unusable(_))));
            } else {
                assert!(
                    matches!(result, Err(MasterKeyError::NativeStoreUnavailable { backend: "secret-service", reason: actual }) if actual == reason)
                );
            }
        }
    }
}

#[test]
fn a_visible_but_unflushed_selection_writes_no_key_even_on_retry() {
    let vault = Vault::new("unflushed");
    let lease = vault.custody.acquire_setup_lease().unwrap();
    let marker = vault.dir.join("key-source");
    let selected_bytes =
        super::super::encode_key_source_v2(SCOPE, Some(&KeySource::SystemCredential)).unwrap();
    let fail_flush = |path: &Path| {
        assert_eq!(path, marker);
        assert_eq!(fs::read(path).unwrap(), selected_bytes);
        Err(MasterKeyError::Io(std::io::Error::other(
            "injected parent flush failure",
        )))
    };
    let check = |result: Result<SetupOutcome, MasterKeyError>| {
        assert!(
            matches!(result, Err(MasterKeyError::Io(error)) if error.to_string() == "injected parent flush failure")
        );
        assert_eq!(fs::read(&marker).unwrap(), selected_bytes);
        assert!(!vault.dir.with_file_name("claustrum-key").exists());
        assert!(!vault.dir.join("store.db").exists());
    };
    check(
        vault
            .plan(&lease, vault.custody.clone())
            .finish_with(None, fail_flush),
    );
    let selected = vault
        .custody
        .read_setup_publication(&KeySource::SystemCredential, selected_bytes.clone())
        .unwrap();
    check(vault.plan(&lease, selected).finish_with(None, fail_flush));
}

#[test]
fn a_locked_password_adoption_retries_the_record_flush_before_success() {
    let vault = Vault::new("unflushed-password-adoption");
    let lease = vault.custody.acquire_setup_lease().unwrap();
    let marker = vault.dir.join("key-source");
    let bytes = super::super::encode_key_source_v2(SCOPE, Some(&KeySource::Password)).unwrap();
    let plan = |custody| ScopedSetup {
        custody,
        choice: SetupChoice {
            source: KeySource::Password,
            existing: Some(Existing(None)),
            refused: vec![],
        },
        _lease: &lease,
    };
    let fail_flush = |path: &Path| {
        assert_eq!(path, marker);
        assert_eq!(fs::read(path).unwrap(), bytes);
        Err(MasterKeyError::Io(std::io::Error::other(
            "injected parent flush failure",
        )))
    };
    assert!(matches!(
        plan(vault.custody.clone()).finish_with(None, fail_flush),
        Err(MasterKeyError::Io(error)) if error.to_string() == "injected parent flush failure"
    ));

    let selected = vault
        .custody
        .read_setup_publication(&KeySource::Password, bytes.clone())
        .unwrap();
    assert!(
        matches!(
            plan(selected.clone()).finish_with(None, fail_flush),
            Err(MasterKeyError::Io(error)) if error.to_string() == "injected parent flush failure"
        ),
        "a visible password record is not proof that adoption was durable"
    );
    let flushed = std::cell::Cell::new(false);
    let kept = plan(selected)
        .finish_with(None, |path| {
            assert_eq!(path, marker);
            fsync_record_parent(path)?;
            flushed.set(true);
            Ok(())
        })
        .unwrap();
    assert!(flushed.get());
    assert!(matches!(
        kept,
        SetupOutcome::Kept {
            source: KeySource::Password,
            key_id: None
        }
    ));
    assert_eq!(fs::read(marker).unwrap(), bytes);
    assert!(!vault.dir.with_file_name("claustrum-key").exists());
    assert!(!vault.dir.join("store.db").exists());
}

#[test]
fn a_delayed_setup_publication_never_replaces_a_foreign_record() {
    let vault = Vault::new("foreign-record");
    let lease = vault.custody.acquire_setup_lease().unwrap();
    let marker = vault.dir.join("key-source");
    let plan = vault.plan(&lease, vault.custody.clone());
    fs::write(&marker, b"version:3\n").unwrap();
    assert!(matches!(
        plan.finish_with(None, |_| panic!(
            "a foreign record must not be published over"
        )),
        Err(MasterKeyError::KeySourceInvalid(_))
    ));
    assert_eq!(fs::read(&marker).unwrap(), b"version:3\n");
    assert!(!vault.dir.with_file_name("claustrum-key").exists());
    assert!(fs::read_dir(&vault.dir).unwrap().all(|e| !e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .ends_with(".tmp")));
}

#[test]
fn a_foreign_change_after_publication_stops_before_the_key_is_written() {
    for (case, source) in [
        ("pending", None),
        ("other-source", Some(KeySource::Password)),
    ] {
        let vault = Vault::new(case);
        let lease = vault.custody.acquire_setup_lease().unwrap();
        let foreign = super::super::encode_key_source_v2(SCOPE, source.as_ref()).unwrap();
        let result = vault
            .plan(&lease, vault.custody.clone())
            .finish_with(None, |marker| {
                fs::write(marker, &foreign).unwrap();
                Ok(())
            });
        assert!(matches!(result, Err(MasterKeyError::KeySourceInvalid(_))));
        assert_eq!(fs::read(vault.dir.join("key-source")).unwrap(), foreign);
        assert!(!vault.dir.with_file_name("claustrum-key").exists());
    }
}
