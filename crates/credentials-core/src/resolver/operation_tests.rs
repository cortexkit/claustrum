use super::*;
use crate::test_support::TestTempDir;
use std::{cell::RefCell, fs};

const FIRST: KeyScope = KeyScope::from_bytes([1; 16]);
const OTHER: KeyScope = KeyScope::from_bytes([2; 16]);
const ID: &str = "0123456789abcdef0123456789abcdef";
const NEW_ID: &str = "fedcba9876543210fedcba9876543210";

struct Vault {
    home: TestTempDir,
    config: ResolverConfig,
}

impl Vault {
    fn new(label: &str) -> Self {
        let home = TestTempDir::new(format!("scoped-slots-{label}-{}", std::process::id()));
        let data_dir = home.canonicalize().unwrap().join("cortexkit/claustrum");
        fs::create_dir_all(&data_dir).unwrap();
        let config = ResolverConfig {
            data_dir,
            source: KeySource::SystemCredential,
        };
        Self { home, config }
    }

    fn source(&self, scope: KeyScope) {
        fs::write(
            self.config.data_dir.join("key-source"),
            encode_key_source_v2(scope, Some(&self.config.source)).unwrap(),
        )
        .unwrap();
    }

    fn name(&self, id: &str, scope: KeyScope) {
        let path = self.home.join("cortexkit/vault-key-name");
        fs::write(
            &path,
            KeyNameRecord {
                machine_id: id.parse().unwrap(),
                scope,
            }
            .encode(),
        )
        .unwrap();
        cortexkit_lease::protect_file(&path).unwrap();
    }

    fn machine(&self, id: &str) {
        fs::write(self.home.join("cortexkit/machine-id"), id).unwrap();
    }

    fn read(&self) -> Custody {
        Custody::read(&self.config.data_dir, &self.home)
    }
}

struct Script<'a> {
    calls: &'a RefCell<Vec<KeySlot>>,
    current: Box<dyn Fn() -> Result<Option<MasterKey>, MasterKeyError> + 'a>,
}

impl MasterKeyStore for Script<'_> {
    fn load_slot(&self, _: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        self.calls.borrow_mut().push(slot);
        match slot {
            KeySlot::Current => (self.current)(),
            KeySlot::Next => Ok(Some(MasterKey::from_bytes([7; 32]))),
        }
    }

    fn store_slot(&self, _: &Path, _: KeySlot, _: &MasterKey) -> Result<(), MasterKeyError> {
        panic!("a read-only operation must not write a slot")
    }

    fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
        panic!("a read-only operation must not clear a slot")
    }
}

fn damaged_current() -> Result<Option<MasterKey>, MasterKeyError> {
    Err(MasterKeyError::InvalidKeyMaterial("damaged Current".into()))
}

fn changed<T>(result: Result<T, MasterKeyError>) {
    assert!(
        matches!(result, Err(MasterKeyError::KeySourceInvalid(reason)) if reason.contains("custody changed"))
    );
}

#[test]
fn scoped_slot_calls_stop_when_either_authority_changes_the_scope() {
    for (case, change) in [
        (
            "source",
            (|vault: &Vault| vault.source(OTHER)) as fn(&Vault),
        ),
        ("name", |vault: &Vault| vault.name(ID, OTHER)),
        ("id", |vault: &Vault| vault.machine(NEW_ID)),
    ] {
        let vault = Vault::new(case);
        vault.source(FIRST);
        vault.machine(ID);
        vault.name(NEW_ID, OTHER);
        let calls = RefCell::new(Vec::new());
        let backend = CheckedStore {
            custody: vault.read(),
            inner: Box::new(Script {
                calls: &calls,
                current: Box::new(damaged_current),
            }),
        };
        assert_eq!(backend.custody.scope(), Some(FIRST));
        change(&vault);
        let dir = &vault.config.data_dir;
        changed(backend.load_slot(dir, KeySlot::Current));
        changed(backend.has_entry(dir, KeySlot::Next));
        changed(backend.store_slot(dir, KeySlot::Next, &MasterKey::from_bytes([7; 32])));
        changed(backend.clear_slot(dir, KeySlot::Current));
        assert!(calls.borrow().is_empty(), "{case}");
    }
}

#[test]
fn scoped_slot_fallback_stops_on_custody_change_even_if_current_could_open() {
    let expected_key = || MasterKey::from_bytes([7; 32]);
    for case in [
        "unchanged",
        "same scope name",
        "scope",
        "bytes",
        "kind",
        "matching current",
    ] {
        let vault = Vault::new(case);
        vault.source(FIRST);
        vault.machine(ID);
        vault.name(NEW_ID, FIRST);
        let calls = RefCell::new(Vec::new());
        let backend = CheckedStore {
            custody: vault.read(),
            inner: Box::new(Script {
                calls: &calls,
                current: Box::new(|| {
                    let path = vault.config.data_dir.join("key-source");
                    match case {
                        "unchanged" => {}
                        "same scope name" => vault.machine(NEW_ID),
                        "scope" => vault.source(OTHER),
                        "bytes" => {
                            fs::write(path, encode_key_source_v2(FIRST, None).unwrap()).unwrap()
                        }
                        "kind" => {
                            fs::remove_file(&path).unwrap();
                            fs::create_dir(path).unwrap();
                        }
                        "matching current" => {
                            vault.source(OTHER);
                            return Ok(Some(expected_key()));
                        }
                        _ => unreachable!(),
                    }
                    damaged_current()
                }),
            }),
        };
        let id = expected_key().key_id();
        let result = resolve_db_slots(&vault.config, id, &backend, || {
            backend.custody.recheck(&vault.config.data_dir)
        });
        if matches!(case, "unchanged" | "same scope name") {
            assert_eq!(result.unwrap().key_id(), id, "{case}");
            assert_eq!(*calls.borrow(), [KeySlot::Current, KeySlot::Next], "{case}");
        } else {
            changed(result);
            assert_eq!(*calls.borrow(), [KeySlot::Current], "{case}");
        }
    }
}

#[test]
fn legacy_migration_is_allowed_but_a_new_matching_key_name_is_not() {
    let vault = Vault::new("migration");
    let custody = vault.read();
    let dir = &vault.config.data_dir;
    let record = dir.join("key-source");
    fs::write(dir.join("store.db"), []).unwrap();
    custody.record_resolved_key_source(&vault.config).unwrap();
    assert_eq!(
        fs::read(&record).unwrap(),
        b"version:1\nsystem-credential\n"
    );
    custody.recheck(dir).unwrap();
    let another_probe = custody.clone();
    vault.name(ID, FIRST);
    vault.machine(ID);
    changed(custody.record_resolved_key_source(&vault.config));
    vault.machine(NEW_ID);
    changed(another_probe.recheck(dir));
    vault.read().recheck(dir).unwrap();
    assert_eq!(fs::read(record).unwrap(), b"version:1\nsystem-credential\n");
}

#[test]
fn a_delayed_legacy_record_publication_does_not_replace_new_custody() {
    let vault = Vault::new("delayed-publication");
    let dir = &vault.config.data_dir;
    let custody = vault.read();
    changed(source_record::record_source_checked(
        dir,
        &vault.config.source,
        || {
            if fs::read_dir(dir).unwrap().next().is_some() {
                vault.source(OTHER);
            }
            custody.recheck(dir)
        },
    ));
    assert_eq!(
        fs::read(dir.join("key-source")).unwrap(),
        encode_key_source_v2(OTHER, Some(&vault.config.source)).unwrap()
    );
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
}
