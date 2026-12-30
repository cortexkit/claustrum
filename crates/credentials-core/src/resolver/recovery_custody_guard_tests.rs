use super::*;
use crate::recovery::recover::guard_tests::fixture::{self, master, FileState, Vault};
use std::{cell::Cell, fs, rc::Rc};

const SOURCE: KeySource = KeySource::SecretService;

#[derive(Default)]
struct Slots {
    current: Cell<Option<[u8; 32]>>,
    writes: Cell<usize>,
    forget_write: bool,
    stale_empty_read: bool,
}

impl MasterKeyStore for Rc<Slots> {
    fn load_slot(&self, _: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        if slot == KeySlot::Next || (self.stale_empty_read && self.writes.get() == 0) {
            return Ok(None);
        }
        Ok(self.current.get().map(MasterKey::from_bytes))
    }

    fn store_slot(&self, _: &Path, slot: KeySlot, key: &MasterKey) -> Result<(), MasterKeyError> {
        assert_eq!(slot, KeySlot::Current);
        self.writes.set(self.writes.get() + 1);
        if !self.forget_write {
            self.current.set(Some(*key.as_bytes()));
        }
        Ok(())
    }

    fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
        panic!("recovery must not clear a custody slot")
    }
}

thread_local! {
    static STORE: Cell<Option<Rc<Slots>>> = const { Cell::new(None) };
}

// Keep the real custody checks around every slot operation, but never call Secret Service.
pub(in crate::resolver) fn stand_in(source: &KeySource) -> Option<Box<dyn MasterKeyStore>> {
    let slots = STORE.take()?;
    STORE.set(Some(Rc::clone(&slots)));
    assert_eq!(source, &SOURCE);
    Some(Box::new(slots))
}

fn with_slots<T>(slots: &Rc<Slots>, body: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            drop(STORE.take());
        }
    }
    assert!(STORE.replace(Some(Rc::clone(slots))).is_none());
    let _reset = Reset;
    body()
}

#[test]
fn scoped_recovery_does_not_reinstall_a_vanished_current() {
    let vault = Vault::new("recovery-vanished-current");
    let slots = Rc::new(Slots::default());
    let key = master();
    slots.current.set(Some(*key.as_bytes()));
    with_slots(&slots, || {
        let plan = select_scoped_recovery_from(&vault.custody(), &key, vec![SOURCE]).unwrap();
        assert!(plan.current_matches);
        slots.current.set(None);
        let before = vault.snapshot();

        assert_eq!(
            plan.install_current(&key),
            Err(RecoveryCustodyError::Unavailable),
            "a vanished Current must not be reinstalled"
        );
        assert_eq!(slots.writes.get(), 0);
        assert!(slots.current.get().is_none());
        assert!(vault.snapshot() == before);
    });
}

#[test]
fn scoped_recovery_refuses_a_successful_install_without_the_recovered_key() {
    let vault = Vault::new("recovery-forgotten-install");
    let key = master();
    for (held, refusal) in [
        (None, RecoveryCustodyError::Unavailable),
        (Some([0x46; 32]), RecoveryCustodyError::Occupied),
    ] {
        // The backend first answers from an empty view of the slot. Its write reports
        // success without updating the actual slot, which it exposes on read-back.
        let slots = Rc::new(Slots {
            current: Cell::new(held),
            forget_write: true,
            stale_empty_read: true,
            ..Slots::default()
        });
        with_slots(&slots, || {
            let plan = select_scoped_recovery_from(&vault.custody(), &key, vec![SOURCE]).unwrap();
            assert!(!plan.current_matches);
            let before = vault.snapshot();

            assert_eq!(
                plan.install_current(&key),
                Err(refusal),
                "a successful write is not proof that Current holds the recovered key"
            );
            assert_eq!(slots.writes.get(), 1);
            assert!(slots.current.get() == held);
            assert!(vault.snapshot() == before);
        });
    }
}

struct ChangeAfterNext {
    backend: Box<dyn MasterKeyStore>,
    change: Box<dyn Fn()>,
}

impl MasterKeyStore for ChangeAfterNext {
    fn load_slot(&self, dir: &Path, slot: KeySlot) -> Result<Option<MasterKey>, MasterKeyError> {
        let result = self.backend.load_slot(dir, slot);
        if slot == KeySlot::Next {
            (self.change)();
        }
        result
    }

    fn store_slot(&self, _: &Path, _: KeySlot, _: &MasterKey) -> Result<(), MasterKeyError> {
        panic!("checking the vault's slots must not write them")
    }

    fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
        panic!("checking the vault's slots must not clear them")
    }
}

#[test]
fn scoped_recovery_rechecks_records_after_choosing_custody() {
    let vault = Rc::new(Vault::new("recovery-changed-during-choice"));
    let custody = vault.custody();
    let slots = Rc::new(Slots::default());
    let after_external_change = Rc::new(Cell::new(None));

    with_slots(&slots, || {
        let result = select(
            &custody,
            &master(),
            vec![SOURCE],
            None,
            &|source| {
                let vault = Rc::clone(&vault);
                let after_external_change = Rc::clone(&after_external_change);
                Box::new(ChangeAfterNext {
                    backend: custody.named_backend(source),
                    change: Box::new(move || {
                        // Another writer publishes a source after the last guarded slot read,
                        // but before selection returns its plan to the caller.
                        vault.write_source(Some(&SOURCE));
                        after_external_change.set(Some(vault.snapshot()));
                    }),
                })
            },
            |_| panic!("the only candidate does not need a trial"),
        );

        assert_eq!(result.err(), Some(RecoveryCustodyError::CustodyChanged));
        assert_eq!(slots.writes.get(), 0);
        assert!(slots.current.get().is_none());
        assert!(vault.snapshot() == after_external_change.take().unwrap());
    });
}

#[test]
fn legacy_recovery_refuses_to_install_after_a_key_name_appears() {
    let vault = Vault::new("recovery-legacy-binding");
    let name = vault.dir.with_file_name("vault-key-name");
    let saved_name = vault.home.join("saved-key-name");
    fs::rename(&name, &saved_name).unwrap();
    fs::remove_file(vault.dir.join("key-source")).unwrap();
    let key_path = vault.home.join("operator-key");
    let records = Custody::read(&vault.dir, &vault.home);
    assert!(records.scope().is_none());

    let verified = crate::recovery::recover::RecoveryPreflight::open(&vault.descriptor())
        .unwrap()
        .authenticate(fixture::words())
        .unwrap();
    let mut plan =
        preflight_recovery_custody(&vault.dir, Some(&key_path), verified.key_id()).unwrap();
    assert!(!plan.current_matches);
    plan.bind_legacy_custody(records).unwrap();
    fs::rename(saved_name, name).unwrap();
    assert!(vault.custody().scope().is_some());
    let before = vault.snapshot();
    let operator_slots = [&key_path, &vault.home.join("operator-key.next")];
    let key_before = operator_slots.map(|path| FileState::read(path));

    assert_eq!(
        plan.install_current(&master()),
        Err(RecoveryCustodyError::CustodyChanged)
    );
    assert!(operator_slots.map(|path| FileState::read(path)) == key_before);
    assert!(vault.snapshot() == before);
}
