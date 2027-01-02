use super::*;
use credentials_core as vault_core;
use std::cell::Cell;

#[path = "../../../credentials-core/tests/support/scoped_recovery_guard_vault.rs"]
mod fixture;
use fixture::{words, FileState, Vault};

#[test]
fn recovery_refuses_a_key_name_added_during_input_before_inspecting_slots() {
    let vault = Vault::new("recovery-changed-during-input");
    let key_name = vault.dir.with_file_name("vault-key-name");
    let saved_name = vault.home.join("saved-key-name");
    fs::rename(&key_name, &saved_name).unwrap();
    fs::remove_file(vault.dir.join("key-source")).unwrap();
    let operator_key = vault.home.join("operator-key");
    let operator_slots = [&operator_key, &vault.home.join("operator-key.next")];
    let key_before = operator_slots.map(|path| FileState::read(path));
    let records = Custody::read(&vault.dir, &vault.home);
    assert!(records.scope().is_none());
    let before = Cell::new(None);
    let inspected = Cell::new(false);

    let result = preflight_recover_at(
        &vault.dir,
        Some(&operator_key),
        records,
        Entered::Words,
        || {
            fs::rename(&saved_name, &key_name).unwrap();
            assert!(vault.custody().scope().is_some());
            before.set(Some(vault.snapshot()));
            Ok((words(), None))
        },
        |dir, path, id, _| {
            inspected.set(true);
            resolver::preflight_recovery_custody(dir, path, id)
        },
        || RecoveryRefusal::KeyStoreOccupied.into(),
    );

    assert!(matches!(
        result,
        Err(CliError::MasterKey(MasterKeyError::KeySourceInvalid(_)))
    ));
    assert!(!inspected.get(), "stale records must stop slot inspection");
    assert!(operator_slots.map(|path| FileState::read(path)) == key_before);
    assert!(vault.snapshot() == before.take().unwrap());
}

#[cfg(target_os = "linux")]
#[test]
fn recovery_does_not_report_already_recovered_after_current_disappears() {
    use credentials_core::resolver::{KeySource, VaultPassword};

    assert_ne!(
        std::env::var_os("CK_TEST_KEY_MEMORY").as_deref(),
        Some(std::ffi::OsStr::new("kernel")),
        "this test requires the password store's stand-in key memory"
    );
    let vault = Vault::new("recovery-current-lost-before-report");
    let records = vault.custody();
    let verified = RecoveryPreflight::open_scoped(&vault.descriptor())
        .unwrap()
        .authenticate(words())
        .unwrap();
    let mut setup = verified.scoped_password_custody_for_test(&records).unwrap();
    setup
        .set_new_password(
            &VaultPassword::new(&Secret::new("scoped recovery test password".into())).unwrap(),
        )
        .unwrap();
    setup.install_current(&fixture::master()).unwrap();

    let plan = verified.scoped_password_custody_for_test(&records).unwrap();
    assert_eq!(plan.config.source, KeySource::Password);
    assert!(plan.current_matches && verified.confirmed_matches && !verified.pending_exists);
    let scope = records.scope().unwrap();
    let sealed_key = vault
        .dir
        .with_file_name("claustrum-key")
        .join(format!("sealed-key-{scope}.json"));
    fs::remove_file(&sealed_key).unwrap();
    let before = vault.snapshot();
    let mut stdout = Vec::new();

    let result = complete_recover(
        verified,
        plan,
        |_, _| panic!("a scoped retry must not call install"),
        &mut stdout,
    );

    assert!(
        matches!(
            result,
            Err(CliError::Recovery {
                code: RecoveryRefusal::KeyStoreUnavailable,
                ..
            })
        ),
        "a missing Current must refuse recovery before reporting success"
    );
    assert!(stdout.is_empty());
    assert!(vault.snapshot() == before);
}
