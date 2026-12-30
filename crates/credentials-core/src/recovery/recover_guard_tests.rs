use super::*;
use crate as vault_core;
use std::fs;

#[path = "../../tests/support/scoped_recovery_guard_vault.rs"]
pub(crate) mod fixture;
use fixture::Vault;

#[test]
fn scoped_recovery_rechecks_that_the_store_is_keyed_under_the_lease() {
    let vault = Vault::new("recovery-store-became-unkeyed");
    let records = vault.custody();
    RecoveryPreflight::check_scoped_store(&records).unwrap();

    // Replace the checked database with a valid, empty SQLite file before taking the lease.
    let replacement = vault.dir.join("empty.db");
    Connection::open(&replacement)
        .unwrap()
        .execute_batch("VACUUM")
        .unwrap();
    fs::rename(replacement, vault.dir.join("store.db")).unwrap();
    let before = vault.snapshot();

    assert_eq!(
        RecoveryPreflight::open_scoped(&vault.descriptor()).err(),
        Some(PreflightError::StoreNeverKeyed)
    );
    assert!(vault.snapshot() == before);
}

#[cfg(target_os = "linux")]
#[test]
fn scoped_recovery_refuses_custody_checked_for_another_folder() {
    let vault = Vault::new("recovery-folder-with-lease");
    let other = Vault::new("recovery-folder-without-lease");
    let records = vault.custody();
    let other_records = other.custody();
    assert_eq!(records.scope(), other_records.scope());
    assert!(records.source_object() == other_records.source_object());
    assert_eq!(records.key_name(), other_records.key_name());

    let verified = RecoveryPreflight::open_scoped(&vault.descriptor())
        .unwrap()
        .authenticate(fixture::words())
        .unwrap();
    let before = vault.snapshot();
    let other_before = other.snapshot();

    assert_eq!(
        verified
            .scoped_password_custody_for_test(&other_records)
            .err(),
        Some(RecoveryCustodyError::CustodyChanged)
    );
    assert!(vault.snapshot() == before);
    assert!(other.snapshot() == other_before);
}

#[cfg(target_os = "linux")]
#[test]
fn scoped_recovery_refuses_stale_records_before_planning_a_write() {
    let vault = Vault::new("recovery-same-folder-changed");
    let records = vault.custody();
    let verified = RecoveryPreflight::open_scoped(&vault.descriptor())
        .unwrap()
        .authenticate(fixture::words())
        .unwrap();
    vault.write_source(Some(&crate::resolver::KeySource::Password));
    let before = vault.snapshot();

    assert_eq!(
        verified.scoped_password_custody_for_test(&records).err(),
        Some(RecoveryCustodyError::CustodyChanged)
    );
    assert!(vault.snapshot() == before);
}
