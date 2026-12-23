//! One-shot: copy both native master-key slots from the OLD vault scope to the NEW one.
//!
//! Runs in-process through the shipped resolver API so both scopes are derived by the same
//! `keychain_service_for` the daemon uses — a bespoke re-implementation of that hash could
//! write to a scope nothing will ever read, and it would look like success.
//!
//! The key bytes never reach a shell, a file, or a log: `MasterKey` is zeroize-backed and
//! only its fingerprint (`key_id`) is ever printed.

#![forbid(unsafe_code)]

use cortexkit_store::{acquire_store_lease, Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    resolver::{KeySlot, KeySource},
};
use std::{path::PathBuf, process::ExitCode};

/// Honour the daemon's key-source setting. An operator-path store has fixed files,
/// not data-directory-derived scopes, so moving the data directory needs no key move.
fn key_source_from_env(dir: &std::path::Path) -> KeySource {
    credentials_core::resolver::key_source(dir, None)
        .unwrap_or_else(|e| panic!("REFUSING: cannot select recorded key store: {e}"))
}

/// How the key source will be described in output, so a refusal names WHICH store was
/// consulted. "No key at the derived scope" is equally true of a keychain miss and a
/// wrong key path, and those need opposite responses.
fn key_source_label(source: &KeySource) -> String {
    match source {
        KeySource::OperatorPath { path } => format!("key file {}", path.display()),
        KeySource::Keychain => "the macOS keychain".to_string(),
        KeySource::CredentialManager => "Windows Credential Manager".to_string(),
        KeySource::SecretService => "Linux Secret Service".to_string(),
        KeySource::SystemCredential => {
            "the key file systemd encrypted beside the vault".to_string()
        }
        KeySource::Password => "the vault's password".to_string(),
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let old_dir = PathBuf::from(args.next().expect("usage: ck_key_move <OLD_DIR> <NEW_DIR>"));
    let new_dir = PathBuf::from(args.next().expect("usage: ck_key_move <OLD_DIR> <NEW_DIR>"));

    let source = key_source_from_env(&old_dir);
    if matches!(source, KeySource::OperatorPath { .. }) {
        eprintln!("REFUSING: the operator-path store has one fixed key file (plus its rotation slot), so there is nothing to move between data-directory scopes");
        return ExitCode::from(2);
    }
    let store_path = new_dir.join("store.db");
    if !store_path.is_file() {
        eprintln!(
            "REFUSING: no destination store.db at {}",
            store_path.display()
        );
        return ExitCode::from(2);
    }
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: store_path.to_string_lossy().into_owned(),
        },
    };
    // Recover can replace key-source and install a key. Hold the same lease from
    // the custody check through the slot read-backs so neither can race the move.
    let _destination_lease = match acquire_store_lease(&descriptor) {
        Ok(lease) => lease,
        Err(e) => {
            eprintln!("REFUSING: cannot take destination writer lease: {e}");
            return ExitCode::from(2);
        }
    };
    if let Some(recorded) = credentials_core::resolver::read_key_source(&new_dir)
        .unwrap_or_else(|e| panic!("REFUSING: cannot read destination custody: {e}"))
    {
        assert_eq!(
            recorded, source,
            "REFUSING: destination records another key store"
        );
    }
    println!("key store: {}", key_source_label(&source));
    let backend = source.backend();

    println!("old dir: {}", old_dir.display());
    println!("new dir: {}", new_dir.display());

    // OCCUPANCY CHECK FIRST. store_slot is replace-semantics, so a half-applied earlier
    // attempt could be sitting at the destination; overwriting it silently would destroy
    // the only evidence that something else already ran.
    for slot in [KeySlot::Current, KeySlot::Next] {
        match backend.load_slot(&new_dir, slot) {
            Ok(None) => println!("destination {slot:?}: empty (expected)"),
            Ok(Some(k)) => {
                eprintln!(
                    "REFUSING: destination {slot:?} is ALREADY OCCUPIED (key_id {})",
                    k.key_id().to_hex()
                );
                eprintln!("Something wrote here before this run. Investigate before proceeding.");
                return ExitCode::from(2);
            }
            Err(e) => {
                eprintln!("REFUSING: cannot read destination {slot:?}: {e}");
                return ExitCode::from(2);
            }
        }
    }

    // Carry BOTH slots. `Next` is normally empty, but an unpromoted `Next` is exactly what a
    // crashed two-slot rotation leaves behind. Dropping it here would move only the
    // Current slot, and the observable consequence is the reason to care: the database
    // may be sealed under the NEXT key after a crash between rewrap and promote, so a
    // move that carries only Current leaves the store's own key_id anchor naming a key
    // that no longer exists in the destination — every record undecryptable, with no
    // second copy of that key anywhere on the machine.
    let mut moved = 0usize;
    for slot in [KeySlot::Current, KeySlot::Next] {
        match backend.load_slot(&old_dir, slot) {
            Ok(Some(key)) => {
                let fp = key.key_id().to_hex();
                backend
                    .store_slot(&new_dir, slot, &key)
                    .unwrap_or_else(|e| panic!("write {slot:?} to new scope: {e}"));
                // Read back through the same path: proves the write landed at the scope the
                // daemon will resolve, not merely that store_slot returned Ok.
                let back = backend
                    .load_slot(&new_dir, slot)
                    .unwrap_or_else(|e| panic!("read back {slot:?}: {e}"))
                    .unwrap_or_else(|| panic!("{slot:?} absent after write"));
                assert_eq!(back.key_id().to_hex(), fp, "{slot:?} read-back mismatch");
                println!("moved {slot:?}: key_id {fp} (read-back verified)");
                moved += 1;
            }
            Ok(None) => println!("source {slot:?}: empty, nothing to move"),
            Err(e) => panic!("read source {slot:?}: {e}"),
        }
    }

    assert!(moved >= 1, "no key found in the OLD scope — wrong old dir?");
    println!("OK: {moved} slot(s) moved. Source scope left intact.");
    ExitCode::SUCCESS
}
