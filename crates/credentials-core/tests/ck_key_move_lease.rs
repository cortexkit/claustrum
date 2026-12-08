#![cfg(feature = "migration-tools")]

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{recover::RecoveryPreflight, write_wrap_file, RecoveryKey},
    resolver::{self, KeySlot, KeySource, ResolverConfig},
    store::EncryptedStore,
    test_support::TestTempDir,
};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn copied_source_record() -> &'static str {
    // Use a foreign custody source so even a regression that reaches the backend
    // cannot touch the host's real credential store.
    if cfg!(windows) {
        "version:1\nkeychain\n"
    } else {
        "version:1\ncredential-manager\n"
    }
}

fn rig(name: &str) -> TestTempDir {
    let root = TestTempDir::new(format!("ck-key-move-{name}-{}", std::process::id()));
    fs::create_dir(root.join("old")).unwrap();
    fs::write(root.join("old/key-source"), copied_source_record()).unwrap();
    root
}

fn run_move(root: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ck_key_move"))
        .current_dir(root)
        .args(["old", "new"])
        .env_remove("CK_MASTER_KEY_PATH")
        .output()
        .unwrap()
}

fn assert_refusal(out: &Output, reason: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr.contains(reason), "{stderr}");
    assert!(out.stdout.is_empty(), "{out:?}");
}

#[test]
fn key_move_refuses_missing_store_without_creating_any_files() {
    let root = rig("missing-store");
    let data = root.join("new");
    fs::create_dir(&data).unwrap();
    let root_entries = fs::read_dir(&*root).unwrap().count();
    let out = run_move(&root);
    assert_refusal(&out, "no destination store.db");
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(fs::read_dir(data).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&*root).unwrap().count(), root_entries);
}

#[test]
fn key_move_refuses_during_recover_then_checks_replaced_custody() {
    let root = rig("recover");
    let root_path = root.canonicalize().unwrap();
    let data = root_path.join("new");
    let config = ResolverConfig {
        data_dir: data.clone(),
        source: KeySource::OperatorPath {
            path: root_path.join("original.key"),
        },
    };
    let master = resolver::bootstrap(&config).unwrap();
    let key_id = master.key_id();
    let recovery_key = RecoveryKey::new([23; 32]);
    let db = data.join("store.db");
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db.to_string_lossy().into_owned(),
        },
    };
    let sqlite = open_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    write_wrap_file(&data, &recovery_key, &master).unwrap();
    let store = EncryptedStore::open(sqlite, master).unwrap();
    fs::write(data.join("key-source"), copied_source_record()).unwrap();
    drop(store);

    let recovered_path = root_path.join("recovered.key");
    let preflight = RecoveryPreflight::open(&descriptor).unwrap();
    assert_refusal(
        &run_move(&root_path),
        "cannot take destination writer lease",
    );
    assert!(!recovered_path.exists());

    let verified = preflight.authenticate(recovery_key).unwrap();
    let custody =
        resolver::preflight_recovery_custody(&data, Some(&recovered_path), key_id).unwrap();
    let (store, master, _) = verified.commit().unwrap();
    custody.install_current(&master).unwrap();
    custody.replace_source_record().unwrap();

    // The new record is visible, but lease refusal must still come before the
    // custody check until recover releases the lease.
    assert_refusal(
        &run_move(&root_path),
        "cannot take destination writer lease",
    );
    drop(store);

    let record = fs::read(data.join("key-source")).unwrap();
    let store_bytes = fs::read(&db).unwrap();
    let wrap = data.join(format!("recovery/master-key.{}.wrapped", key_id.to_hex()));
    let wrap_bytes = fs::read(&wrap).unwrap();
    assert_refusal(
        &run_move(&root_path),
        "destination records another key store",
    );
    assert_eq!(fs::read(data.join("key-source")).unwrap(), record);
    assert_eq!(fs::read(db).unwrap(), store_bytes);
    assert_eq!(fs::read(wrap).unwrap(), wrap_bytes);
    let backend = custody.config.source.backend();
    let current = backend.load_slot(&data, KeySlot::Current).unwrap().unwrap();
    assert_eq!(current.key_id(), key_id);
    assert!(backend.load_slot(&data, KeySlot::Next).unwrap().is_none());
}
