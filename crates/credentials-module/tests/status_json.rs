#![forbid(unsafe_code)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{RecoveryChange, RecoveryChangeActor, RecoveryKey},
    store::EncryptedStore,
    test_support::TestTempDir,
    MasterKey,
};
use serde_json::{json, Value};
use std::{fs, path::PathBuf, process::Output};

struct Vault {
    store: EncryptedStore,
    dir: TestTempDir,
    wrap: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let dir = TestTempDir::new(format!("status-json-{label}-{}", std::process::id()));
        let master = MasterKey::from_bytes([0x19; 32]);
        let wrap = dir
            .join("recovery")
            .join(format!("master-key.{}.wrapped", master.key_id().to_hex()));
        let sqlite = open_sqlite(&StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_str().unwrap().into(),
            },
        })
        .unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = EncryptedStore::open(sqlite, master).unwrap();
        Self { store, dir, wrap }
    }

    fn keep_recovery_key(&self) {
        let key = RecoveryKey::new([0x31; 32]);
        self.store
            .stage_recovery_key(RecoveryChange::Created, &key)
            .unwrap();
        self.store.publish_recovery_wrap(&self.dir, &key).unwrap();
        self.store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }

    fn status(&self, args: &[&str]) -> Output {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .arg("--data-dir")
            .arg(&*self.dir)
            .arg("status")
            .args(args)
            .output()
            .unwrap()
    }

    fn json_status_stdout(&self) -> String {
        let output = self.status(&["--json"]);
        assert!(
            output.status.success(),
            "status --json failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn json_status(&self) -> Value {
        serde_json::from_str(&self.json_status_stdout()).expect("one JSON value on stdout")
    }
}

#[test]
fn status_json_reports_the_recovery_key_state_for_setup() {
    // The writer holds the lease and the subprocess has no master key source.
    let vault = Vault::new("state");
    let stdout = vault.json_status_stdout();
    let fresh: Value = serde_json::from_str(&stdout).expect("one JSON value on stdout");
    assert_eq!(
        fresh,
        json!({
            "status": "ok",
            "serving": 0,
            "total": 0,
            "safety": {"media_keys_for_new_keys": "automatic", "terminal_widening": "allowed"},
            "recovery_key_id": null,
            "recovery_change_pending": false,
            "recovery_wrap": null,
        })
    );
    // A parsed JSON object does not preserve the order of its members.
    let mut remaining = stdout.as_str();
    for member in [
        "status",
        "serving",
        "total",
        "safety",
        "media_keys_for_new_keys",
        "terminal_widening",
        "recovery_key_id",
        "recovery_change_pending",
        "recovery_wrap",
    ] {
        (_, remaining) = remaining
            .split_once(&format!("\"{member}\""))
            .unwrap_or_else(|| panic!("missing or out-of-order member {member}: {stdout}"));
    }

    vault.keep_recovery_key();
    let human = vault.status(&[]);
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    let id = human
        .lines()
        .find_map(|line| line.strip_prefix("recovery key id "))
        .expect("human recovery key id line");
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    let kept = vault.json_status();
    assert_eq!(kept["recovery_key_id"], id);
    assert_eq!(kept["recovery_change_pending"], false);
    assert_eq!(kept["recovery_wrap"], "ok");

    let pending = RecoveryKey::new([0x32; 32]);
    vault
        .store
        .stage_recovery_key(RecoveryChange::Replaced, &pending)
        .unwrap();
    let changing = vault.json_status();
    assert_eq!(changing["recovery_key_id"], id);
    assert_eq!(changing["recovery_change_pending"], true);
    assert_eq!(changing["recovery_wrap"], "ok");

    fs::remove_file(&vault.wrap).unwrap();
    assert_eq!(vault.json_status()["recovery_wrap"], "missing");
    // A directory at the wrap path makes the read fail regardless of user permissions.
    fs::create_dir(&vault.wrap).unwrap();
    assert_eq!(vault.json_status()["recovery_wrap"], "unreadable");
}

#[test]
fn status_json_refuses_an_unreadable_recovery_state_without_stdout() {
    let vault = Vault::new("read-error");
    vault.keep_recovery_key();
    let conn = rusqlite::Connection::open(vault.dir.join("store.db")).unwrap();
    assert_eq!(
        conn.execute(
            "UPDATE audit_log SET payload_hash = 'invalid' WHERE op = 'recovery_key_created'",
            [],
        )
        .unwrap(),
        1
    );

    let human = vault.status(&[]);
    let json = vault.status(&["--json"]);
    assert_eq!(human.status.code(), Some(18));
    assert!(String::from_utf8_lossy(&human.stderr).contains("recovery_store_unreadable"));
    assert_eq!(json.status.code(), human.status.code());
    assert_eq!(json.stderr, human.stderr);
    assert!(json.stdout.is_empty());
}
