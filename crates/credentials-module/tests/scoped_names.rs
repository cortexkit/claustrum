#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{keychain_service_for, MODULE_ID, STORAGE_NAMESPACE},
    resolver::{encode_key_source_v2, KeyScope, KeySource},
    store::EncryptedStore,
    test_support::TestTempDir,
    MasterKey,
};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
};

const SCOPE: KeyScope = KeyScope::from_bytes([0x42; 16]);
const KEY: u8 = 0x37;

struct Fixture {
    _root: TestTempDir,
    home: PathBuf,
    vault: PathBuf,
    keys: PathBuf,
    systemd: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("scoped-names-{label}-{}", std::process::id()));
        let home = root.canonicalize().unwrap();
        let vault = home.join("share/cortexkit/claustrum");
        let keys = vault.with_file_name("claustrum-key");
        fs::create_dir_all(&vault).unwrap();
        fs::create_dir(&keys).unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: vault.join("store.db").to_str().unwrap().into(),
            },
        };
        let key = MasterKey::from_bytes([KEY; 32]);
        let sqlite = open_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        drop(EncryptedStore::open(sqlite, key).unwrap());
        let systemd = home.join("systemd-creds");
        symlink(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../credentials-core/tests/fixtures/systemd-creds-stand-in.sh"
            ),
            &systemd,
        )
        .unwrap();
        Self {
            _root: root,
            home,
            vault,
            keys,
            systemd,
        }
    }

    fn source(&self, source: Option<&KeySource>) {
        fs::write(
            self.vault.join("key-source"),
            encode_key_source_v2(SCOPE, source).unwrap(),
        )
        .unwrap();
    }

    fn command(&self, binary: &str) -> Command {
        let mut command = dev_command(ckdev_binary(binary));
        isolated_cli::isolate_in(&mut command, &self.home);
        command.env("CK_TEST_SYSTEMD_CREDS", &self.systemd);
        command
    }

    fn cli(&self, args: &[&str]) -> Output {
        self.command(env!("CARGO_BIN_EXE_ck-auth"))
            .args(args)
            .arg("--data-dir")
            .arg(&self.vault)
            .output()
            .unwrap()
    }

    fn copied(&self) -> Output {
        self.command(env!("CARGO_BIN_EXE_ck-claustrum"))
            .args(["copied", "--check", "--json"])
            .output()
            .unwrap()
    }

    fn credential(&self, slot: &str, scope: Option<KeyScope>, byte: u8) -> PathBuf {
        let (service, file) = match scope {
            Some(scope) => (
                format!("{}-{scope}", self.service()),
                format!("{slot}-{scope}.cred"),
            ),
            None => (self.service(), format!("{slot}.cred")),
        };
        // The systemd stand-in decodes the credential and checks its name before it
        // yields the synthetic key, just as a real lookup would check its binding.
        let name = format!("{service}.{slot}");
        let bytes = STANDARD.encode(format!(
            "{name}\n{name}\n{}\n",
            format!("{byte:02x}").repeat(32)
        ));
        let path = self.keys.join(file);
        fs::write(&path, bytes).unwrap();
        cortexkit_lease::protect_file(&path).unwrap();
        path
    }

    fn service(&self) -> String {
        keychain_service_for(&self.vault).unwrap().replace(':', "-")
    }
}

fn snapshot(path: &Path) -> (Vec<u8>, u32, std::time::SystemTime) {
    let metadata = fs::metadata(path).unwrap();
    (
        fs::read(path).unwrap(),
        metadata.permissions().mode(),
        metadata.modified().unwrap(),
    )
}

#[test]
fn copied_check_uses_only_the_selected_scope_and_refuses_pending_or_invalid_records() {
    let f = Fixture::new("copied");
    let source = KeySource::SystemCredential;
    let legacy = f.credential("master-key", None, KEY);
    let old = snapshot(&legacy);
    f.source(None);
    for pending in [true, false] {
        if !pending {
            fs::write(f.vault.join("key-source"), b"version:3\n").unwrap();
        }
        let output = f.copied();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!f.home.join("arguments").exists());
    }

    f.source(Some(&source));
    let missing = f.copied();
    assert!(missing.status.success());
    assert!(
        !serde_json::from_slice::<serde_json::Value>(&missing.stdout).unwrap()["opens"]
            .as_bool()
            .unwrap()
    );
    assert!(
        !f.home.join("arguments").exists(),
        "a missing scoped file must not cause a native call"
    );

    f.credential("master-key", Some(SCOPE), KEY);
    let output = f.copied();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"{\"opens\":true}\n");
    let args = fs::read_to_string(f.home.join("arguments")).unwrap();
    assert!(args.contains(&format!("--name={}-{SCOPE}.master-key\n", f.service())));
    assert!(snapshot(&legacy) == old, "legacy credential file changed");
}

#[test]
fn offline_rotation_uses_scoped_slots_and_preserves_every_legacy_file() {
    let f = Fixture::new("rotation");
    let current = f.credential("master-key", None, KEY);
    let next = f.credential("master-key-next", None, 0x11);
    let legacy_password = f.keys.join("sealed-key.json");
    let legacy_replaced_password = f.keys.join("sealed-key.replaced.json");
    for path in [&legacy_password, &legacy_replaced_password] {
        fs::write(path, b"legacy sealed file must not be used").unwrap();
    }
    let before = [&current, &next, &legacy_password, &legacy_replaced_password]
        .map(|path| (path, snapshot(path)));
    let source = KeySource::SystemCredential;
    f.source(Some(&source));
    let scoped_current = f.credential("master-key", Some(SCOPE), KEY);
    let scoped_next = f.keys.join(format!("master-key-next-{SCOPE}.cred"));
    let old_scoped_current = snapshot(&scoped_current);
    let record = snapshot(&f.vault.join("key-source"));

    let status = f.cli(&["key", "status"]);
    assert!(
        status.status.success()
            && String::from_utf8_lossy(&status.stdout).contains("It is open now.")
    );
    let rotated = f.cli(&["rotate-master-key"]);
    assert!(
        rotated.status.success(),
        "{}",
        String::from_utf8_lossy(&rotated.stderr)
    );
    assert!(f.cli(&["verify-audit"]).status.success());
    assert!(
        snapshot(&scoped_current).0 != old_scoped_current.0,
        "rotation must replace Current"
    );
    assert!(!scoped_next.exists());
    assert_eq!(snapshot(&f.vault.join("key-source")), record);

    let args = fs::read_to_string(f.home.join("arguments")).unwrap();
    let names: Vec<_> = args
        .lines()
        .filter_map(|line| line.strip_prefix("--name="))
        .collect();
    assert!(names.iter().any(|name| name.ends_with(".master-key")));
    assert!(names.iter().any(|name| name.ends_with(".master-key-next")));
    assert!(names
        .iter()
        .all(|name| name.contains(&format!("-{SCOPE}."))));
    for (path, original) in before {
        assert!(snapshot(path) == original, "legacy key file changed");
    }
}
