#![cfg(target_os = "linux")]

#[path = "support/isolated_cli.rs"]
#[allow(dead_code)]
mod isolated_cli;

use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{keychain_service_for, MODULE_ID, STORAGE_NAMESPACE},
    resolver::{encode_key_source_v2, KeyNameRecord, KeyScope, KeySource},
    store::EncryptedStore,
    test_support::TestTempDir,
    MasterKey,
};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::SystemTime,
};

const SCOPE: KeyScope = KeyScope::from_bytes([0x61; 16]);
const ID: &str = "0123456789abcdef0123456789abcdef";
const CHECK: &[&str] = &["bootstrap", "--check", "--json"];
const PASSWORD_ARGS: &[&str] = &["bootstrap", "--password-stdin"];
const PASSWORD: &[u8] = b"synthetic setup password\n";
const STAND_IN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../credentials-core/tests/fixtures/systemd-creds-stand-in.sh"
);

#[test]
fn scoped_setup_refuses_an_operator_flag_or_environment_path_independently() {
    let setup = Setup::new("operator-override", true);
    let operator = setup.home.join("operator-file");
    fs::write(&operator, b"not a key").unwrap();
    let marker = setup.vault.join("key-source");
    let original = fs::read(&marker).unwrap();
    let mut with_flag = setup.command(CHECK);
    with_flag.arg("--key-path").arg(&operator);
    let mut with_env = setup.command(CHECK);
    with_env.env("CK_MASTER_KEY_PATH", &operator);
    for output in [with_flag.output().unwrap(), with_env.output().unwrap()] {
        assert_eq!(output.status.code(), Some(4));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("operator key file"));
    }
    assert_eq!(fs::read(&operator).unwrap(), b"not a key");
    assert_eq!(fs::read(&marker).unwrap(), original);
    assert!(!setup.home.join("arguments").exists());
}

struct Setup {
    _root: TestTempDir,
    home: PathBuf,
    vault: PathBuf,
    keys: PathBuf,
    memory: PathBuf,
    systemd: PathBuf,
}

impl Setup {
    fn new(label: &str, pending: bool) -> Self {
        let root = TestTempDir::new(format!("scoped-setup-{label}-{}", std::process::id()));
        let home = root.canonicalize().unwrap();
        let parent = home.join("share/cortexkit");
        let vault = parent.join("claustrum");
        let keys = parent.join("claustrum-key");
        let memory = home.join("memory");
        let systemd = home.join("systemd-creds");
        fs::create_dir_all(&vault).unwrap();
        fs::create_dir(&keys).unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(&memory).unwrap();
        symlink(STAND_IN, &systemd).unwrap();
        let record = parent.join("vault-key-name");
        fs::write(
            &record,
            KeyNameRecord {
                scope: SCOPE,
                machine_id: ID.parse().unwrap(),
            }
            .encode(),
        )
        .unwrap();
        cortexkit_lease::protect_file(&record).unwrap();
        fs::write(parent.join("machine-id"), format!("{ID}\n")).unwrap();
        let setup = Self {
            _root: root,
            home,
            vault,
            keys,
            memory,
            systemd,
        };
        if pending {
            setup.record(None);
        }
        setup
    }

    fn record(&self, source: Option<&KeySource>) {
        fs::write(
            self.vault.join("key-source"),
            encode_key_source_v2(SCOPE, source).unwrap(),
        )
        .unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate_in(&mut command, &self.home);
        command
            .env(isolated_cli::SYSTEMD_CREDS, &self.systemd)
            .env("CK_TEST_KEY_MEMORY", &self.memory)
            .args(args);
        command
    }

    fn cli(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn input(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    fn check(&self, source: &str, existing: bool) {
        let output = self.cli(CHECK);
        self.success(&output);
        let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(answer["key_source"], source);
        assert_eq!(answer["existing"], existing);
    }

    fn success(&self, output: &Output) {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn credential_path(&self, slot: &str) -> PathBuf {
        self.keys.join(format!("{slot}-{SCOPE}.cred"))
    }

    fn credential(&self, slot: &str, byte: u8) -> PathBuf {
        let service = keychain_service_for(&self.vault).unwrap().replace(':', "-");
        let name = format!("{service}-{SCOPE}.{slot}");
        let file = self.credential_path(slot);
        fs::write(
            &file,
            STANDARD.encode(format!(
                "{name}\n{name}\n{}\n",
                format!("{byte:02x}").repeat(32)
            )),
        )
        .unwrap();
        cortexkit_lease::protect_file(&file).unwrap();
        file
    }

    fn assert_record(&self, source: &KeySource) {
        assert_eq!(
            fs::read(self.vault.join("key-source")).unwrap(),
            encode_key_source_v2(SCOPE, Some(source)).unwrap()
        );
    }
}

fn snapshot(path: &Path) -> (Vec<u8>, u32, SystemTime) {
    let m = fs::metadata(path).unwrap();
    (
        fs::read(path).unwrap(),
        m.permissions().mode(),
        m.modified().unwrap(),
    )
}

#[test]
fn check_and_setup_find_the_current_at_the_old_service_after_folder_loss() {
    let f = Setup::new("missing-folder", false);
    let legacy = f.keys.join("master-key.cred");
    fs::write(&legacy, b"legacy credential must not be used").unwrap();
    let current = f.credential("master-key", 4);
    let next = f.credential("master-key-next", 5);
    let before = [&legacy, &current, &next].map(|p| snapshot(p));
    fs::remove_dir(&f.vault).unwrap();

    f.check("system-credential", true);
    assert!(!f.vault.exists());
    let output = f.cli(&["bootstrap"]);
    f.success(&output);
    assert!(String::from_utf8_lossy(&output.stdout)
        .contains("kept the existing key in system-credential"));
    f.assert_record(&KeySource::SystemCredential);
    assert_eq!([&legacy, &current, &next].map(|p| snapshot(p)), before);
    assert!(!f.vault.join("store.db").exists());
}

#[test]
fn pending_preflight_is_read_only_and_first_key_comes_after_publication() {
    let f = Setup::new("publish-first", true);
    let path = f.vault.join("key-source");
    let pending = snapshot(&path);
    let legacy = f.keys.join("master-key.cred");
    fs::write(&legacy, b"legacy credential").unwrap();
    let old = snapshot(&legacy);
    f.check("system-credential", false);
    assert_eq!(snapshot(&path), pending);
    assert!(!f.credential_path("master-key").exists());

    // At the actual scoped encrypt call, not the trial, an external process
    // must already see the selected record and no database or scoped slot.
    let service = keychain_service_for(&f.vault).unwrap().replace(':', "-");
    let stand_in = f.home.join("stand-in");
    symlink(STAND_IN, &stand_in).unwrap();
    fs::remove_file(&f.systemd).unwrap();
    fs::write(&f.systemd, format!(
        "#!/bin/sh\nif [ \"$1\" = encrypt ] && [ \"$3\" = '--name={service}-{SCOPE}.master-key' ]; then\n\
         [ \"$(cat '{record}')\" = 'version:2\nscope:{SCOPE}\nsystem-credential' ] || exit 81\n\
         [ ! -e '{db}' ] && [ ! -e '{key}' ] || exit 82\n\
         touch '{observed}'\nfi\nexec '{stand_in}' \"$@\"\n",
        record = path.display(), db = f.vault.join("store.db").display(),
        key = f.credential_path("master-key").display(), observed = f.home.join("observed").display(), stand_in = stand_in.display(),
    )).unwrap();
    fs::set_permissions(&f.systemd, fs::Permissions::from_mode(0o700)).unwrap();
    f.success(&f.cli(&["bootstrap"]));
    assert!(f.home.join("observed").is_file());
    assert_eq!(snapshot(&legacy), old);
    f.assert_record(&KeySource::SystemCredential);
    f.check("system-credential", true);
}

#[test]
fn next_alone_and_unopenable_scoped_files_stop_without_writes() {
    for (label, pending, file, expected) in [
        ("next", true, "next", "master-key-next-"),
        (
            "credential-absent",
            false,
            "credential",
            "system-credential",
        ),
        (
            "credential-pending",
            true,
            "credential",
            "system-credential",
        ),
        ("password-absent", false, "password", "password"),
        ("password-pending", true, "password", "password"),
    ] {
        let f = Setup::new(label, pending);
        let path = match file {
            "next" => f.credential("master-key-next", 7),
            "credential" => f.credential_path("master-key"),
            _ => f.keys.join(format!("sealed-key-{SCOPE}.json")),
        };
        if file != "next" {
            fs::write(&path, b"unopenable file").unwrap();
            cortexkit_lease::protect_file(&path).unwrap();
        }
        let slot = snapshot(&path);
        let marker = f.vault.join("key-source");
        let before = pending.then(|| snapshot(&marker));
        for args in [CHECK, &["bootstrap"][..]] {
            let output = f.cli(args);
            assert!(!output.status.success());
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains(expected), "{error}");
            if file == "next" {
                assert!(
                    error.contains("move")
                        && error.contains("claustrum-key")
                        && error.contains("ck auth bootstrap"),
                    "{error}"
                );
            }
            assert_eq!(snapshot(&path), slot);
            assert_eq!(marker.exists().then(|| snapshot(&marker)), before);
        }
    }
}

#[test]
fn password_only_setup_keeps_a_locked_current_without_reading_the_supplied_password() {
    let f = Setup::new("password", true);
    fs::write(f.home.join("mode"), b"refuse\n").unwrap();
    let marker = f.vault.join("key-source");
    let pending = snapshot(&marker);
    let name = snapshot(&f.vault.with_file_name("vault-key-name"));
    f.check("password", false);
    assert_eq!(f.cli(&["bootstrap"]).status.code(), Some(50));
    assert_eq!(snapshot(&marker), pending);
    assert_eq!(snapshot(&f.vault.with_file_name("vault-key-name")), name);
    assert_eq!(fs::read_dir(&f.keys).unwrap().count(), 0);

    // Explicit password provision still works when an automatic way works too.
    fs::write(f.home.join("mode"), b"ok\n").unwrap();
    let written = f.input(PASSWORD_ARGS, PASSWORD);
    f.success(&written);
    f.assert_record(&KeySource::Password);
    assert!(!f.credential_path("master-key").exists());
    let sealed = f.keys.join(format!("sealed-key-{SCOPE}.json"));
    let sealed_before = snapshot(&sealed);
    for entry in fs::read_dir(&f.memory).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    f.record(None);
    let pending = snapshot(&marker);
    let other = f.credential("master-key", 9);
    let other_before = snapshot(&other);
    for args in [CHECK, PASSWORD_ARGS, &["bootstrap"][..]] {
        let output = f.cli(args);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success()
                && error.contains(&format!("sealed-key-{SCOPE}.json"))
                && error.contains(&format!("master-key-{SCOPE}.cred")),
            "{error}"
        );
        assert_eq!(snapshot(&marker), pending);
        assert_eq!(snapshot(&sealed), sealed_before);
        assert_eq!(snapshot(&other), other_before);
    }
    fs::remove_file(other).unwrap();
    for options in [&["bootstrap"][..], PASSWORD_ARGS] {
        f.record(None);
        f.check("password", true);
        // The password form is deliberately given no line: adopting a Current
        // must not prompt, try a password, or rewrite the file or memory.
        let adoption = f.cli(options);
        f.success(&adoption);
        let text = String::from_utf8_lossy(&adoption.stdout);
        assert!(
            text.contains("kept the existing key in password") && text.contains("ck auth unlock")
        );
        assert!(text.contains(&format!("sealed-key-{SCOPE}.json")));
        f.assert_record(&KeySource::Password);
        assert_eq!(snapshot(&sealed), sealed_before);
        assert_eq!(fs::read_dir(&f.memory).unwrap().count(), 0);
    }
    let unlocked = f.input(&["unlock", "--password-stdin"], PASSWORD);
    f.success(&unlocked);
    f.check("password", true);
    assert_eq!(snapshot(&sealed), sealed_before);
}

#[test]
fn scoped_override_refuses_before_using_the_file_and_invalid_custody_wins() {
    let f = Setup::new("override", true);
    let file = f.home.join("never-created");
    let result = f
        .command(CHECK)
        .env("CK_MASTER_KEY_PATH", &file)
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        !result.status.success()
            && error.contains("remove the conflicting --key-path / CK_MASTER_KEY_PATH override"),
        "{error}"
    );
    assert!(!error.contains("never-created"));
    assert!(!file.exists());

    let result = f
        .command(CHECK)
        .env("CK_MASTER_KEY_PATH", "")
        .output()
        .unwrap();
    f.success(&result);

    fs::write(f.vault.join("key-source"), b"version:3\n").unwrap();
    let result = f
        .command(PASSWORD_ARGS)
        .env("CK_MASTER_KEY_PATH", &file)
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        !result.status.success() && error.contains("unknown version"),
        "{error}"
    );
    assert!(!file.exists());
}

#[test]
fn a_dangling_store_link_is_not_proof_that_setup_may_write_a_key() {
    let f = Setup::new("dangling", true);
    let marker = f.vault.join("key-source");
    let pending = snapshot(&marker);
    let db = f.vault.join("store.db");
    let target = f.home.join("unavailable-store");
    symlink(&target, &db).unwrap();
    for args in [CHECK, PASSWORD_ARGS, &["bootstrap"][..]] {
        let output = f.cli(args);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("could not confirm"));
        assert_eq!(snapshot(&marker), pending);
        assert!(!f.credential_path("master-key").exists());
        assert_eq!(fs::read_link(&db).unwrap(), target);
        assert!(!target.exists());
    }
}

#[test]
fn a_retry_keeps_the_selected_way_and_never_ignores_an_explicit_password() {
    let f = Setup::new("resume", false);
    f.record(Some(&KeySource::SystemCredential));
    let marker = f.vault.join("key-source");
    let before = snapshot(&marker);
    f.check("system-credential", false);
    let output = f.cli(PASSWORD_ARGS);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success()
            && error.contains("system-credential")
            && error.contains("plain `ck auth bootstrap`")
            && error.contains("ck auth key password"),
        "{error}"
    );
    assert!(!f.credential_path("master-key").exists());

    fs::write(f.home.join("mode"), b"refuse\n").unwrap();
    for args in [CHECK, &["bootstrap"][..]] {
        let output = f.cli(args);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("system-credential"));
        assert!(!f.credential_path("master-key").exists());
    }
    fs::write(f.home.join("mode"), b"ok\n").unwrap();
    f.success(&f.cli(&["bootstrap"]));
    assert_eq!(snapshot(&marker), before);
    assert!(f.credential_path("master-key").exists());

    // The chosen backend keeps opening regardless of the state of the keyring.
    let output = f
        .command(CHECK)
        .env("DBUS_SESSION_BUS_ADDRESS", "not-a-bus-address")
        .output()
        .unwrap();
    f.success(&output);
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["existing"],
        true
    );
}

#[test]
fn pending_setup_refuses_a_keyed_store_before_inspecting_any_slots() {
    let f = Setup::new("keyed", true);
    let path = f.vault.join("store.db");
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    };
    let sqlite = open_sqlite(&descriptor).unwrap();
    let key = MasterKey::from_bytes([7; 32]);
    EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
    drop(EncryptedStore::open(sqlite, key).unwrap());
    let record = f.vault.join("key-source");
    let pending = snapshot(&record);
    let current = f.credential("master-key", 7);
    let kept = snapshot(&current);
    for args in [CHECK, PASSWORD_ARGS, &["bootstrap"][..]] {
        let output = f.cli(args);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("run `ck auth recover`"));
        assert_eq!(snapshot(&record), pending);
        assert_eq!(snapshot(&current), kept);
        assert!(
            !f.home.join("arguments").exists(),
            "setup called systemd for a scoped slot"
        );
    }
}
