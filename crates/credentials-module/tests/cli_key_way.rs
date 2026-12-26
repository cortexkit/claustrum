//! How `ck auth bootstrap` finds the way to keep a new vault's key on Linux, and what
//! `--check` and `key status` say about it. Runs the whole program with a stand-in for
//! systemd's `systemd-creds` and without a keyring.
#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

#[path = "support/isolated_cli.rs"]
#[allow(dead_code)] // Every command here has a home of its own instead of the shared one.
mod isolated_cli;

use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::test_support::TestTempDir;
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::Output,
};

const STAND_IN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../credentials-core/tests/fixtures/systemd-creds-stand-in.sh"
);

struct Computer {
    root: TestTempDir,
}

impl Computer {
    /// With a systemd that behaves as `mode` says. See the stand-in for the modes.
    fn new(tag: &str, mode: &str) -> Self {
        let root = TestTempDir::new(format!("key-way-{tag}"));
        fs::create_dir(root.join("systemd")).unwrap();
        symlink(STAND_IN, root.join("systemd/systemd-creds")).unwrap();
        fs::create_dir(root.join("home")).unwrap();
        let computer = Self { root };
        computer.mode(mode);
        computer
    }

    fn mode(&self, mode: &str) {
        fs::write(self.root.join("systemd/mode"), format!("{mode}\n")).unwrap();
    }

    /// Without `--data-dir`, as a person runs it.
    fn ck(&self, args: &[&str]) -> Output {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate_in(&mut command, &self.root.join("home"));
        command
            .env(
                isolated_cli::SYSTEMD_CREDS,
                self.root.join("systemd/systemd-creds"),
            )
            .args(args)
            .output()
            .unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let output = self.ck(args);
        assert!(output.status.success(), "{}", stderr(&output));
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn data_home(&self) -> PathBuf {
        self.root.join("home/share")
    }

    fn vault(&self) -> PathBuf {
        self.data_home().join("cortexkit/claustrum")
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

const CHECK: &[&str] = &["bootstrap", "--check", "--json"];

#[test]
fn a_newer_linux_without_a_keyring_encrypts_the_key_by_itself() {
    let computer = Computer::new("newer", "ok");
    let found = json!({
        "key_source": "system-credential",
        "existing": false,
        "why": "No keyring is open.",
    });
    assert_eq!(computer.json(CHECK), found);
    assert!(!computer.data_home().exists(), "a check leaves nothing");
    let status = computer.json(&["key", "status", "--json"]);
    assert_eq!(
        status,
        json!({"key_source": null, "open": false, "never_used": false})
    );
    assert!(!computer.data_home().exists());

    let output = computer.ck(&["bootstrap"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(said.starts_with("provisioned a new master key"), "{said}");
    assert!(
        said.contains("firmware or of Secure Boot can end it"),
        "{said}"
    );
    assert!(said.ends_with("ck auth recovery-key create\n"), "{said}");
    let cortexkit = computer.data_home().join("cortexkit");
    assert_eq!(names(&cortexkit), ["claustrum", "claustrum-key"]);
    let key_files = ["master-key.cred", "master-key.cred.folder"];
    assert_eq!(names(&cortexkit.join("claustrum-key")), key_files);
    // In the open: a person whose folder moved needs to know where the key still opens.
    let made_for = fs::read_to_string(cortexkit.join("claustrum-key/master-key.cred.folder"));
    let vault = computer.vault().canonicalize().unwrap();
    assert_eq!(made_for.unwrap(), format!("{}\n", vault.display()));
    let mode = fs::metadata(cortexkit.join("claustrum-key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    assert_eq!(
        fs::read_to_string(computer.vault().join("key-source")).unwrap(),
        "version:1\nsystem-credential\n"
    );
    assert_eq!(
        computer.json(CHECK),
        json!({"key_source": "system-credential", "existing": true})
    );
    assert_eq!(
        computer.json(&["key", "status", "--json"]),
        json!({"key_source": "system-credential", "open": true, "never_used": true, "has_recovery_key": false})
    );

    // A second run keeps the key and its way, also when the system doesn't answer.
    let again = computer.ck(&["bootstrap"]);
    assert!(String::from_utf8_lossy(&again.stdout).starts_with("already provisioned"));
    computer.mode("refuse");
    assert_eq!(computer.json(CHECK)["existing"], true);
    assert_eq!(
        computer.json(&["key", "status", "--json"]),
        json!({"key_source": "system-credential", "open": false, "never_used": true, "has_recovery_key": false})
    );
    let status = computer.ck(&["key", "status"]);
    assert!(status.status.success());
    let status = String::from_utf8_lossy(&status.stdout).into_owned();
    assert!(status.contains("the system encrypted for this computer"));
    assert!(status.contains("It can't be read now"), "{status}");
}

#[test]
fn a_computer_that_needs_a_password_gets_one_sentence_and_no_files() {
    let old = "No keyring is open, and this Linux has no systemd credentials for accounts.";
    let broken =
        "No keyring is open, and the system could not encrypt a test key for this account.";
    for (mode, why) in [("older", old), ("refuse", broken), ("garbage", broken)] {
        let computer = Computer::new(mode, mode);
        assert_eq!(
            computer.json(CHECK),
            json!({"key_source": "password", "existing": false, "why": why})
        );
        let output = computer.ck(&["bootstrap"]);
        assert_eq!(output.status.code(), Some(50));
        assert!(output.stdout.is_empty());
        let message = stderr(&output);
        assert_eq!(message.lines().count(), 1, "{message}");
        assert!(message.contains("needs a password"), "{message}");
        assert!(!message.contains("--key-path"), "{message}");
        assert!(!computer.data_home().exists(), "nothing may be written");
    }
}

#[test]
fn a_named_key_file_is_still_used_as_it_is() {
    let computer = Computer::new("file", "ok");
    let file = computer.root.join("operator.key");
    let file = file.to_str().unwrap();
    let check = [CHECK, &["--key-path", file]].concat();
    assert_eq!(
        computer.json(&check),
        json!({"key_source": "file", "existing": false})
    );
    assert!(!Path::new(file).exists());
    let output = computer.ck(&["bootstrap", "--key-path", file]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout).lines().count(), 1);
    assert_eq!(
        computer.json(CHECK),
        json!({"key_source": "file", "existing": true})
    );
    assert_eq!(names(&computer.vault().with_file_name("")), ["claustrum"]);
}

#[test]
fn the_vault_works_with_a_key_that_the_system_encrypted() {
    let computer = Computer::new("works", "ok");
    assert!(computer.ck(&["bootstrap"]).status.success());
    let secret = computer.root.join("secret");
    fs::write(&secret, "a secret").unwrap();
    let secret = secret.to_str().unwrap();
    let put = computer.ck(&["put", "--id", "operator:one", "--payload-file", secret]);
    assert!(put.status.success(), "{}", stderr(&put));
    let rotated = computer.ck(&["rotate-master-key"]);
    assert!(rotated.status.success(), "{}", stderr(&rotated));
    let verified = computer.ck(&["verify-audit"]);
    assert!(verified.status.success(), "{}", stderr(&verified));
    let list = computer.ck(&["list"]);
    assert!(String::from_utf8_lossy(&list.stdout).contains("operator:one"));
    assert_eq!(
        names(&computer.data_home().join("cortexkit/claustrum-key")),
        ["master-key.cred", "master-key.cred.folder"]
    );
}

#[test]
fn json_belongs_to_check_and_the_help_names_every_way() {
    let computer = Computer::new("help", "ok");
    let output = computer.ck(&["bootstrap", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("--json requires --check"));
    for (args, expected) in [
        (&["help", "bootstrap"][..], "systemd 256 or newer"),
        (&["help", "key"], "status"),
        (&["help", "key", "status"], "system-credential"),
    ] {
        let help = String::from_utf8(computer.ck(args).stdout).unwrap();
        assert!(help.contains(expected), "{help}");
        assert!(
            help.lines().all(|line| line.chars().count() <= 80),
            "{help}"
        );
    }
}
