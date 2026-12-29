#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    resolver::{encode_key_source_v2, KeyScope, KeySource},
    test_support::TestTempDir,
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::SystemTime,
};

const SCOPE: KeyScope = KeyScope::from_bytes([0x42; 16]);
const MACHINE: &str = "0123456789abcdef0123456789abcdef";
const MOVE_REFUSAL: &str = "recover into another empty folder instead";

struct Vault {
    home: TestTempDir,
    root: PathBuf,
    dir: PathBuf,
}

impl Vault {
    fn new() -> Self {
        let home = TestTempDir::new("scoped-move");
        let root = home.join("share/cortexkit");
        let dir = root.join("claustrum");
        let keys = root.join("claustrum-key");
        fs::create_dir_all(&keys).unwrap();
        for file in [
            "master-key.cred".into(),
            "master-key-next.cred".into(),
            format!("master-key-{SCOPE}.cred"),
            format!("master-key-next-{SCOPE}.cred"),
        ] {
            fs::write(keys.join(file), b"not a key").unwrap();
        }
        Self { home, root, dir }
    }

    fn matching_name(&self) {
        fs::write(self.root.join("machine-id"), format!("{MACHINE}\n")).unwrap();
        let record = self.root.join("vault-key-name");
        fs::write(
            &record,
            format!("version:1\nmachine-id:{MACHINE}\nscope:{SCOPE}\n"),
        )
        .unwrap();
        cortexkit_lease::protect_file(&record).unwrap();
    }

    fn source(&self, bytes: &[u8]) {
        fs::create_dir_all(&self.dir).unwrap();
        fs::write(self.dir.join("key-source"), bytes).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate_in(&mut command, &self.home);
        command
            .env("CK_TEST_KEY_MEMORY", self.home.join("memory"))
            .args(args);
        command
    }

    fn unchanged(&self, command: &mut Command) -> Output {
        let before = snapshot(&self.root);
        let output = command.output().unwrap();
        assert!(snapshot(&self.root) == before, "the data root changed");
        output
    }
}

#[derive(PartialEq, Eq)]
struct Entry {
    path: PathBuf,
    bytes: Option<Vec<u8>>,
    mode: u32,
    modified: SystemTime,
}

fn snapshot(path: &Path) -> Vec<Entry> {
    let metadata = fs::metadata(path).unwrap();
    let mut entries = vec![Entry {
        path: path.into(),
        bytes: metadata.is_file().then(|| fs::read(path).unwrap()),
        mode: metadata.permissions().mode(),
        modified: metadata.modified().unwrap(),
    }];
    if metadata.is_dir() {
        let mut children: Vec<_> = fs::read_dir(path)
            .unwrap()
            .map(|child| child.unwrap().path())
            .collect();
        children.sort();
        for child in children {
            entries.extend(snapshot(&child));
        }
    }
    entries
}

fn refused(output: Output, code: i32, detail: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(stderr.contains(detail), "{stderr}");
    assert!(!stderr.contains("--set-aside"), "{stderr}");
    assert!(!stderr.contains("--replace-empty"), "{stderr}");
    assert!(!stderr.contains("Move this vault aside"), "{stderr}");
}

#[test]
fn explicit_moves_refuse_from_records_alone() {
    let pending = encode_key_source_v2(SCOPE, None).unwrap();
    let selected = encode_key_source_v2(SCOPE, Some(&KeySource::SystemCredential)).unwrap();
    let wrong = encode_key_source_v2(KeyScope::from_bytes([0x43; 16]), None).unwrap();
    for (matching, folder, marker) in [
        (false, true, Some(pending.as_slice())),
        (false, true, Some(selected.as_slice())),
        (true, false, None),
        (true, true, None),
        (true, true, Some(wrong.as_slice())),
        (true, true, Some(b"version:9\n")),
    ] {
        let vault = Vault::new();
        if matching {
            vault.matching_name();
        }
        if folder {
            fs::create_dir(&vault.dir).unwrap();
        }
        if let Some(bytes) = marker {
            vault.source(bytes);
        }
        for args in [
            &["bootstrap", "--replace-empty"][..],
            &["bootstrap", "--password-stdin", "--replace-empty"],
            &["recover", "--set-aside"],
            &[
                "recover",
                "--set-aside",
                "--from-backup",
                "--account-file",
                "not-read",
            ],
        ] {
            refused(vault.unchanged(&mut vault.command(args)), 54, MOVE_REFUSAL);
        }
    }
}

#[test]
fn recovery_refusals_precede_input_and_store_checks() {
    let vault = Vault::new();
    vault.source(b"version:9\n");
    let backup = || vault.command(&["recover", "--from-backup", "--account-file", "not-read"]);
    let override_path = vault.home.join("must-not-be-opened");
    for matching in [false, true] {
        if matching {
            vault.matching_name();
        }
        refused(
            vault.unchanged(backup().env("CK_MASTER_KEY_PATH", &override_path)),
            4,
            "key-source",
        );
        refused(
            vault.unchanged(&mut vault.command(&["recover", "--words-stdin"])),
            4,
            "key-source",
        );
    }

    fs::remove_dir_all(&vault.dir).unwrap();
    refused(
        vault.unchanged(backup().env("CK_MASTER_KEY_PATH", &override_path)),
        4,
        "operator key file",
    );
    refused(vault.unchanged(&mut backup()), 32, "backup_vault_exists");
    refused(
        vault.unchanged(&mut vault.command(&["recover", "--words-stdin"])),
        18,
        "finish setup",
    );
    assert!(!vault.dir.exists());

    vault.source(&encode_key_source_v2(SCOPE, None).unwrap());
    fs::write(vault.dir.join("store.db"), b"not a database").unwrap();
    refused(vault.unchanged(&mut backup()), 32, "backup_vault_exists");
    refused(
        vault.unchanged(&mut vault.command(&["recover", "--words-stdin"])),
        18,
        "recovery_store_unreadable",
    );
}
