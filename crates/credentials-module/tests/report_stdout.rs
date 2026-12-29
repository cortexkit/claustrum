#![cfg(unix)]
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    record::{CredentialKind, VaultRecord},
    resolver::{self, KeySource, ResolverConfig},
    store::{other_live_handles_read_only, EncryptedStore},
    test_support::{open_ready_sqlite, TestTempDir},
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn command(home: &Path) -> Command {
    let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
    isolated_cli::isolate_in(&mut command, home)
        .env_remove(subc_protocol::SUBC_MODULE_ID_ENV)
        .current_dir(home);
    command
}

#[test]
fn report_commands_are_isolated_from_the_real_vault() {
    isolated_cli::assert_isolated(&command(&isolated_cli::scratch_home()));
}

fn with_closed_stdout(command: &mut Command) -> Output {
    let (reader, writer) = std::io::pipe().expect("create pipe for ck-auth stdout");
    drop(reader);
    command.stdout(writer).output().expect("run ck-auth")
}

fn assert_success(output: &Output, args: &[&str]) {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{args:?}: expected success with no stderr, got {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_stdout_failure(output: &Output, args: &[&str], prefix: &str) {
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
    assert!(stderr.starts_with(prefix), "{args:?}: {stderr}");
    assert_eq!(stderr.lines().count(), 1, "{args:?}: {stderr}");
}

#[test]
fn closed_stdout_help_needs_no_vault() {
    let root = TestTempDir::new("closed-help-stdout");
    let home = root.join("home");
    let cases: &[&[&str]] = &[
        &[],
        &["-h"],
        &["--help"],
        &["status", "-h"],
        &["help", "secret", "grants"],
        &["--version"],
        &["-V"],
    ];
    for &args in cases {
        let output = with_closed_stdout(command(&home).args(args));
        assert_success(&output, args);
    }
    let entries: Vec<_> = fs::read_dir(&home)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries, ["tmp"]);
    assert_eq!(fs::read_dir(home.join("tmp")).unwrap().count(), 0);
}

#[test]
fn probes_require_stdout_delivery_without_accessing_the_vault() {
    let root = TestTempDir::new("closed-probe-stdout");
    let home = root.join("home");
    let cases: &[(&str, &[u8])] = &[
        ("--causes", include_bytes!("../../../causes-claustrum.json")),
        (
            "--ck-domain",
            b"provider-credential vault: login, list, put, grants\n",
        ),
    ];
    for &(arg, expected) in cases {
        let open = command(&home).arg(arg).output().unwrap();
        assert_success(&open, &[arg]);
        assert_eq!(open.stdout, expected, "{arg}");
        let closed = with_closed_stdout(command(&home).arg(arg));
        assert_stdout_failure(&closed, &[arg], "error: could not write to stdout: ");
    }
    assert_eq!(fs::read_dir(&home).unwrap().count(), 1);
    assert_eq!(fs::read_dir(home.join("tmp")).unwrap().count(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn reports_diagnose_non_broken_pipe_write_failures() {
    let root = TestTempDir::new("full-report-stdout");
    for (arg, prefix) in [
        ("--help", "error: could not write report to stdout: "),
        ("--ck-domain", "error: could not write to stdout: "),
    ] {
        let output = command(&root.join("home"))
            .arg(arg)
            .stdout(
                fs::OpenOptions::new()
                    .write(true)
                    .open("/dev/full")
                    .unwrap(),
            )
            .output()
            .unwrap();
        assert_stdout_failure(&output, &[arg], prefix);
    }
}

const TEST_ID: &str = "operator:inert";

struct Vault {
    root: TestTempDir,
    dir: PathBuf,
    key: PathBuf,
}

impl Vault {
    fn new() -> Self {
        let root = TestTempDir::new("report-stdout-vault");
        let path = root.canonicalize().unwrap();
        let dir = path.join("vault");
        let keys = path.join("keys");
        cortexkit_lease::create_private_dir(&keys).unwrap();
        let key = keys.join("master.key");
        let master = resolver::bootstrap(&ResolverConfig {
            data_dir: dir.clone(),
            source: KeySource::OperatorPath { path: key.clone() },
        })
        .unwrap();
        let sqlite = open_ready_sqlite(&StorageDescriptor {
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
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "test", b"inert".to_vec(), None);
        store.create(TEST_ID, &record).unwrap();
        Self { root, dir, key }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = command(&self.root.join("home"));
        command
            .arg("--data-dir")
            .arg(&self.dir)
            .arg("--key-path")
            .arg(&self.key)
            .args(args);
        command
    }
}

#[test]
fn closed_stdout_keeps_successful_vault_reports_successful() {
    let vault = Vault::new();
    let cases: &[(&[&str], &str)] = &[
        (&["status"], "vault: ok ("),
        (&["list"], TEST_ID),
        (&["grants"], "no grants"),
        (&["bootstrap", "--check"], "in the key file"),
        (&["key", "status"], "in the key file"),
        (&["sync", "status"], "sync: ok"),
        (&["secret", "list"], "no Fonso secrets stored"),
        (&["secret", "grants"], "no Fonso secret grants"),
        (&["secret", "home", "show"], "role single"),
        (&["secret", "switch", "status"], "mode: "),
    ];
    for &(args, marker) in cases {
        let open = vault.command(args).output().unwrap();
        assert_success(&open, args);
        let stdout = std::str::from_utf8(&open.stdout).unwrap();
        assert!(
            stdout.contains(marker),
            "{args:?} did not emit its report: {stdout}"
        );
        let closed = with_closed_stdout(&mut vault.command(args));
        assert_success(&closed, args);
    }
}

#[test]
fn closed_stdout_fails_to_deliver_vault_json_reports() {
    let vault = Vault::new();
    let cases: &[(&[&str], &str)] = &[
        (&["status", "--json"], "\"status\":\"ok\""),
        (&["list", "--json"], TEST_ID),
        (&["bootstrap", "--check", "--json"], "\"existing\":true"),
        (&["key", "status", "--json"], "\"open\":true"),
        (&["sync", "status", "--json"], "\"health\":\"ok\""),
        (&["secret", "switch", "status", "--json"], "\"mode\":"),
    ];
    for &(args, marker) in cases {
        let open = vault.command(args).output().unwrap();
        assert_success(&open, args);
        let stdout = std::str::from_utf8(&open.stdout).unwrap();
        assert!(stdout.contains(marker), "{args:?} did not emit {marker}");
        assert!(serde_json::from_str::<serde_json::Value>(stdout)
            .unwrap()
            .is_object());

        let closed = with_closed_stdout(&mut vault.command(args));
        assert_stdout_failure(&closed, args, "error: could not write to stdout: ");
    }
}

#[test]
fn closed_stdout_preserves_a_failure_after_a_report_line() {
    let vault = Vault::new();
    fs::remove_file(&vault.key).unwrap();
    let args = ["verify-audit", "--store"];
    let open = vault.command(&args).output().unwrap();
    assert_eq!(open.status.code(), Some(4));
    assert_eq!(open.stdout, b"database check: ok\n");
    assert!(open.stderr.starts_with(b"audit check: master key: "));

    let closed = with_closed_stdout(&mut vault.command(&args));
    assert_eq!(closed.status, open.status);
    assert_eq!(closed.stderr, open.stderr);
}

#[test]
fn closed_stdout_does_not_make_an_undelivered_handle_a_success() {
    let vault = Vault::new();
    let args = ["mint-handle", "--id", TEST_ID];
    let output = with_closed_stdout(&mut vault.command(&args));
    // The command reached the output step: the handle was minted in the disposable vault.
    let handles = other_live_handles_read_only(&vault.dir.join("store.db"), TEST_ID, "").unwrap();
    assert_eq!(handles.len(), 1);
    assert_stdout_failure(&output, &args, "error: could not write to stdout: ");
}

#[test]
fn closed_stdout_fails_to_deliver_machine_public_key_output() {
    let vault = Vault::new();
    let id = "signing:inert";
    let mint = ["mint-signing-key", "--id", id];
    let minted = vault.command(&mint).output().unwrap();
    assert_success(&minted, &mint);

    let args = ["public-key", "--id", id];
    let open = vault.command(&args).output().unwrap();
    assert_success(&open, &args);
    assert!(open.stdout.starts_with(b"public_key_hex "));
    let closed = with_closed_stdout(&mut vault.command(&args));
    assert_stdout_failure(&closed, &args, "error: could not write to stdout: ");
}
