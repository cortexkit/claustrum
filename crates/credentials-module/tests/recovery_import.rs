#![cfg(unix)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[cfg(target_os = "linux")]
#[path = "support/recovery_transfer_route.rs"]
mod recovery_transfer_route;
#[cfg(target_os = "linux")]
#[path = "common/route_daemon.rs"]
#[allow(dead_code)]
mod route_daemon;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    audit::{AlarmReason, AuditEntry, AuditOp},
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{self, RecoveryChange, RecoveryChangeActor, RecoveryKey, WrapRead},
    resolver::{self, KeySource, ResolverConfig},
    secret::Secret,
    store::{self, EncryptedStore},
    test_support::TestTempDir,
    usable::open_store_read_only,
    MasterKey,
};
use rusqlite::Connection;
use std::{
    fs, io,
    io::Write as _,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const NOT_RECOVERY_WORDS: &str =
    "These aren't 24 valid recovery words. Check the spelling and the order of the words.";
const WORDS_PROMPT: &str = "Recovery words (hidden): ";
const FILE_PROMPT: &str = "Recovery file password (hidden): ";
const IMPORT: &[&str] = &["recovery-key", "import"];

struct Vault {
    root: TestTempDir,
    data: PathBuf,
    key_path: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("recovery-import-{label}-{}", std::process::id()));
        let path = root.canonicalize().unwrap();
        Self {
            root,
            data: path.join("vault"),
            key_path: path.join("master.key"),
        }
    }

    fn initialized(label: &str) -> Self {
        let vault = Self::new(label);
        assert!(vault.output(&["bootstrap"]).status.success());
        credentials_core::test_support::write_ready_store(&vault.data);
        let sqlite = open_sqlite(&vault.descriptor()).unwrap();
        let key = vault.master();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        drop(EncryptedStore::open(sqlite, key).unwrap());
        vault
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.db_path().to_str().unwrap().into(),
            },
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .args(args)
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--key-path")
            .arg(&self.key_path);
        command
    }

    fn output(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn with_pipe(&self, args: &[&str], input: &str) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Dropping the write end sends EOF, including when input is empty.
        let write = child.stdin.take().unwrap().write_all(input.as_bytes());
        let output = child.wait_with_output().unwrap();
        if let Err(error) = write {
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            assert!(
                !output.status.success(),
                "import succeeded before all input was sent"
            );
        }
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(
                input.split_whitespace().all(|word| !text.contains(word)),
                "a word from stdin reached the transcript"
            );
        }
        output
    }

    fn terminal(&self, args: &[&str], steps: &[(&str, &[u8], bool)]) -> TerminalOutput {
        let child = self.command(args);
        let capture = self.root.join("stdout");
        let mut shell = Command::new("sh");
        for (name, value) in child.get_envs() {
            match value {
                Some(value) => {
                    shell.env(name, value);
                }
                None => {
                    shell.env_remove(name);
                }
            }
        }
        isolated_cli::assert_isolated(&shell);
        shell
            .args([
                "-c",
                r#"file=$1; shift; exec "$@" >"$file""#,
                "recovery-test",
            ])
            .arg(&capture)
            .arg(child.get_program())
            .args(child.get_args());
        let (status, screen) = terminal_cli::run(shell, steps);
        TerminalOutput {
            exit: status.code(),
            screen: Secret::new(screen),
            stdout: Secret::new(fs::read_to_string(capture).unwrap()),
        }
    }

    fn db_path(&self) -> PathBuf {
        self.data.join("store.db")
    }

    fn read_only(&self) -> Connection {
        open_store_read_only(&self.db_path()).unwrap()
    }

    fn change_sql(&self, sql: &str) {
        Connection::open(self.db_path())
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn master(&self) -> MasterKey {
        resolver::resolve(
            &ResolverConfig {
                data_dir: self.data.clone(),
                source: KeySource::OperatorPath {
                    path: self.key_path.clone(),
                },
            },
            None,
        )
        .unwrap()
    }

    fn store(&self) -> EncryptedStore {
        EncryptedStore::open_for_recovery(open_sqlite(&self.descriptor()).unwrap(), self.master())
            .unwrap()
    }

    fn keep(&self, key: &RecoveryKey) {
        let store = self.store();
        store
            .stage_recovery_key(RecoveryChange::Created, key)
            .unwrap();
        store.publish_recovery_wrap(&self.data, key).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }

    fn wrap_path(&self) -> PathBuf {
        self.data.join("recovery").join(format!(
            "master-key.{}.wrapped",
            self.master().key_id().to_hex()
        ))
    }

    fn wrap_opens(&self, key: &RecoveryKey) -> bool {
        let master = self.master();
        match recovery::read_wrap_file(&self.data, master.key_id()).unwrap() {
            WrapRead::Present(file) => file
                .open(key)
                .is_ok_and(|opened| opened.as_bytes() == master.as_bytes()),
            _ => false,
        }
    }

    fn audit(&self) -> Vec<AuditEntry> {
        store::read_audit_read_only(&self.db_path(), None).unwrap()
    }

    fn snapshot(&self) -> [Option<Vec<u8>>; 5] {
        [
            self.db_path(),
            self.data.join("store.db-wal"),
            self.data.join("key-source"),
            self.key_path.clone(),
            self.wrap_path(),
        ]
        .map(|path| read_if_present(&path))
    }

    fn assert_imported(&self, key: &RecoveryKey, id: &str, audit_count: usize) {
        let conn = self.read_only();
        let kept = recovery::read_recovery_key(&conn, &self.master())
            .unwrap()
            .unwrap();
        assert!(
            kept.expose() == key.expose(),
            "confirmed row differs from the imported key"
        );
        assert!(!recovery::has_pending_recovery_key(&conn).unwrap());
        assert!(self.wrap_opens(key));

        let audit = self.audit();
        assert_eq!(audit.len(), audit_count);
        let row = audit.last().unwrap();
        assert_eq!(row.op, AuditOp::RecoveryKeyImported.as_str());
        assert_eq!(row.actor, "offline-cli");
        assert!(row.alarm);
        assert_eq!(
            row.alarm_reason.as_deref(),
            Some(AlarmReason::AdminWrite.as_str())
        );
        assert!(row.credential_id.is_none());
        assert_eq!(row.payload_hash.as_deref(), Some(id));
        assert!(self.output(&["verify-audit"]).status.success());
    }
}

fn read_if_present(path: &Path) -> Option<Vec<u8>> {
    match fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => panic!("could not snapshot file: {error}"),
    }
}

struct TerminalOutput {
    exit: Option<i32>,
    screen: Secret<String>,
    stdout: Secret<String>,
}

impl TerminalOutput {
    fn refused(&self, exit: i32, code: &str) {
        assert_eq!(self.exit, Some(exit));
        assert!(self.stdout.expose().is_empty(), "refusal emitted stdout");
        assert!(self
            .screen
            .expose()
            .lines()
            .any(|line| line == format!("refused: {code}")));
    }

    fn succeeded(&self, receipt: &str) {
        assert_eq!(self.exit, Some(0));
        assert!(
            self.stdout.expose() == receipt,
            "unexpected receipt or extra stdout"
        );
    }
}

fn refused(output: Output, exit: i32, code: &str) {
    assert_eq!(output.status.code(), Some(exit));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr)
        .lines()
        .eq([format!("refused: {code}")]));
}

fn import_args(id: &str) -> Vec<&str> {
    [IMPORT, &["--expect-id", id]].concat()
}

fn assert_pipe_imported(output: Output, id: &str) {
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout == format!("imported {id}\n").as_bytes());
    assert!(
        output.stderr.is_empty(),
        "import emitted a prompt or other stderr"
    );
}

#[test]
fn recovery_import_reads_words_from_non_terminal_stdin() {
    let vault = Vault::initialized("piped-words");
    let key = RecoveryKey::new([0x42; 32]);
    let id = "ec6a224f51624fcb0da9f4f8cb2fd9dd";
    let args = [import_args(id).as_slice(), &["--words-stdin"]].concat();
    let words = recovery::encode_words(&key);
    let (first, rest) = words.expose().split_once(' ').unwrap();
    let input = Secret::new(format!("\t{}\n{rest}\r\n", first.to_ascii_uppercase()));
    assert_pipe_imported(vault.with_pipe(&args, input.expose()), id);
    vault.assert_imported(&key, id, 1);

    let status = vault.output(&["status", "--json"]);
    assert!(status.status.success());
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(report["recovery_key_id"], id);
}

#[test]
fn recovery_import_refuses_invalid_words_stdin_without_writes() {
    let vault = Vault::initialized("piped-word-refusals");
    let key = RecoveryKey::new([0x42; 32]);
    let words = recovery::encode_words(&key);
    let (_, rest) = words.expose().split_once(' ').unwrap();
    let wrong = Secret::new(format!("not-a-recovery-word {rest}\n"));
    let extra = Secret::new(format!("{}\nextra-input\n", words.expose()));
    let id = recovery::recovery_key_id(&key);
    let args = [import_args(&id).as_slice(), &["--words-stdin"]].concat();
    let before = vault.snapshot();
    for input in ["", wrong.expose(), extra.expose()] {
        refused(vault.with_pipe(&args, input), 13, "recovery_input_invalid");
        assert!(vault.snapshot() == before);
    }
    let wrong_id = [
        import_args("00000000000000000000000000000000").as_slice(),
        &["--words-stdin"],
    ]
    .concat();
    refused(
        vault.with_pipe(&wrong_id, words.expose()),
        15,
        "recovery_key_mismatch",
    );
    assert!(vault.snapshot() == before);
    assert!(!vault.data.join("recovery").exists());
}

#[test]
fn recovery_import_words_stdin_accepts_4096_bytes_and_refuses_4097() {
    let vault = Vault::initialized("piped-limit");
    let key = RecoveryKey::new([0x42; 32]);
    let id = recovery::recovery_key_id(&key);
    let args = [import_args(&id).as_slice(), &["--words-stdin"]].concat();
    let words = recovery::encode_words(&key);
    let padded = |len: usize| Secret::new(format!("{:<width$}\n", words.expose(), width = len - 1));

    // Both inputs would decode to the same key; the final LF counts toward the cap.
    let before = vault.snapshot();
    refused(
        vault.with_pipe(&args, padded(4097).expose()),
        13,
        "recovery_input_invalid",
    );
    assert!(vault.snapshot() == before);
    assert_pipe_imported(vault.with_pipe(&args, padded(4096).expose()), &id);
}

#[test]
fn recovery_import_reads_exact_file_password_from_stdin() {
    let vault = Vault::initialized("piped-password");
    let key = RecoveryKey::new([0x71; 32]);
    let id = recovery::recovery_key_id(&key);
    let password = Secret::new("  fixture passphrase with café  \n".to_owned());
    let export = vault.root.join("export");
    fs::write(
        &export,
        recovery::seal_export_file(&key, &password).unwrap(),
    )
    .unwrap();
    let args = [
        import_args(&id).as_slice(),
        &[
            "--recovery-file",
            export.to_str().unwrap(),
            "--password-stdin",
        ],
    ]
    .concat();

    let before = vault.snapshot();
    refused(
        vault.with_pipe(&args, "wrong fixture password\n"),
        13,
        "recovery_input_invalid",
    );
    assert!(vault.snapshot() == before);
    let input = Secret::new(format!("{}\r\n", password.expose()));
    assert_pipe_imported(vault.with_pipe(&args, input.expose()), &id);
    vault.assert_imported(&key, &id, 1);
}

#[test]
fn recovery_import_rejects_conflicting_stdin_flags_before_opening_a_vault() {
    let vault = Vault::new("piped-usage");
    let args = import_args("00000000000000000000000000000000");
    for (flags, error) in [
        (
            &["--words-stdin", "--recovery-file", "missing"][..],
            "--words-stdin cannot be used with --recovery-file",
        ),
        (
            &["--password-stdin"][..],
            "--password-stdin requires --recovery-file",
        ),
        (
            &[
                "--password-stdin",
                "--recovery-file",
                "missing",
                "--passkey-secret-stdin",
            ][..],
            "--password-stdin cannot be used with --passkey-secret-stdin",
        ),
    ] {
        let output = vault.output(&[args.as_slice(), flags].concat());
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, format!("error: {error}\n").as_bytes());
    }
    for flag in ["--words-stdin", "--password-stdin"] {
        let output = vault.output(&["recovery-key", "create", flag]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(flag));
    }
    assert!(!vault.data.exists());
    assert!(!vault.key_path.exists());
}

#[test]
fn recovery_import_validates_usage_before_touching_a_missing_store() {
    let vault = Vault::new("usage");
    let table = vault.output(&["help", "recovery-key"]);
    assert!(table.status.success());
    assert!(String::from_utf8_lossy(&table.stdout)
        .lines()
        .any(|line| line.trim_start().starts_with("import ") && line.contains("stdin")));
    let help = vault.output(&["help", "recovery-key", "import"]);
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.starts_with("ck auth recovery-key import --expect-id <32 hex>"));
    assert!(help.contains("--recovery-file <file>") && help.contains("--replace"));
    assert!(help.contains("--from-other-computer") && help.contains("--json"));
    for flag in ["--words-stdin", "--password-stdin"] {
        assert_eq!(
            help.lines()
                .filter(|line| {
                    line.strip_prefix("  ")
                        .and_then(|row| row.split_whitespace().next())
                        == Some(flag)
                })
                .count(),
            1
        );
    }
    assert!(help.lines().all(|line| line.chars().count() <= 80));

    let missing = vault.output(IMPORT);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--expect-id"));
    for bad in ["xyz", "g1234567890123456789012345678901"] {
        let output = vault.output(&import_args(bad));
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("--expect-id must be 32 hex characters"));
        assert!(!stderr.contains(bad));
    }
    refused(
        vault.output(&import_args("00000000000000000000000000000000")),
        18,
        "recovery_store_unreadable",
    );
    assert!(!vault.data.exists());
    assert!(!vault.key_path.exists());
}

#[test]
fn recovery_import_peer_form_never_takes_material_or_uses_an_offline_vault() {
    let vault = Vault::new("peer-offline");
    let command = ["recovery-key", "import", "--from-other-computer", "--json"];
    for input in [
        &["--words-stdin"][..],
        &["--password-stdin"],
        &["--passkey-secret-stdin"],
        &["--recovery-file", "missing-file"],
    ] {
        let output = vault.output(&[&command[..], input].concat());
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(
            err.contains("cannot be used with a recovery file or stdin flags"),
            "{err}"
        );
    }
    let output = vault.output(&command);
    assert_eq!(output.status.code(), Some(1));
    let fixture = include_str!("fixtures/recovery-transfer-v1/cli-results.jsonl");
    let sample = fixture
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|sample| sample["case"] == "vault_not_running")
        .unwrap();
    let mut reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    // Setup shows this sentence; only the terminal puts the code after it.
    let message = reply["error"].as_object_mut().unwrap().remove("message");
    assert_eq!(
        message.unwrap(),
        "The vault isn't running on this computer. Run `ck module start claustrum` and try again."
    );
    assert_eq!(reply, sample["stdout"]);
    assert!(output.stdout.ends_with(b"}\n"));
    let expected = "The vault isn't running on this computer. Run `ck module start claustrum` and try again. (vault_not_running)\n";
    assert_eq!(String::from_utf8_lossy(&output.stderr), expected);

    let output = vault.output(&command[..3]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(String::from_utf8_lossy(&output.stderr), expected);
    assert!(!vault.data.exists());
}

#[test]
#[cfg(target_os = "linux")]
fn recovery_import_peer_status_read_does_not_take_over_terminal() {
    use recovery_transfer_route::{serve_status_op, TransferReply};
    use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions};
    use serde_json::{json, Value};

    if subc_os::effective_uid() == 0 {
        // The confirmation guard is already a no-op for root.
        return;
    }
    let vault = Vault::initialized("peer-status-terminal");
    let vault_id = credentials_core::vault_id_for(&vault.data)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let key_id = vault.master().key_id().to_hex();
    let (send_tty, recv_tty) = tokio::sync::oneshot::channel::<fs::File>();
    let peer = route_daemon::spawn_route_server(&vault.root, move |stream| async move {
        let tty = recv_tty.await.unwrap();
        serve_status_op(
            stream,
            json!({"op":"recovery.transfer_status","v":2}),
            TransferReply::Answer(json!({
                "boot_id":"00000000000000000000000000000000",
                "offers":[], "offers_reason":"no_computer", "conflict":false, "transfer":null,
            })),
            key_id,
            vault_id,
            || {
                // Simulate another question turning echo off while the status
                // request is in flight. A guard for this read would restore it.
                let mut mode = tcgetattr(&tty).unwrap();
                assert!(mode.local_modes.contains(LocalModes::ECHO));
                mode.local_modes.remove(LocalModes::ECHO);
                tcsetattr(&tty, OptionalActions::Now, &mode).unwrap();
            },
        )
        .await;
    });
    let mut command = vault.command(&["recovery-key", "import", "--from-other-computer", "--json"]);
    command.arg("--subc").arg(&peer.connection);
    let mut tty = None;
    let (status, screen, stdout) =
        terminal_cli::run_with_terminal_agent(command, |master, slave| {
            let mut mode = tcgetattr(slave).unwrap();
            mode.local_modes.insert(LocalModes::ECHO);
            tcsetattr(slave, OptionalActions::Now, &mode).unwrap();
            // Closing the last master hangs up the terminal before echo can be checked.
            tty = Some((master.try_clone().unwrap(), slave.try_clone().unwrap()));
            send_tty.send(slave.try_clone().unwrap()).unwrap();
        });
    drop(peer);
    assert_eq!(status.code(), Some(1), "{screen}");
    let receipt: Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(receipt["error"]["code"], "recovery_no_offer");
    let (_master, slave) = tty.unwrap();
    assert!(
        !tcgetattr(slave)
            .unwrap()
            .local_modes
            .contains(LocalModes::ECHO),
        "the status read restored terminal echo owned by another question"
    );
}

#[test]
fn recovery_import_checks_existing_row_and_file_before_the_terminal() {
    let vault = Vault::initialized("preflight");
    let key = RecoveryKey::new([0x42; 32]);
    let id = recovery::recovery_key_id(&key);
    let args = import_args(&id);
    let export = vault.root.join("export");
    let using_file = [
        args.as_slice(),
        &["--recovery-file", export.to_str().unwrap()],
    ]
    .concat();
    let initial = vault.snapshot();
    refused(vault.output(&args), 10, "needs_terminal");
    refused(vault.output(&using_file), 14, "recovery_file_invalid");
    fs::write(&export, [0; 123]).unwrap();
    let invalid = vault.terminal(&using_file, &[]);
    invalid.refused(14, "recovery_file_invalid");
    assert!(!invalid.screen.expose().contains(FILE_PROMPT));
    assert!(vault.snapshot() == initial);
    assert!(!vault.data.join("recovery").exists());

    vault.keep(&key);
    let before = vault.snapshot();
    let existing = vault.terminal(&using_file, &[]);
    existing.refused(11, "recovery_key_exists");
    assert!(!existing.screen.expose().contains(FILE_PROMPT));
    assert!(vault.snapshot() == before);
}

#[test]
fn recovery_import_uses_hidden_multiline_words_from_another_vault() {
    let key = RecoveryKey::new([0x42; 32]);
    let id = "ec6a224f51624fcb0da9f4f8cb2fd9dd";
    let source = Vault::initialized("source");
    source.keep(&key);
    let source_status = source.output(&["status"]);
    assert!(source_status.status.success());
    assert!(String::from_utf8_lossy(&source_status.stdout)
        .lines()
        .any(|line| line == format!("recovery key id {id}")));

    let target = Vault::initialized("target");
    let mut wrapped_words =
        Secret::new(recovery::encode_words(&key).expose().to_owned()).into_inner();
    wrapped_words.make_ascii_uppercase();
    let split = wrapped_words.find(' ').unwrap();
    let first = Secret::new(format!("\t{}\r", &wrapped_words[..split]));
    let rest = Secret::new(format!("{}\r", &wrapped_words[split + 1..]));
    let result = target.terminal(
        &import_args(&id.to_ascii_uppercase()),
        &[
            (WORDS_PROMPT, first.expose().as_bytes(), true),
            (WORDS_PROMPT, rest.expose().as_bytes(), true),
        ],
    );
    result.succeeded(&format!("imported {id}\n"));
    assert!(
        result
            .screen
            .expose()
            .lines()
            .eq([WORDS_PROMPT, WORDS_PROMPT]),
        "the terminal should show only prompts, not words"
    );
    target.assert_imported(&key, id, 1);
    assert!(source.wrap_opens(&key));
}

#[test]
fn recovery_import_distinguishes_invalid_words_and_mismatched_id_without_writes() {
    let vault = Vault::initialized("words-refusals");
    let key = RecoveryKey::new([0x42; 32]);
    let word_line = Secret::new(format!("{}\r", recovery::encode_words(&key).expose()));
    let args = import_args("00000000000000000000000000000000");
    let before = vault.snapshot();
    for (answer, exit, code) in [
        (&b"\x04"[..], 13, "recovery_input_invalid"),
        (
            &b"invalid-token-that-must-not-be-echoed\r\x04"[..],
            13,
            "recovery_input_invalid",
        ),
        (word_line.expose().as_bytes(), 15, "recovery_key_mismatch"),
    ] {
        let result = vault.terminal(&args, &[(WORDS_PROMPT, answer, true)]);
        result.refused(exit, code);
        assert!(result
            .screen
            .expose()
            .lines()
            .all(|line| line == WORDS_PROMPT
                || line == format!("refused: {code}")
                || (exit == 13 && line == NOT_RECOVERY_WORDS)));
        assert!(vault.snapshot() == before);
        assert!(!vault.data.join("recovery").exists());
    }
}

#[test]
fn recovery_import_reads_the_export_with_the_exact_hidden_password() {
    let vault = Vault::initialized("file");
    let key = RecoveryKey::new([0x71; 32]);
    let id = recovery::recovery_key_id(&key);
    let password = Secret::new("  fixture passphrase with café  ".to_owned());
    let export = vault.root.join("export");
    fs::write(
        &export,
        recovery::seal_export_file(&key, &password).unwrap(),
    )
    .unwrap();
    let args = [
        import_args(&id).as_slice(),
        &["--recovery-file", export.to_str().unwrap()],
    ]
    .concat();

    let before = vault.snapshot();
    refused(vault.output(&args), 10, "needs_terminal");
    let wrong = vault.terminal(&args, &[(FILE_PROMPT, b"wrong fixture password\r", true)]);
    wrong.refused(13, "recovery_input_invalid");
    assert!(wrong.screen.expose().lines().eq([
        FILE_PROMPT,
        "refused: recovery_input_invalid",
        "This isn't the password of the recovery file, or the file is damaged.",
    ]));
    assert!(vault.snapshot() == before);
    let line = Secret::new(format!("{}\r", password.expose()));
    let result = vault.terminal(&args, &[(FILE_PROMPT, line.expose().as_bytes(), true)]);
    result.succeeded(&format!("imported {id}\n"));
    assert!(result.screen.expose().lines().eq([FILE_PROMPT]));
    vault.assert_imported(&key, &id, 1);
}

#[test]
fn recovery_import_replace_skips_only_a_full_match_of_an_openable_row() {
    let vault = Vault::initialized("replace");
    let old = RecoveryKey::new([0x42; 32]);
    vault.keep(&old);
    let obsolete = vault
        .wrap_path()
        .with_file_name("master-key.0000000000000000.wrapped");
    fs::copy(vault.wrap_path(), &obsolete).unwrap();
    let before = vault.snapshot();
    let id = recovery::recovery_key_id(&old);
    let args = [import_args(&id).as_slice(), &["--replace"]].concat();
    let line = Secret::new(format!("{}\r", recovery::encode_words(&old).expose()));
    let result = vault.terminal(&args, &[(WORDS_PROMPT, line.expose().as_bytes(), true)]);
    result.succeeded(&format!("unchanged {id}\n"));
    assert!(result.screen.expose().lines().eq([WORDS_PROMPT]));
    assert!(vault.snapshot() == before);
    assert!(obsolete.exists());

    // Both keys agree across the first 16 bytes, the width of the public ID.
    let mut different = [0x42; 32];
    different[31] ^= 1;
    let different = RecoveryKey::new(different);
    let id = recovery::recovery_key_id(&different);
    let args = [import_args(&id).as_slice(), &["--replace"]].concat();
    let line = Secret::new(format!("{}\r", recovery::encode_words(&different).expose()));
    let steps = [(WORDS_PROMPT, line.expose().as_bytes(), true)];
    let result = vault.terminal(&args, &steps);
    result.succeeded(&format!("imported {id}\n"));
    assert!(result
        .screen
        .expose()
        .contains("keep the old words for one more day"));
    assert!(!obsolete.exists());
    assert!(!vault.wrap_opens(&old));
    vault.assert_imported(&different, &id, 2);

    vault.change_sql("UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key'");
    let result = vault.terminal(&args, &steps);
    result.succeeded(&format!("imported {id}\n"));
    vault.assert_imported(&different, &id, 3);
}

#[test]
fn recovery_import_never_prompts_or_skips_an_unresolved_pending_change() {
    for (name, damage_pending) in [("unopenable", true), ("inconclusive", false)] {
        let vault = Vault::initialized(name);
        let kept = RecoveryKey::new([0x42; 32]);
        let pending = RecoveryKey::new([0x43; 32]);
        vault.keep(&kept);
        let store = vault.store();
        store
            .stage_recovery_key(RecoveryChange::Replaced, &pending)
            .unwrap();
        store.publish_recovery_wrap(&vault.data, &pending).unwrap();
        drop(store);
        let wrap = vault.wrap_path();
        if damage_pending {
            vault.change_sql(
                "UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key_pending'",
            );
        } else {
            // A symlink at the exact wrap name leaves the read inconclusive during heal.
            let link_target = wrap.with_file_name("pending-wrap");
            fs::rename(&wrap, &link_target).unwrap();
            symlink(link_target, &wrap).unwrap();
        }

        let before = vault.snapshot();
        let link = fs::read_link(&wrap).ok();
        let id = recovery::recovery_key_id(&kept);
        let plain = import_args(&id);
        let replacing = [plain.as_slice(), &["--replace"]].concat();
        for args in [plain, replacing] {
            let result = vault.terminal(&args, &[]);
            result.refused(26, "recovery_change_unfinished");
            assert!(!result.screen.expose().contains(WORDS_PROMPT));
            assert!(result.screen.expose().contains("a recovery key change is unfinished: run ck auth recovery-key create --replace --discard-pending"));
            assert!(vault.snapshot() == before);
            assert_eq!(fs::read_link(&wrap).ok(), link);
        }
    }
}

#[test]
fn recovery_import_stages_then_publishes_and_heals_with_the_imported_op() {
    for (name, block_publish) in [("publish", true), ("confirm", false)] {
        let vault = Vault::initialized(name);
        let key = RecoveryKey::new([0x42; 32]);
        let id = recovery::recovery_key_id(&key);
        let args = import_args(&id);
        let recovery_dir = vault.data.join("recovery");
        let error = if block_publish {
            fs::write(&recovery_dir, b"not a directory").unwrap();
            "error: could not publish the master key wrap"
        } else {
            vault.change_sql(
                "CREATE TRIGGER stop_confirmation BEFORE DELETE ON vault_secrets
                 WHEN OLD.name = 'recovery_key_pending'
                 BEGIN SELECT RAISE(ABORT, 'stop confirmation'); END;",
            );
            "error: could not confirm the recovery key change"
        };

        let line = Secret::new(format!("{}\r", recovery::encode_words(&key).expose()));
        let result = vault.terminal(&args, &[(WORDS_PROMPT, line.expose().as_bytes(), true)]);
        assert_eq!(result.exit, Some(1));
        assert!(result.stdout.expose().is_empty());
        assert!(result.screen.expose().lines().eq([WORDS_PROMPT, error]));
        {
            let conn = vault.read_only();
            let pending = recovery::read_pending_recovery_key(&conn, &vault.master())
                .unwrap()
                .unwrap();
            assert_eq!(pending.change as u8, 3);
            assert!(pending.key.expose() == key.expose());
            assert!(!recovery::has_recovery_key(&conn).unwrap());
        }
        assert!(vault.audit().is_empty());
        if block_publish {
            fs::remove_file(recovery_dir).unwrap();
            assert!(!vault.wrap_opens(&key));
            refused(vault.output(&args), 10, "needs_terminal");
            assert!(!recovery::has_pending_recovery_key(&vault.read_only()).unwrap());
            assert!(vault.audit().is_empty());
        } else {
            assert!(vault.wrap_opens(&key));
            vault.change_sql("DROP TRIGGER stop_confirmation");
            refused(vault.output(&args), 11, "recovery_key_exists");
            vault.assert_imported(&key, &id, 1);
        }
    }
}
