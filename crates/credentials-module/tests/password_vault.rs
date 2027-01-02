//! A vault behind a password, through the real `ck-auth`. The kernel's key memory is a
//! folder of files here (`CK_TEST_KEY_MEMORY`, only in test builds), so a restart of the
//! computer is the removal of those files, and no real key memory is touched.
#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[allow(dead_code)]
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use cortexkit_store::{acquire_store_lease, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    resolver::{self, KeySource},
    test_support::TestTempDir,
};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
    time::Duration,
};

const FIRST: &str = "correct horse battery";
const SECOND: &str = "staple correct horse";
/// Each password is stretched on purpose, which takes seconds in a debug build on a busy
/// machine. This only ends a command that hangs.
const HANG: Duration = Duration::from_secs(120);
const LOCKED: &str = "error: Locked. Enter the vault's password with `ck auth unlock`.\n";

struct Vault {
    root: PathBuf,
    data: PathBuf,
    _dir: TestTempDir,
}

impl Vault {
    fn new(label: &str) -> Self {
        let dir = TestTempDir::new(format!("password-vault-{label}-{}", std::process::id()));
        let root = dir.canonicalize().unwrap();
        fs::create_dir(root.join("memory")).unwrap();
        Self {
            data: root.join("claustrum"),
            root,
            _dir: dir,
        }
    }

    fn with_password(label: &str) -> Self {
        let vault = Self::new(label);
        let output = vault.run(&["bootstrap", "--password-stdin"], &[FIRST]);
        assert_eq!(text(&output).0, 0, "{output:?}");
        vault
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = self.command_without_folder(args);
        command.arg("--data-dir").arg(&self.data);
        command
    }

    fn command_without_folder(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate_in(&mut command, &self.root.join("home"));
        command
            .env("CK_TEST_KEY_MEMORY", self.root.join("memory"))
            .args(args);
        command
    }

    fn run(&self, args: &[&str], lines: &[&str]) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for line in lines {
            // A command that doesn't need its input may have ended already.
            let _ = writeln!(stdin, "{line}");
        }
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        for secret in [FIRST, SECOND] {
            for stream in [&output.stdout, &output.stderr] {
                assert!(
                    !String::from_utf8_lossy(stream).contains(secret),
                    "{args:?}"
                );
            }
        }
        output
    }

    fn code(&self, args: &[&str], lines: &[&str]) -> i32 {
        text(&self.run(args, lines)).0
    }

    fn restart_computer(&self) {
        for entry in fs::read_dir(self.root.join("memory")).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
    }

    fn sealed_file(&self) -> PathBuf {
        self.root.join("claustrum-key").join("sealed-key.json")
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.data.join("store.db").to_str().unwrap().into(),
            },
        }
    }

    /// Whether a command that needs the master key works.
    fn is_open(&self) -> bool {
        self.code(&["verify-audit"], &[]) == 0
    }

    fn put(&self) {
        let payload = self.root.join("payload");
        fs::write(&payload, "a test value").unwrap();
        let output = self.run(
            &[
                "put",
                "--id",
                "apikey:password-test",
                "--payload-file",
                payload.to_str().unwrap(),
            ],
            &[],
        );
        assert_eq!(text(&output).0, 0, "{output:?}");
    }
}

fn text(output: &Output) -> (i32, String, String) {
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout.clone()).unwrap(),
        String::from_utf8(output.stderr.clone()).unwrap(),
    )
}

#[test]
fn a_password_vault_opens_once_after_each_restart() {
    let vault = Vault::new("lifecycle");
    // One character too few: nothing is written.
    let short = vault.run(&["bootstrap", "--password-stdin"], &["12345678901"]);
    assert_eq!(
        text(&short),
        (
            51,
            String::new(),
            "error: the password is too short; use at least 12 characters\n".into()
        )
    );
    assert!(!vault.data.exists() && !vault.sealed_file().exists());

    let (code, first, _) = text(&vault.run(&["bootstrap", "--password-stdin"], &[FIRST]));
    assert_eq!(code, 0);
    let key_id = first
        .split("key_id ")
        .nth(1)
        .unwrap()
        .split(')')
        .next()
        .unwrap();
    // Again, with another password: the key stays, and so does its password.
    let again = text(&vault.run(&["bootstrap", "--password-stdin"], &[SECOND]));
    assert_eq!(
        again.1,
        format!("already provisioned (key_id {key_id}); nothing to do\n")
    );
    assert_eq!(vault.code(&["bootstrap"], &[]), 0);
    vault.put();
    assert!(vault.is_open());
    // Already open: a success that reads no password.
    assert_eq!(
        text(&vault.run(&["unlock", "--password-stdin"], &[])),
        (0, "The vault is already open.\n".into(), String::new())
    );

    vault.restart_computer();
    let sealed = fs::read(vault.sealed_file()).unwrap();
    let (code, _, stderr) = text(&vault.run(&["rotate-master-key"], &[]));
    assert_eq!((code, stderr.as_str()), (4, LOCKED));
    // Setup reads these two before it asks for the password of a vault that isn't running.
    for (args, answer) in [
        (
            &["key", "status", "--json"][..],
            r#"{"has_recovery_key":false,"key_source":"password","open":false,"never_used":false}"#,
        ),
        (
            &["bootstrap", "--check", "--json"],
            r#"{"existing":true,"key_source":"password"}"#,
        ),
    ] {
        let (code, stdout, _) = text(&vault.run(args, &[]));
        let read = |json: &str| serde_json::from_str::<serde_json::Value>(json).unwrap();
        assert_eq!((code, read(&stdout)), (0, read(answer)), "{args:?}");
    }
    assert_eq!(vault.code(&["bootstrap", "--password-stdin"], &[SECOND]), 0);
    assert_eq!(vault.code(&["bootstrap"], &[]), 0);
    assert_eq!(
        text(&vault.run(&["unlock", "--password-stdin"], &[SECOND])),
        (
            52,
            String::new(),
            "error: the password is wrong; nothing was changed\n".into()
        )
    );
    assert!(!vault.is_open());
    assert_eq!(fs::read(vault.sealed_file()).unwrap(), sealed);
    assert_eq!(vault.code(&["unlock", "--password-stdin"], &[FIRST]), 0);
    assert!(vault.is_open());

    // The next slot is written and read while the vault is open.
    assert_eq!(vault.code(&["rotate-master-key"], &[]), 0);
    vault.restart_computer();
    assert!(!vault.is_open());
    assert_eq!(vault.code(&["unlock", "--password-stdin"], &[FIRST]), 0);
    assert!(vault.is_open());
}

#[test]
fn unlock_and_a_password_change_work_while_the_vault_runs() {
    let vault = Vault::with_password("change");
    vault.put();
    // A running vault holds this lease.
    let lease = acquire_store_lease(&vault.descriptor()).unwrap();
    vault.restart_computer();
    let before = fs::read(vault.sealed_file()).unwrap();
    let change = ["key", "password", "--password-stdin"];
    assert_eq!(vault.code(&change, &[SECOND, SECOND]), 52);
    assert_eq!(vault.code(&change, &[FIRST, "too short"]), 51);
    let missing = text(&vault.run(&change, &[FIRST]));
    assert_eq!((missing.0, missing.1.as_str()), (1, ""));
    assert_eq!(fs::read(vault.sealed_file()).unwrap(), before);
    assert_eq!(vault.code(&["unlock", "--password-stdin"], &[FIRST]), 0);
    assert_eq!(
        text(&vault.run(&change, &[FIRST, SECOND])),
        (
            0,
            "The vault's password is changed.\n".into(),
            String::new()
        )
    );
    // Still open, and the old wrapping key is gone.
    assert!(vault.is_open());
    assert_eq!(fs::read_dir(vault.root.join("memory")).unwrap().count(), 1);
    vault.restart_computer();
    assert_eq!(vault.code(&["unlock", "--password-stdin"], &[FIRST]), 52);
    assert_eq!(vault.code(&["unlock", "--password-stdin"], &[SECOND]), 0);
    assert!(vault.is_open());
    drop(lease);
}

/// Alfonso asks the person and hands the password to this command.
#[test]
fn unlock_answers_a_program_in_json() {
    let vault = Vault::with_password("json");
    vault.put();
    vault.restart_computer();
    let unlock = ["unlock", "--password-stdin", "--json"];
    let answer = |lines: &[&str]| {
        let (status, stdout, stderr) = text(&vault.run(&unlock, lines));
        assert_eq!(stderr, "");
        let answer: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(stdout.lines().count(), 1);
        (status, answer)
    };
    let refused = |lines: &[&str], status: i32, code: &str, says: &str| {
        let (found, answer) = answer(lines);
        assert_eq!(found, status, "{answer}");
        assert_eq!(answer["result"], "refused");
        assert_eq!(answer["code"], code);
        assert!(
            answer["message"].as_str().unwrap().contains(says),
            "{answer}"
        );
    };
    refused(&[SECOND], 52, "wrong_password", "wrong");
    refused(&[], 1, "unavailable", "password line is missing");
    assert!(!vault.is_open());
    let opened = serde_json::json!({"v": 1, "result": "opened"});
    assert_eq!(answer(&[FIRST]), (0, opened));
    assert!(vault.is_open());
    let before = serde_json::json!({"v": 1, "result": "already_open"});
    assert_eq!(answer(&[SECOND]), (0, before));

    // Without the pipe somebody would have to type it, and a program can't.
    assert_eq!(vault.code(&["unlock", "--json"], &[]), 1);

    let other = Vault::new("json-key-file");
    let output = other
        .command(&["bootstrap"])
        .arg("--key-path")
        .arg(other.root.join("master.key"))
        .output()
        .unwrap();
    assert_eq!(text(&output).0, 0, "{output:?}");
    let (status, stdout, _) = text(&other.run(&unlock, &[FIRST]));
    let answer: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!((status, &answer["code"]), (1, &"no_password".into()));
}

#[test]
fn a_vault_with_a_key_file_moves_behind_a_password() {
    let vault = Vault::new("move");
    let key_file = vault.root.join("master.key");
    let output = vault
        .command(&["bootstrap"])
        .arg("--key-path")
        .arg(&key_file)
        .output()
        .unwrap();
    assert_eq!(text(&output).0, 0, "{output:?}");
    vault.put();

    // The key stays in its file until a person moves it behind a password.
    let refused = text(&vault.run(&["bootstrap", "--password-stdin"], &[FIRST]));
    assert_eq!(refused.0, 1);
    assert!(refused.2.contains("ck auth key password"), "{}", refused.2);
    assert_eq!(text(&vault.run(&["unlock"], &[])).0, 1);

    let set = ["key", "password", "--password-stdin"];
    let lease = acquire_store_lease(&vault.descriptor()).unwrap();
    let running = text(&vault.run(&set, &[FIRST]));
    assert_eq!((running.0, running.1.as_str()), (3, ""));
    assert!(running.2.contains("Stop the vault first"), "{}", running.2);
    drop(lease);
    assert_eq!(vault.code(&set, &["too short"]), 51);
    assert!(key_file.exists() && !vault.sealed_file().exists());

    assert_eq!(vault.code(&set, &[FIRST]), 0);
    assert!(!key_file.exists());
    assert_eq!(
        resolver::read_key_source(&vault.data).unwrap(),
        Some(KeySource::Password)
    );
    assert!(vault.is_open());
    vault.restart_computer();
    assert!(!vault.is_open());
    assert_eq!(vault.code(&["unlock", "--password-stdin"], &[FIRST]), 0);
    assert!(vault.is_open());
}

#[test]
fn passwords_are_typed_without_echo_and_a_new_one_twice() {
    let vault = Vault::with_password("terminal");
    vault.put();
    let line = |password: &str| format!("{password}\n").into_bytes();
    let (first, second) = (line(FIRST), line(SECOND));
    let change = || vault.command(&["key", "password"]);
    let (status, screen) = terminal_cli::run_for(
        change(),
        &[
            ("Current vault password (hidden): ", &first, true),
            ("New vault password (hidden): ", &second, true),
            ("Again (hidden): ", &first, true),
        ],
        HANG,
    );
    assert_eq!(status.code(), Some(1));
    assert!(
        screen.contains("the two passwords are different"),
        "{screen}"
    );
    let (status, screen) = terminal_cli::run_for(
        change(),
        &[
            ("Current vault password (hidden): ", &first, true),
            ("New vault password (hidden): ", &second, true),
            ("Again (hidden): ", &second, true),
        ],
        HANG,
    );
    assert_eq!(status.code(), Some(0), "{screen}");
    assert!(!screen.contains(FIRST) && !screen.contains(SECOND));

    vault.restart_computer();
    let (status, screen) = terminal_cli::run_for(
        vault.command(&["unlock"]),
        &[("Vault password (hidden): ", &second, true)],
        HANG,
    );
    assert_eq!(status.code(), Some(0), "{screen}");
    assert!(vault.is_open());
    // A password on a terminal's standard input would be visible.
    let (status, _) = terminal_cli::run_for(
        vault.command(&["key", "password", "--password-stdin"]),
        &[],
        HANG,
    );
    assert_eq!(status.code(), Some(1));
}

/// An app asks the person itself and sends the recovery words and a new password in one pipe.
#[test]
fn a_program_replaces_a_forgotten_password_through_one_pipe() {
    let mut vault = Vault::with_password("forgotten-pipe");
    if let Some(source) = resolver::choose_key_source(&vault.root.join("another"), None)
        .unwrap()
        .source
    {
        println!(
            "skipped: a recovery on this computer uses {}",
            source.name()
        );
        return;
    }
    // `--words-stdin` is only for the usual vault, and takes no folder.
    let usual = vault.root.join("home/share/cortexkit/claustrum");
    fs::create_dir_all(usual.parent().unwrap()).unwrap();
    vault.data = usual;
    let plain = |args: &[&str], input: &str| {
        let mut command = vault.command_without_folder(args);
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let output = child.wait_with_output().unwrap();
        assert!(!format!("{output:?}").contains(SECOND));
        text(&output)
    };
    let first = format!("{FIRST}\n");
    assert_eq!(plain(&["bootstrap", "--password-stdin"], &first).0, 0);
    vault.put();
    let (status, screen) = terminal_cli::run_for(
        vault.command_without_folder(&["recovery-key", "create", "--format", "lines"]),
        &[],
        HANG,
    );
    assert_eq!(status.code(), Some(0), "{screen}");
    let words = screen
        .lines()
        .find(|line| line.split_whitespace().count() == 24)
        .unwrap();
    vault.restart_computer();
    let sealed = vault
        .data
        .with_file_name("claustrum-key")
        .join("sealed-key.json");
    let forgotten = fs::read(&sealed).unwrap();

    let both = ["recover", "--words-stdin", "--password-stdin"];
    let refused = |args: &[&str], input: &str, status: i32, says: &str| {
        let (found, stdout, stderr) = plain(args, input);
        assert_eq!((found, stdout.as_str()), (status, ""), "{stderr}");
        assert!(stderr.contains(says), "{stderr}");
        assert_eq!(fs::read(&sealed).unwrap(), forgotten);
    };
    let wrong = words.rsplit(' ').collect::<Vec<_>>().join(" ");
    refused(&both, &format!("{words}\ntoo short\n"), 51, "12");
    refused(
        &both,
        &format!("{wrong}\n{SECOND}\n"),
        13,
        "recovery_input_invalid",
    );
    refused(&both, words, 1, "password line is missing");
    refused(&both, &format!("{words}\n"), 1, "password line is missing");
    refused(
        &both,
        &format!("{words}\n{SECOND}\nmore"),
        1,
        "more than one",
    );
    // Without a password there is no place for the key here.
    refused(&["recover", "--words-stdin"], words, 21, "needs a password");

    let (status, stdout, stderr) = plain(&both, &format!("{words}\n{SECOND}"));
    assert_eq!(status, 0, "{stderr}");
    assert!(stdout.starts_with("recovered "), "{stdout}");
    assert_eq!(plain(&["verify-audit"], "").0, 0);
    vault.restart_computer();
    let unlock = ["unlock", "--password-stdin"];
    assert_eq!(plain(&unlock, &first).0, 52);
    assert_eq!(plain(&unlock, &format!("{SECOND}\n")).0, 0);
}

#[test]
fn a_forgotten_password_is_replaced_with_the_recovery_words() {
    let vault = Vault::with_password("forgotten");
    let choice = resolver::choose_key_source(&vault.root.join("another"), None).unwrap();
    if let Some(source) = choice.source {
        println!(
            "skipped: a recovery on this computer uses {}",
            source.name()
        );
        return;
    }
    vault.put();
    let (status, screen) = terminal_cli::run_for(
        vault.command(&["recovery-key", "create", "--format", "lines"]),
        &[],
        HANG,
    );
    assert_eq!(status.code(), Some(0));
    let words = screen
        .lines()
        .find(|line| line.split_whitespace().count() == 24)
        .unwrap();
    let words = format!("{words}\n").into_bytes();
    let forgotten = fs::read(vault.sealed_file()).unwrap();

    // As long as this computer has the opened key, there is nothing to recover.
    let (status, screen) = terminal_cli::run_for(
        vault.command(&["recover"]),
        &[("Recovery words (hidden): ", &words, true)],
        HANG,
    );
    assert_eq!(status.code(), Some(0), "{screen}");
    assert!(screen.contains("already_recovered "), "{screen}");
    assert!(
        screen.contains("If you forgot its password, restart this computer"),
        "{screen}"
    );
    assert_eq!(fs::read(vault.sealed_file()).unwrap(), forgotten);
    vault.restart_computer();

    let second = format!("{SECOND}\n").into_bytes();
    let (status, screen) = terminal_cli::run_for(
        vault.command(&["recover"]),
        &[
            ("Recovery words (hidden): ", &words, true),
            ("New vault password (hidden): ", &second, true),
            ("Again (hidden): ", &second, true),
        ],
        HANG,
    );
    assert_eq!(status.code(), Some(0), "{screen}");
    assert!(screen.contains("recovered "), "{screen}");
    assert!(vault.is_open());
    let aside = vault
        .sealed_file()
        .with_file_name("sealed-key.replaced.json");
    assert_eq!(fs::read(aside).unwrap(), forgotten);
    vault.restart_computer();
    assert_eq!(vault.code(&["unlock", "--password-stdin"], &[FIRST]), 52);
    assert_eq!(vault.code(&["unlock", "--password-stdin"], &[SECOND]), 0);
    assert!(vault.is_open());
}
