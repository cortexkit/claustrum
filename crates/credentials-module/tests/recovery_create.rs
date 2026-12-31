#![cfg(unix)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/recovery_destination.rs"]
mod recovery_destination;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use cortexkit_store::{
    acquire_store_lease, open_sqlite, Isolation, StorageBackend, StorageDescriptor,
};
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
use rusqlite::{config::DbConfig, Connection};
use std::{
    fs, io,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

const CREATE: &[&str] = &["recovery-key", "create"];
const REPLACE: &[&str] = &["recovery-key", "create", "--replace"];
const DISCARD: &[&str] = &["recovery-key", "create", "--replace", "--discard-pending"];

struct Vault {
    root: TestTempDir,
    data: PathBuf,
    key: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("recovery-create-{label}-{}", std::process::id()));
        let path = root.canonicalize().unwrap();
        Self {
            root,
            data: path.join("vault"),
            key: path.join("master.key"),
        }
    }

    fn initialized(label: &str) -> Self {
        let vault = Self::new(label);
        vault.bootstrap();
        credentials_core::test_support::write_ready_store(&vault.data);
        let sqlite = open_sqlite(&vault.descriptor()).unwrap();
        let key = vault.master();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        drop(EncryptedStore::open(sqlite, key).unwrap());
        vault
    }

    fn bootstrap(&self) {
        assert!(
            self.output(&["bootstrap"]).status.success(),
            "fixture bootstrap failed"
        );
    }

    fn command_at(&self, args: &[&str], key_path: &Path) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .args(args)
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--key-path")
            .arg(key_path);
        command
    }

    fn output(&self, args: &[&str]) -> Output {
        self.command_at(args, &self.key).output().unwrap()
    }

    fn terminal(&self, args: &[&str]) -> (Option<i32>, Secret<String>) {
        let mut command = self.command_at(args, &self.key);
        command.args(["--format", "lines"]);
        let (status, screen) = terminal_cli::run(command, &[]);
        (status.code(), Secret::new(screen))
    }

    /// Run at a terminal without --format, as a person would.
    fn person(&self, args: &[&str]) -> (Option<i32>, Secret<String>) {
        let (status, screen) = terminal_cli::run(self.command_at(args, &self.key), &[]);
        (status.code(), Secret::new(screen))
    }

    fn create_to(
        &self,
        args: &[&str],
        dest: &Path,
        password: &Secret<String>,
        before_answer: impl FnMut(usize),
    ) -> (Option<i32>, Secret<String>, Vec<u8>) {
        let mut command = self.command_at(args, &self.key);
        command.arg("--to").arg(dest);
        let input = Secret::new(format!("{}\n", password.expose()));
        let (status, screen, stdout) = terminal_cli::run_with_stdout_before_answer(
            command,
            &[
                (
                    "Recovery export password (hidden): ",
                    input.expose().as_bytes(),
                    true,
                ),
                (
                    "Confirm recovery export password (hidden): ",
                    input.expose().as_bytes(),
                    true,
                ),
            ],
            Duration::from_secs(30),
            before_answer,
        );
        let screen = Secret::new(screen);
        assert!(!screen.expose().contains(password.expose()));
        (status.code(), screen, stdout)
    }

    fn terminal_with_redirect(
        &self,
        redirect: &str,
    ) -> (Option<i32>, Secret<String>, Secret<String>) {
        let mut child = self.command_at(CREATE, &self.key);
        child.args(["--format", "lines"]);
        let capture = self.root.join("capture");
        let mut shell = Command::new("sh");
        for (name, value) in child.get_envs() {
            if let Some(value) = value {
                shell.env(name, value);
            } else {
                shell.env_remove(name);
            }
        }
        isolated_cli::assert_isolated(&shell);
        shell
            .args(["-c", redirect, "recovery-test"])
            .arg(&capture)
            .arg(child.get_program())
            .args(child.get_args());
        let (status, screen) = terminal_cli::run(shell, &[]);
        (
            status.code(),
            Secret::new(screen),
            Secret::new(fs::read_to_string(capture).unwrap()),
        )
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

    fn master(&self) -> MasterKey {
        resolver::resolve(
            &ResolverConfig {
                data_dir: self.data.clone(),
                source: KeySource::OperatorPath {
                    path: self.key.clone(),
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

    fn connection(&self) -> Connection {
        Connection::open(self.data.join("store.db")).unwrap()
    }

    fn read_only(&self) -> Connection {
        open_store_read_only(&self.data.join("store.db")).unwrap()
    }

    fn status(&self) -> String {
        let output = self.output(&["status"]);
        assert!(output.status.success(), "status failed");
        String::from_utf8(output.stdout).unwrap()
    }

    fn wrap_path(&self) -> PathBuf {
        self.data.join("recovery").join(format!(
            "master-key.{}.wrapped",
            self.master().key_id().to_hex()
        ))
    }

    fn assert_keeps(&self, key: &RecoveryKey, id: &str) {
        let conn = self.read_only();
        assert!(!recovery::has_pending_recovery_key(&conn).unwrap());
        let stored = recovery::read_recovery_key(&conn, &self.master())
            .unwrap()
            .unwrap();
        assert!(
            stored.expose() == key.expose(),
            "confirmed row does not match the shown words"
        );
        assert!(self
            .status()
            .lines()
            .any(|line| line == format!("recovery key id {id}")));
        assert!(self.wrap_opens(key));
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
}

fn assert_refusal(out: Output, exit: i32, code: &str) -> String {
    assert_eq!(out.status.code(), Some(exit));
    assert!(out.stdout.is_empty(), "refusal emitted stdout");
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(text.lines().any(|line| line == format!("refused: {code}")));
    text
}

fn read_if_present(path: &Path) -> Option<Vec<u8>> {
    match fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => panic!("could not snapshot file: {error}"),
    }
}

fn recovery_output(
    screen: &Secret<String>,
    repair_message: Option<&str>,
    replace: bool,
) -> (RecoveryKey, String) {
    let screen = screen.expose();
    let mut lines = screen.lines();
    if let Some(message) = repair_message {
        assert!(
            lines.next() == Some(message),
            "expected the recovery heal diagnostic first"
        );
    }
    assert!(
        lines.next()
            == Some("If done does not appear, keep these words only if ck auth status shows")
    );
    assert!(lines.next() == Some("their id after the vault next opens."));
    let (key, id) = shown_key(&mut lines);
    if replace {
        assert!(
            lines.next()
                == Some("If you use the cloud backup, keep the old words for one more day: it")
        );
        assert!(
            lines.next()
                == Some("opens with them until it has taken the new key. Then the new words open")
        );
        assert!(lines.next() == Some("all of its backups, the older ones too."));
        assert!(
            lines.next()
                == Some("A copy of the vault that you made yourself before this change still")
        );
        assert!(lines.next() == Some("opens with the old words."));
    }
    assert!(lines
        .next()
        .is_some_and(|line| line == format!("done {id}")));
    assert!(lines.next().is_none(), "unexpected extra terminal output");
    (key, id)
}

fn shown_key<'a>(lines: &mut impl Iterator<Item = &'a str>) -> (RecoveryKey, String) {
    let words_line = lines.next().expect("missing recovery words");
    assert!(
        words_line.split(' ').count() == 24
            && words_line
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b' ')
    );
    let key = recovery::read_words(|line| {
        line.push_str(words_line);
        Ok(words_line.len())
    })
    .expect("the words must decode");
    let id = recovery::recovery_key_id(&key);
    assert!(lines
        .next()
        .is_some_and(|line| line == format!("recovery key id {id}")));
    (key, id)
}

#[test]
fn recovery_create_names_invalid_options_before_opening_a_vault() {
    let vault = Vault::new("invalid-options");
    for option in ["--json", "--census-bad-option", "-z"] {
        let output = vault.output(&["recovery-key", "create", option]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reason = stderr.lines().next().expect("refusal has a reason");
        assert!(
            reason.contains(option),
            "the refusal must name {option}: {reason}"
        );
        if option == "--json" {
            assert!(reason.contains("--json requires --to"));
        } else {
            assert!(reason.contains("ck auth recovery-key create --help"));
        }
    }
    assert!(!vault.data.exists());
    assert!(!vault.key.exists());
}

#[test]
fn recovery_create_orders_usage_path_store_and_lease_checks() {
    let vault = Vault::new("order");
    let usage = vault.output(&["recovery-key", "create", "--discard-pending"]);
    assert_eq!(usage.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&usage.stderr).contains("--discard-pending requires --replace"));
    let unexpected = vault.output(&["recovery-key", "create", "unexpected-input-canary"]);
    assert_eq!(unexpected.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&unexpected.stderr).contains("unexpected-input-canary"));
    let (exit, screen) = vault.terminal(CREATE);
    assert_eq!(exit, Some(18));
    assert!(screen
        .expose()
        .contains("refused: recovery_store_unreadable"));
    assert!(!vault.data.exists());
    assert!(!vault.key.exists());

    let recovery_dir = vault.data.join("recovery");
    fs::create_dir_all(&recovery_dir).unwrap();
    let link = vault.root.join("outside-link");
    symlink(recovery_dir, &link).unwrap();
    let key = link.join("key-file");
    let (status, _) = terminal_cli::run(vault.command_at(CREATE, &key), &[]);
    assert_eq!(status.code(), Some(4));
    assert!(!key.exists());
    assert!(!vault.data.join("store.db").exists());

    fs::create_dir(vault.data.join("store.db")).unwrap();
    let (exit, screen) = vault.terminal(CREATE);
    assert_eq!(exit, Some(18));
    assert!(screen
        .expose()
        .contains("refused: recovery_store_unreadable"));
    assert_eq!(fs::read_dir(&vault.data).unwrap().count(), 2);
    assert!(!vault.key.exists());
    fs::remove_dir(vault.data.join("store.db")).unwrap();

    // Even a broken key-source record is not consulted until the writer lease is won.
    let vault = Vault::initialized("lease");
    let _lease = acquire_store_lease(&vault.descriptor()).unwrap();
    fs::write(vault.data.join("key-source"), b"malformed fixture").unwrap();
    let (exit, screen) = vault.terminal(CREATE);
    assert_eq!(exit, Some(3));
    assert!(screen.expose().contains("--subc <connection-file>"));
    assert!(!screen.expose().contains("malformed fixture"));
    assert!(!screen.expose().contains("recovery key id"));
}

#[test]
fn recovery_create_refuses_a_store_needing_migration_without_provisioning() {
    let vault = Vault::new("bootstrap-only");
    vault.bootstrap();
    let before = vault.persisted_bytes();
    let (exit, screen) = vault.terminal(CREATE);
    assert_eq!(exit, Some(18));
    assert!(screen
        .expose()
        .contains("refused: recovery_store_unreadable"));
    assert!(screen.expose().contains("start the vault once"));
    assert!(vault.persisted_bytes() == before);
    assert!(!vault.data.join("recovery").exists());
}

#[test]
fn recovery_create_never_claims_an_unowned_or_foreign_sqlite_file() {
    for (label, foreign) in [("unowned", false), ("foreign", true)] {
        let vault = Vault::new(label);
        fs::create_dir(&vault.data).unwrap();
        if foreign {
            let descriptor = StorageDescriptor {
                module_id: "foreign-module".into(),
                ..vault.descriptor()
            };
            drop(open_sqlite(&descriptor).unwrap());
        } else {
            vault
                .connection()
                .execute_batch("CREATE TABLE unrelated (value TEXT);")
                .unwrap();
        }
        let before = vault.persisted_bytes();
        {
            let _lease = acquire_store_lease(&vault.descriptor()).unwrap();
            let (exit, screen) = vault.terminal(CREATE);
            assert_eq!(exit, Some(3));
            assert!(screen.expose().contains("--subc <connection-file>"));
        }
        let (exit, screen) = vault.terminal(CREATE);
        assert_eq!(exit, Some(18));
        assert!(screen
            .expose()
            .contains("refused: recovery_store_unreadable"));
        let after = vault.persisted_bytes();
        assert!(after[0] == before[0] && after[2] == before[2]);
        // A read-only SQLite connection may create an empty WAL and shared-memory
        // sidecar. A WAL with only its header cannot contain changes to the store.
        const WAL_HEADER_BYTES: usize = 32;
        assert!(after[1]
            .as_deref()
            .is_none_or(|wal| wal.len() <= WAL_HEADER_BYTES));
        assert!(!vault.key.exists());
    }
}

impl Vault {
    fn persisted_bytes(&self) -> [Option<Vec<u8>>; 3] {
        ["store.db", "store.db-wal", "key-source"]
            .map(|name| read_if_present(&self.data.join(name)))
    }

    fn rows(&self) -> Vec<(String, String, Vec<u8>)> {
        self.read_only()
            .prepare("SELECT name, key_id, envelope FROM vault_secrets ORDER BY name")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    fn audit(&self) -> Vec<AuditEntry> {
        store::read_audit_read_only(&self.data.join("store.db"), None).unwrap()
    }
}

#[test]
fn recovery_create_terminal_refusal_preserves_clean_store_wal_and_custody_bytes() {
    let vault = Vault::initialized("clean-refusal");
    let before = vault.persisted_bytes();
    assert!(before[0].is_some() && before[2].is_some());
    assert_refusal(vault.output(CREATE), 10, "needs_terminal");
    assert!(vault.persisted_bytes() == before);
    assert!(!vault.data.join("recovery").exists());

    // Resolving the provisioned current master key must not create the missing key-source file.
    fs::remove_file(vault.data.join("key-source")).unwrap();
    let before = vault.persisted_bytes();
    assert_refusal(vault.output(CREATE), 10, "needs_terminal");
    assert!(vault.persisted_bytes() == before);
}

#[test]
fn recovery_create_requires_stdout_tty_and_limits_words_to_stdout() {
    let vault = Vault::initialized("stdout-tty");
    let (exit, screen, out) = vault.terminal_with_redirect(r#"file=$1; shift; exec "$@" >"$file""#);
    assert_eq!(exit, Some(10));
    assert!(screen.expose().lines().eq(["refused: needs_terminal"]));
    assert!(out.expose().is_empty());
    assert!(!vault.data.join("recovery").exists());

    let (exit, screen, err) =
        vault.terminal_with_redirect(r#"file=$1; shift; exec "$@" </dev/null 2>"$file""#);
    assert_eq!(exit, Some(0));
    assert!(err.expose().lines().eq([
        "If done does not appear, keep these words only if ck auth status shows",
        "their id after the vault next opens.",
    ]));
    let mut lines = screen.expose().lines();
    let (key, id) = shown_key(&mut lines);
    assert!(lines
        .next()
        .is_some_and(|line| line == format!("done {id}")));
    assert!(lines.next().is_none(), "unexpected extra stdout");
    vault.assert_keeps(&key, &id);
}

#[test]
fn recovery_create_refuses_with_hot_wal_without_changing_logical_contents() {
    let vault = Vault::initialized("hot-wal");
    {
        let writer = vault.connection();
        writer
            .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .unwrap();
        writer.execute(
            "INSERT INTO vault_secrets (name, key_id, envelope) VALUES ('hot-wal-fixture', ?1, X'01')",
            [vault.master().key_id().to_hex()],
        ).unwrap();
    }
    assert!(fs::metadata(vault.data.join("store.db-wal")).unwrap().len() > 0);
    let rows = vault.rows();
    assert!(rows.iter().any(|(name, _, _)| name == "hot-wal-fixture"));
    let audit = vault.audit();
    let source = fs::read(vault.data.join("key-source")).unwrap();
    assert_refusal(vault.output(CREATE), 10, "needs_terminal");
    assert!(vault.rows() == rows);
    assert!(vault.audit() == audit);
    assert!(fs::read(vault.data.join("key-source")).unwrap() == source);
    assert!(!vault.data.join("recovery").exists());
}

#[test]
fn recovery_create_and_replace_publish_the_shown_key_and_audit_only_public_ids() {
    let vault = Vault::initialized("create-and-replace");
    let status = vault.status();
    assert!(status
        .lines()
        .any(|line| line == "no recovery key kept: run ck auth recovery-key create"));
    assert!(!status.contains("recovery wrap missing"));
    let (exit, screen) = vault.terminal(CREATE);
    assert_eq!(exit, Some(0));
    let (old, old_id) = recovery_output(&screen, None, false);
    vault.assert_keeps(&old, &old_id);
    let old_wrap = fs::read(vault.wrap_path()).unwrap();

    // Close an ordinary writer to clean up the sidecars left by status's readers.
    drop(open_sqlite(&vault.descriptor()).unwrap());
    let prior = vault.persisted_bytes();
    let (exit, screen) = vault.terminal(CREATE);
    assert_eq!(exit, Some(11));
    assert!(screen.expose().contains("refused: recovery_key_exists"));
    assert!(vault.persisted_bytes() == prior);

    let obsolete = vault
        .wrap_path()
        .with_file_name("master-key.0000000000000000.wrapped");
    let unrelated = obsolete.with_file_name("notes");
    fs::write(&obsolete, &old_wrap).unwrap();
    fs::write(&unrelated, b"unrelated").unwrap();
    // A replacement must work even when the previous row cannot be opened.
    vault
        .connection()
        .execute(
            "UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key'",
            [],
        )
        .unwrap();
    let (exit, screen) = vault.terminal(REPLACE);
    assert_eq!(exit, Some(0));
    let (new, id) = recovery_output(&screen, Some(
        "recovery maintenance failed: stop the vault module and run ck auth recovery-key create --replace",
    ), true);
    assert_ne!(id, old_id);
    vault.assert_keeps(&new, &id);
    assert!(!vault.wrap_opens(&old));
    assert!(!obsolete.exists());
    assert!(fs::read(unrelated).unwrap() == b"unrelated");

    let audit = vault.audit();
    assert_eq!(audit.len(), 2);
    for (row, op, id) in [
        (&audit[0], AuditOp::RecoveryKeyCreated, old_id),
        (&audit[1], AuditOp::RecoveryKeyReplaced, id),
    ] {
        assert_eq!(row.op, op.as_str());
        assert_eq!(row.actor, "offline-cli");
        assert!(row.alarm);
        assert_eq!(
            row.alarm_reason.as_deref(),
            Some(AlarmReason::AdminWrite.as_str())
        );
        assert!(row.credential_id.is_none());
        assert_eq!(row.payload_hash.as_deref(), Some(id.as_str()));
    }
    assert!(vault.output(&["verify-audit"]).status.success());
    fs::remove_file(vault.wrap_path()).unwrap();
    assert!(vault
        .status()
        .lines()
        .any(|line| line == "recovery wrap missing for the current master key"));
}

#[test]
fn recovery_create_to_keeps_the_file_key_and_audits_each_change() {
    let vault = Vault::initialized("create-to-file");
    let password = Secret::new("offline test password".into());
    let dest = vault.root.join("new.ckrec");
    let (exit, screen, stdout) = vault.create_to(
        &["recovery-key", "create", "--replace", "--json"],
        &dest,
        &password,
        |_| {},
    );
    assert_eq!(
        exit,
        Some(0),
        "--replace must work on a keyless offline vault"
    );
    assert!(!screen.expose().contains("24 words"));
    let old = recovery::read_export_file(&dest)
        .unwrap()
        .open(&password)
        .unwrap();
    let old_id = recovery::recovery_key_id(&old);
    assert!(
        stdout
            == format!(
                "{{\"recovery_key_id\":\"{old_id}\",\"path\":\"{}\"}}\n",
                recovery_destination::printed_destination(&dest).display()
            )
            .as_bytes()
    );
    assert_eq!(
        fs::metadata(&dest).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    vault.assert_keeps(&old, &old_id);

    let wrap = vault.wrap_path();
    let obsolete = wrap.with_file_name("master-key.0000000000000000.wrapped");
    fs::copy(&wrap, &obsolete).unwrap();
    let replacement = vault.root.join("replacement.ckrec");
    let (exit, screen, stdout) = vault.create_to(REPLACE, &replacement, &password, |_| {});
    assert_eq!(exit, Some(0));
    assert!(screen
        .expose()
        .contains("keep the old words for one more day"));
    assert!(!screen.expose().contains("24 words"));
    let new = recovery::read_export_file(&replacement)
        .unwrap()
        .open(&password)
        .unwrap();
    let id = recovery::recovery_key_id(&new);
    assert_ne!(id, old_id);
    assert!(
        stdout
            == format!(
                "created {id}\nsaved {}\n",
                recovery_destination::printed_destination(&replacement).display()
            )
            .as_bytes()
    );
    vault.assert_keeps(&new, &id);
    assert!(!vault.wrap_opens(&old));
    assert_eq!(fs::read_dir(wrap.parent().unwrap()).unwrap().count(), 1);
    assert!(!obsolete.exists());

    let audit = vault.audit();
    assert_eq!(audit.len(), 4);
    for (row, op, id) in [
        (&audit[0], AuditOp::RecoveryKeyCreated, &old_id),
        (&audit[1], AuditOp::RecoveryKeyExported, &old_id),
        (&audit[2], AuditOp::RecoveryKeyReplaced, &id),
        (&audit[3], AuditOp::RecoveryKeyExported, &id),
    ] {
        assert_eq!(row.op, op.as_str());
        assert_eq!(row.payload_hash.as_deref(), Some(id.as_str()));
        assert_eq!(row.actor, "offline-cli");
        assert!(row.alarm);
        assert_eq!(
            row.alarm_reason.as_deref(),
            Some(AlarmReason::AdminWrite.as_str())
        );
    }
    let store = vault.store();
    assert!(store
        .live_recovery_status(&vault.data, (None, false))
        .unwrap()
        .password_file_made_at_ms
        .is_some());
    drop(store);
    assert!(vault.output(&["verify-audit"]).status.success());
}

#[test]
fn recovery_create_to_write_failure_leaves_the_previous_key_wrap_and_audit() {
    let vault = Vault::initialized("create-to-failed-write");
    let (exit, screen) = vault.terminal(CREATE);
    assert_eq!(exit, Some(0));
    let (old, old_id) = recovery_output(&screen, None, false);
    let wrap = vault.wrap_path();
    let old_wrap = fs::read(&wrap).unwrap();
    let obsolete = wrap.with_file_name("master-key.0000000000000000.wrapped");
    fs::copy(&wrap, &obsolete).unwrap();
    let (rows, audit) = (vault.rows(), vault.audit());
    let password = Secret::new("offline test password".into());
    let parent = vault.root.join("out");
    let moved = vault.root.join("moved");
    fs::create_dir(&parent).unwrap();
    let dest = parent.join("key.ckrec");
    let (exit, screen, stdout) = vault.create_to(REPLACE, &dest, &password, |step| {
        if step == 1 {
            // The path has passed preflight, but creating a file there must now fail.
            fs::rename(&parent, &moved).unwrap();
            fs::File::create(&parent).unwrap();
        }
    });
    assert_eq!(exit, Some(27));
    assert!(screen.expose().contains("no new recovery key was kept"));
    assert!(stdout.is_empty());
    assert!(!dest.exists());
    assert!(!moved.join("key.ckrec").exists());
    assert!(
        vault.rows() == rows,
        "file write failure changed recovery rows"
    );
    assert!(vault.audit() == audit);
    assert_eq!(fs::read(wrap).unwrap(), old_wrap);
    assert_eq!(fs::read(obsolete).unwrap(), old_wrap);
    vault.assert_keeps(&old, &old_id);
}

#[derive(Clone, Copy)]
enum Unfinished {
    OpenableWithInconclusiveRead,
    Unopenable,
}

impl Unfinished {
    const BOTH: [Self; 2] = [Self::OpenableWithInconclusiveRead, Self::Unopenable];

    fn label(self) -> &'static str {
        match self {
            Self::OpenableWithInconclusiveRead => "inconclusive",
            Self::Unopenable => "unopenable",
        }
    }

    fn diagnostic(self) -> &'static str {
        match self {
            Self::OpenableWithInconclusiveRead => "recovery maintenance failed: fix space or permissions on recovery/ and restart the vault module",
            Self::Unopenable => "recovery maintenance failed: a recovery key change is unfinished: stop the vault module and run ck auth recovery-key create --replace --discard-pending",
        }
    }

    fn arrange(self, vault: &Vault) -> (RecoveryKey, RecoveryKey, PathBuf) {
        let kept = RecoveryKey::new([0x51; 32]);
        let pending = RecoveryKey::new([0x52; 32]);
        let store = vault.store();
        store
            .stage_recovery_key(RecoveryChange::Created, &kept)
            .unwrap();
        store.publish_recovery_wrap(&vault.data, &kept).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        store
            .stage_recovery_key(RecoveryChange::Replaced, &pending)
            .unwrap();
        store.publish_recovery_wrap(&vault.data, &pending).unwrap();
        drop(store);

        assert!(vault.wrap_opens(&pending));
        let current = vault.wrap_path();
        let obsolete = current.with_file_name("master-key.0000000000000000.wrapped");
        fs::copy(&current, &obsolete).unwrap();
        match self {
            Self::OpenableWithInconclusiveRead => {
                // The exact name now has a symlink, which the reader treats as an
                // inconclusive I/O error. Durable replacement can still publish there.
                fs::remove_file(&current).unwrap();
                symlink(&obsolete, &current).unwrap();
                assert!(
                    recovery::read_pending_recovery_key(&vault.read_only(), &vault.master())
                        .unwrap()
                        .is_some()
                );
                assert!(recovery::read_wrap_file(&vault.data, vault.master().key_id()).is_err());
            }
            Self::Unopenable => {
                vault.connection().execute("UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key_pending'", []).unwrap();
                assert!(
                    recovery::read_pending_recovery_key(&vault.read_only(), &vault.master())
                        .is_err()
                );
            }
        }
        (kept, pending, obsolete)
    }
}

#[test]
fn recovery_create_refuses_unfinished_changes_and_discard_needs_a_terminal_before_writing() {
    for kind in Unfinished::BOTH {
        let vault = Vault::initialized(kind.label());
        let (old, _, obsolete) = kind.arrange(&vault);
        let rows = vault.rows();
        let audit = vault.audit();
        let wrap = vault.wrap_path();
        let current_bytes = fs::read(&wrap).unwrap();
        let current_link = fs::read_link(&wrap).ok();
        let obsolete_bytes = fs::read(&obsolete).unwrap();
        let status = vault.status();
        assert!(status.contains(&format!(
            "recovery key id {}",
            recovery::recovery_key_id(&old)
        )));
        assert!(status.contains("recovery key change unfinished:"));
        assert!(status.contains("ck auth recovery-key create --replace --discard-pending"));
        if matches!(kind, Unfinished::OpenableWithInconclusiveRead) {
            assert!(status.contains("recovery wrap unreadable for the current master key"));
            assert!(!status.contains("recovery wrap missing"));
        }

        // Snapshot a cleanly closed store after the earlier read-only inspection.
        drop(open_sqlite(&vault.descriptor()).unwrap());
        let prior = vault.persisted_bytes();
        for args in [CREATE, REPLACE] {
            let (exit, screen) = vault.terminal(args);
            assert_eq!(exit, Some(26));
            assert!(screen
                .expose()
                .contains("refused: recovery_change_unfinished"));
            assert!(screen.expose().lines().any(|line| line == "a recovery key change is unfinished: run ck auth recovery-key create --replace --discard-pending"));
        }
        assert_refusal(vault.output(DISCARD), 10, "needs_terminal");
        assert!(vault.persisted_bytes() == prior);
        assert!(vault.rows() == rows);
        assert!(vault.audit() == audit);
        assert!(fs::read(&wrap).unwrap() == current_bytes);
        assert_eq!(fs::read_link(&wrap).ok(), current_link);
        assert!(fs::read(&obsolete).unwrap() == obsolete_bytes);
    }
}

#[test]
fn recovery_create_repairs_the_confirmed_wrap_before_pending_delete_and_new_words() {
    for kind in Unfinished::BOTH {
        for (verb, row) in [("DELETE", "OLD"), ("INSERT", "NEW")] {
            let vault = Vault::initialized(&format!("{}-{verb}", kind.label()));
            let (old, pending, obsolete) = kind.arrange(&vault);
            let confirmed_and_pending = vault.rows();
            let audit = vault.audit();
            vault
                .connection()
                .execute_batch(&format!(
                    "CREATE TRIGGER cut BEFORE {verb} ON vault_secrets \
                 WHEN {row}.name = 'recovery_key_pending' \
                 BEGIN SELECT RAISE(ABORT, 'recovery test cut'); END;"
                ))
                .unwrap();
            let (exit, screen) = vault.terminal(DISCARD);
            assert_eq!(exit, Some(1));
            let expected = if verb == "DELETE" {
                "error: could not repair the unfinished recovery key change"
            } else {
                "error: could not stage the recovery key change"
            };
            // Neither cut has reached the step that writes words or a public id.
            assert!(screen.expose().lines().eq([kind.diagnostic(), expected]));
            let after_audit = vault.audit();
            if verb == "DELETE" {
                assert!(vault.rows() == confirmed_and_pending);
                assert!(after_audit == audit);
            } else {
                assert!(!recovery::has_pending_recovery_key(&vault.read_only()).unwrap());
                assert!(vault.rows().into_iter().eq(confirmed_and_pending
                    .into_iter()
                    .filter(|(name, _, _)| name != "recovery_key_pending")));
                let (discarded, prior) = after_audit.split_last().unwrap();
                assert!(prior == audit);
                assert_eq!(discarded.op, AuditOp::RecoveryKeyChangeDiscarded.as_str());
                assert_eq!(discarded.actor, "offline-cli");
                assert!(discarded.payload_hash.is_none());
            }
            assert!(
                obsolete.exists(),
                "pruning is after successful confirmation"
            );
            assert!(vault.wrap_opens(&old));
            assert!(!vault.wrap_opens(&pending));
        }

        let vault = Vault::initialized(&format!("{}-success", kind.label()));
        let (old, _, obsolete) = kind.arrange(&vault);
        let (exit, screen) = vault.terminal(DISCARD);
        assert_eq!(exit, Some(0));
        let (key, id) = recovery_output(&screen, Some(kind.diagnostic()), true);
        vault.assert_keeps(&key, &id);
        assert!(!vault.wrap_opens(&old));
        assert!(!obsolete.exists());
        assert_eq!(
            vault.audit().last().unwrap().op,
            AuditOp::RecoveryKeyReplaced.as_str()
        );
    }
}

#[test]
fn recovery_create_and_other_offline_admin_opens_heal_before_refusing_the_command() {
    for args in [CREATE, &["remove", "--id", "apikey:absent"]] {
        let vault = Vault::initialized(args[0]);
        let key = RecoveryKey::new([0x53; 32]);
        let store = vault.store();
        store
            .stage_recovery_key(RecoveryChange::Imported, &key)
            .unwrap();
        store.publish_recovery_wrap(&vault.data, &key).unwrap();
        drop(store);

        if args == CREATE {
            let (exit, screen) = vault.terminal(args);
            assert_eq!(exit, Some(11));
            assert!(screen.expose().contains("refused: recovery_key_exists"));
        } else {
            let out = vault.output(args);
            assert_eq!(out.status.code(), Some(1));
            assert!(out.stdout.is_empty());
        }
        let id = recovery::recovery_key_id(&key);
        vault.assert_keeps(&key, &id);
        let audit = vault.audit();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].op, AuditOp::RecoveryKeyImported.as_str());
        assert_eq!(audit[0].actor, "offline-cli");
        assert_eq!(audit[0].payload_hash.as_deref(), Some(id.as_str()));
    }
}

const PERSON_INSTRUCTION: &str = "Write these words on paper and keep them somewhere safe. \
    Anyone who has them can open your vault, and they won't be shown again.";
/// Columns of the person form's word grid start this many characters apart.
const PERSON_COLUMN_STRIDE: usize = 14;

/// Read the person form up to the key id. The 24 words must be numbered down four
/// columns of six, with every column starting at the same offset on each row. Lines
/// are compared with `assert!` so a failure never prints the words.
fn person_key<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
    heading: &str,
) -> (RecoveryKey, String) {
    assert!(lines.next() == Some(heading), "missing person heading");
    assert!(lines.next() == Some(""));
    let mut words = vec![""; 24];
    for row in 0..6 {
        let line = lines.next().expect("missing word row");
        assert!(line.starts_with("  "), "word rows are indented");
        for column in 0..4 {
            let number = column * 6 + row + 1;
            let start = 2 + column * PERSON_COLUMN_STRIDE;
            assert!(
                line.get(start..start + 3) == Some(format!("{number:>2} ").as_str()),
                "word {number} is not numbered down its column"
            );
            let word = line[start + 3..].split(' ').next().unwrap();
            assert!(!word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase()));
            let end = start + 3 + word.len();
            if column < 3 {
                // Padding and the gap fill the rest of the column.
                assert!(line
                    .get(end..start + PERSON_COLUMN_STRIDE)
                    .is_some_and(|gap| !gap.is_empty() && gap.bytes().all(|b| b == b' ')));
            } else {
                assert!(line.len() == end, "trailing text after the last column");
            }
            words[number - 1] = word;
        }
    }
    let words = Secret::new(words.join(" "));
    let key = recovery::read_words(|line| {
        line.push_str(words.expose());
        Ok(words.expose().len())
    })
    .expect("the words must decode");
    let id = recovery::recovery_key_id(&key);
    assert!(lines.next() == Some(""));
    assert!(lines
        .next()
        .is_some_and(|line| line == format!("Key ID: {id}")));
    assert!(lines.next() == Some(PERSON_INSTRUCTION));
    (key, id)
}

#[test]
fn recovery_create_person_form_shows_numbered_words_then_saved() {
    let vault = Vault::initialized("person-create");
    let (exit, screen) = vault.person(CREATE);
    assert_eq!(exit, Some(0));
    let mut lines = screen.expose().lines();
    let (old, old_id) = person_key(&mut lines, "Your recovery key: 24 words");
    assert!(lines.next() == Some("Saved. These words now recover this vault's key."));
    assert!(lines.next().is_none(), "unexpected extra terminal output");
    vault.assert_keeps(&old, &old_id);

    let (exit, screen) = vault.person(REPLACE);
    assert_eq!(exit, Some(0));
    let mut lines = screen.expose().lines();
    let (new, id) = person_key(&mut lines, "Your new recovery key: 24 words");
    assert!(lines.next() == Some("Saved. These words replace your old recovery key."));
    assert!(lines.eq([
        "If you use the cloud backup, keep the old words for one more day: it",
        "opens with them until it has taken the new key. Then the new words open",
        "all of its backups, the older ones too.",
        "A copy of the vault that you made yourself before this change still",
        "opens with the old words.",
    ]));
    assert_ne!(id, old_id);
    vault.assert_keeps(&new, &id);
    assert!(!vault.wrap_opens(&old));
}

#[test]
fn recovery_create_to_keeps_the_file_and_pending_change_when_export_audit_fails() {
    let vault = Vault::initialized("create-to-audit-failure");
    vault
        .connection()
        .execute_batch(
            "CREATE TRIGGER cut BEFORE INSERT ON audit_log \
         WHEN NEW.op = 'recovery_key_exported' \
         BEGIN SELECT RAISE(ABORT, 'recovery export audit failure'); END;",
        )
        .unwrap();
    let dest = vault.root.join("save.ckrec");
    let password = Secret::new("offline test password".into());
    let (exit, screen, stdout) = vault.create_to(CREATE, &dest, &password, |_| {});
    assert_eq!(exit, Some(45));
    assert!(stdout.is_empty());
    let key = recovery::read_export_file(&dest)
        .unwrap()
        .open(&password)
        .unwrap();
    let id = recovery::recovery_key_id(&key);
    assert!(screen.expose().contains(&format!(
        "Keep the file at {} (recovery key {id})",
        recovery_destination::printed_destination(&dest).display()
    )));
    assert!(vault.wrap_opens(&key));
    let status = recovery::read_status(&vault.data).unwrap();
    assert!(status.change_pending);
    assert!(status.key_id.is_none());
    assert!(
        vault.audit().is_empty(),
        "the failed export row must roll back the keep row"
    );

    vault
        .connection()
        .execute_batch("DROP TRIGGER cut")
        .unwrap();
    let (exit, _) = vault.person(CREATE);
    assert_eq!(
        exit,
        Some(11),
        "the next offline open heals before checking for an existing key"
    );
    vault.assert_keeps(&key, &id);
    let audit = vault.audit();
    assert_eq!(audit.len(), 1, "heal must not claim the file was made");
    assert_eq!(audit[0].op, AuditOp::RecoveryKeyCreated.as_str());
}

fn refuse_confirmation(vault: &Vault) {
    // Confirming deletes the pending row, so this makes the commit fail after the
    // words are shown and the wrap is published.
    vault
        .connection()
        .execute_batch(
            "CREATE TRIGGER cut BEFORE DELETE ON vault_secrets \
             WHEN OLD.name = 'recovery_key_pending' \
             BEGIN SELECT RAISE(ABORT, 'recovery test cut'); END;",
        )
        .unwrap();
}

#[test]
fn recovery_create_person_form_says_keep_words_after_published_confirm_failure() {
    let vault = Vault::initialized("person-confirm-failure");
    refuse_confirmation(&vault);
    let (exit, screen) = vault.person(CREATE);
    let mut lines = screen.expose().lines();
    let (key, id) = person_key(&mut lines, "Your recovery key: 24 words");
    assert!(!screen.expose().contains("Throw these words away"));
    assert!(
        !screen.expose().contains("Saved."),
        "a failed confirmation printed a success line"
    );
    assert!(!lines.clone().any(|line| line.starts_with("done ")));
    assert_eq!(exit, Some(45));
    assert!(lines.any(|line| line.contains(&format!("Keep these words (recovery key {id})"))));
    let status = recovery::read_status(&vault.data).unwrap();
    assert!(status.change_pending);
    assert!(status.key_id.is_none());
    assert!(vault.wrap_opens(&key));

    vault
        .connection()
        .execute_batch("DROP TRIGGER cut")
        .unwrap();
    let (exit, _) = vault.person(CREATE);
    assert_eq!(exit, Some(11));
    vault.assert_keeps(&key, &id);
}

#[test]
fn recovery_create_lines_form_propagates_published_confirm_failure() {
    let vault = Vault::initialized("lines-confirm-failure");
    refuse_confirmation(&vault);
    let (exit, screen) = vault.terminal(CREATE);
    assert_eq!(exit, Some(1));
    let mut lines = screen.expose().lines().skip(2);
    let (key, _) = shown_key(&mut lines);
    assert!(lines.eq(["error: could not confirm the recovery key change"]));
    assert!(vault.wrap_opens(&key));
}

#[test]
fn recovery_create_person_form_says_not_saved_when_wrap_is_not_published() {
    let vault = Vault::initialized("person-publish-failure");
    let wrap = vault.wrap_path();
    let folder = wrap.parent().unwrap();
    fs::create_dir(folder).unwrap();
    fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
    // The writer cannot remove a directory at its temporary file name to publish the wrap.
    let name = wrap.file_name().unwrap().to_str().unwrap();
    fs::create_dir(folder.join(format!(".{name}.tmp"))).unwrap();
    let (exit, screen) = vault.person(CREATE);
    assert_eq!(exit, Some(1));
    let mut lines = screen.expose().lines();
    person_key(&mut lines, "Your recovery key: 24 words");
    assert!(
        lines.eq(["Not saved: could not publish the master key wrap. \
        Throw these words away and run the command again."])
    );
    assert!(!wrap.exists());
}

#[test]
fn recovery_create_accepts_only_lines_as_its_format() {
    let vault = Vault::new("format");
    let output = vault.output(&["recovery-key", "create", "--format", "json"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--format accepts only lines"));
    assert!(!vault.data.exists());
}
