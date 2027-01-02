#![cfg(unix)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use cortexkit_store::{acquire_store_lease, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{
        self, recover::RecoveryPreflight, RecoveryChange, RecoveryChangeActor, RecoveryKey,
    },
    resolver::{KeySlot, KeySource},
    secret::Secret,
    store::{EncryptedStore, AUDIT_KEY_SECRET_NAME},
    test_support::TestTempDir,
    usable::open_store_read_only,
    MasterKey,
};
use rusqlite::{types::Value, Connection};
use std::{
    ffi::OsString,
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::SystemTime,
};

const WORDS_PROMPT: &str = "Recovery words (hidden): ";
const FILE_PROMPT: &str = "Recovery file password (hidden): ";

struct Vault {
    root: TestTempDir,
    data: PathBuf,
    key_path: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("recover-preflight-{label}-{}", std::process::id()));
        let absolute = root.canonicalize().unwrap();
        Self {
            data: absolute.join("vault"),
            key_path: absolute.join("master.key"),
            root,
        }
    }

    fn initialized(label: &str) -> Self {
        let vault = Self::new(label).initialize();
        fs::write(
            vault.data.join("key-source"),
            b"version:1\nfile:/nonexistent/old\n",
        )
        .unwrap();
        vault
    }

    fn initialize(self) -> Self {
        let sqlite = credentials_core::test_support::open_ready_sqlite(&self.descriptor()).unwrap();
        let master = master_key();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = EncryptedStore::open(sqlite, master).unwrap();
        let key = recovery_key();
        store
            .stage_recovery_key(RecoveryChange::Created, &key)
            .unwrap();
        store.publish_recovery_wrap(&self.data, &key).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        drop(store);
        self
    }

    fn db(&self) -> PathBuf {
        self.data.join("store.db")
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.db().to_str().unwrap().into(),
            },
        }
    }

    fn wrap(&self) -> PathBuf {
        self.data.join("recovery").join(format!(
            "master-key.{}.wrapped",
            master_key().key_id().to_hex()
        ))
    }

    fn set_slot(&self, slot: KeySlot, key: &MasterKey) {
        KeySource::OperatorPath {
            path: self.key_path.clone(),
        }
        .backend()
        .store_slot(&self.data, slot, key)
        .unwrap();
    }

    fn command(&self, path: &Path) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .arg("recover")
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--key-path")
            .arg(path);
        command
    }

    fn output(&self, flags: &[&str]) -> Output {
        self.command(&self.key_path).args(flags).output().unwrap()
    }

    fn terminal(&self, flags: &[&str], steps: &[(&str, &[u8], bool)]) -> TerminalOutput {
        let capture = self.root.join("stdout");
        let child = self.command(&self.key_path);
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
                "recover-test",
            ])
            .arg(&capture)
            .arg(child.get_program())
            .args(child.get_args())
            .args(flags);
        let (status, screen) = terminal_cli::run(shell, steps);
        TerminalOutput {
            exit: status.code(),
            screen: Secret::new(screen),
            stdout: Secret::new(fs::read_to_string(capture).unwrap()),
        }
    }

    fn words(&self, key: &RecoveryKey) -> TerminalOutput {
        let mut words = Secret::new(recovery::encode_words(key).expose().to_owned()).into_inner();
        words.push('\n');
        let terminal = self.terminal(&[], &[(WORDS_PROMPT, words.as_bytes(), true)]);
        assert!(
            !terminal.screen.expose().contains(words.trim()),
            "recover echoed the words"
        );
        terminal
    }

    fn snapshot(&self) -> Snapshot {
        let names = |dir: &Path| {
            let mut names: Vec<_> = fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let folder = self.data.join("recovery");
        let vault_names = names(&self.data);
        let wrap_names = if folder.is_dir() {
            names(&folder)
        } else {
            Vec::new()
        };

        // The lease record itself is allowed to change; the store and custody files are not.
        let paths = ["store.db", "store.db-wal", "store.db-shm", "key-source"]
            .map(|name| self.data.join(name));
        let files = paths
            .into_iter()
            .chain(wrap_names.iter().map(|name| folder.join(name)))
            .filter(|path| path.is_file())
            .map(|path| {
                let metadata = fs::metadata(&path).unwrap();
                (
                    path.clone(),
                    metadata.len(),
                    metadata.modified().unwrap(),
                    fs::read(path).unwrap(),
                )
            })
            .collect();
        let slots = [
            self.key_path.clone(),
            self.key_path.with_extension("key.next"),
        ]
        .map(|path| path.is_file().then(|| fs::read(path).unwrap()));
        Snapshot {
            vault_names,
            wrap_names,
            files,
            slots: Secret::new(slots),
            rows: self.read_rows(),
        }
    }

    fn read_rows(&self) -> Vec<(String, Vec<Vec<Value>>)> {
        // Inspect the same bytes via read-only SQLite on a throwaway copy: the observer
        // must not create the very sidecar files the command is forbidden to create.
        let scratch = self.root.join("observer");
        fs::create_dir(&scratch).unwrap();
        for name in ["store.db", "store.db-wal"] {
            if self.data.join(name).is_file() {
                fs::copy(self.data.join(name), scratch.join(name)).unwrap();
            }
        }
        let conn = open_store_read_only(&scratch.join("store.db")).unwrap();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let rows = tables
            .into_iter()
            .map(|table| {
                let sql = format!("SELECT * FROM \"{}\"", table.replace('"', "\"\""));
                let mut stmt = conn.prepare(&sql).unwrap();
                let columns = stmt.column_count();
                let rows = stmt
                    .query_map([], |row| {
                        (0..columns).map(|column| row.get(column)).collect()
                    })
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                (table, rows)
            })
            .collect();
        drop(conn);
        fs::remove_dir_all(scratch).unwrap();
        rows
    }
}

struct Snapshot {
    vault_names: Vec<OsString>,
    wrap_names: Vec<OsString>,
    files: Vec<(PathBuf, u64, SystemTime, Vec<u8>)>,
    slots: Secret<[Option<Vec<u8>>; 2]>,
    rows: Vec<(String, Vec<Vec<Value>>)>,
}

impl Snapshot {
    fn assert_unchanged(self, before: &Self) {
        assert_eq!(
            self.vault_names, before.vault_names,
            "vault directory entries changed"
        );
        assert_eq!(
            self.wrap_names, before.wrap_names,
            "recovery directory entries changed"
        );
        assert!(
            self.files == before.files,
            "vault file size, mtime or bytes changed"
        );
        assert!(
            self.slots.expose() == before.slots.expose(),
            "custody slots changed"
        );
        assert!(self.rows == before.rows, "SQLite rows changed");
    }
}

fn master_key() -> MasterKey {
    MasterKey::from_bytes([0x61; 32])
}

fn recovery_key() -> RecoveryKey {
    RecoveryKey::new([0x43; 32])
}

struct TerminalOutput {
    exit: Option<i32>,
    screen: Secret<String>,
    stdout: Secret<String>,
}

impl TerminalOutput {
    fn lines(&self) -> Vec<&str> {
        self.screen
            .expose()
            .lines()
            .map(str::trim_end)
            .filter(|line| {
                !line.is_empty()
                    && *line != WORDS_PROMPT.trim_end()
                    && *line != FILE_PROMPT.trim_end()
            })
            .collect()
    }

    fn line(&self, exit: i32, expected: &str) {
        assert_eq!(self.exit, Some(exit), "unexpected exit for {expected}");
        assert!(
            self.lines() == [expected],
            "unexpected terminal output for {expected}"
        );
    }

    fn refused(&self, exit: i32, code: &str) {
        assert!(self.stdout.expose().is_empty(), "refusal wrote to stdout");
        self.line(exit, &format!("refused: {code}"));
    }

    /// A refusal that also says what to do, in the line after it.
    fn refused_with(&self, exit: i32, code: &str, advice: &str) {
        assert!(self.stdout.expose().is_empty(), "refusal wrote to stdout");
        assert_eq!(self.exit, Some(exit), "unexpected exit for {code}");
        let lines = self.lines();
        assert_eq!(lines.len(), 2, "unexpected terminal output for {code}");
        assert_eq!(lines[0], format!("refused: {code}"));
        assert!(lines[1].contains(advice), "missing advice for {code}");
    }

    fn recovered(&self, verb: &str) {
        assert_eq!(self.exit, Some(0));
        assert!(
            *self.stdout.expose() == format!("{verb} {}\n", master_key().key_id().to_hex()),
            "unexpected recovery stdout"
        );
    }

    fn no_prompt(&self) {
        assert!(!self.screen.expose().contains(WORDS_PROMPT));
        assert!(!self.screen.expose().contains(FILE_PROMPT));
    }
}

fn refused(output: Output, exit: i32, code: &str) {
    assert_eq!(output.status.code(), Some(exit));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr)
        .lines()
        .eq([format!("refused: {code}")]));
}

mod words_stdin {
    use super::*;
    use std::{fs::File, io::Write, process::Stdio};

    fn home(vault: &Vault) -> PathBuf {
        vault.root.join("home")
    }

    fn usual_vault(label: &str) -> Vault {
        let mut vault = Vault::new(label);
        vault.data = home(&vault).join("share/cortexkit/claustrum");
        vault
    }

    fn command(vault: &Vault) -> Command {
        let mut cli = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate_in(&mut cli, &home(vault));
        cli.args(["recover", "--words-stdin"])
            .stderr(Stdio::piped());
        cli
    }

    fn pipe(cli: &mut Command, input: &[u8]) -> Output {
        let mut child = cli
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    #[test]
    fn rejects_combinations_before_looking_for_a_store() {
        let vault = usual_vault("words-combined");
        let out = command(&vault).arg("--from-backup").output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        let says = "error: --words-stdin must be used alone with `ck auth recover`, or with \
                    --password-stdin\n";
        assert!(out.stderr == says.as_bytes());
        assert!(!vault.data.exists());
    }

    #[test]
    fn refuses_terminal_stdin_without_prompting() {
        let vault = usual_vault("words-terminal");
        let (status, screen) = terminal_cli::run(command(&vault), &[]);
        assert_eq!(status.code(), Some(1));
        assert!(
            screen.trim_end()
                == "error: --words-stdin reads from a pipe; leave it out to type the words here"
        );
        assert!(!vault.data.exists());
    }

    #[test]
    fn checks_store_and_lease_before_reading_and_keeps_io_failure_distinct() {
        let vault = usual_vault("words-preflight");
        // A directory descriptor makes a read fail rather than returning EOF.
        let unreadable = |vault: &Vault| {
            command(vault)
                .stdin(File::open(home(vault)).unwrap())
                .output()
                .unwrap()
        };
        refused(unreadable(&vault), 18, "recovery_store_unreadable");
        assert!(!vault.data.exists());

        let vault = vault.initialize();
        let lease = acquire_store_lease(&vault.descriptor()).unwrap();
        let before = vault.snapshot();
        let busy = unreadable(&vault);
        assert_eq!(busy.status.code(), Some(3));
        assert!(busy.stdout.is_empty());
        drop(lease);
        let io = unreadable(&vault);
        assert_eq!(io.status.code(), Some(1));
        assert!(io.stdout.is_empty());
        assert!(io.stderr == b"error: could not read recovery words from stdin\n");
        vault.snapshot().assert_unchanged(&before);
    }

    #[test]
    fn rejects_wrong_malformed_extra_and_oversize_words_without_writing() {
        let vault = usual_vault("words-invalid").initialize();
        let before = vault.snapshot();
        let words = recovery::encode_words(&recovery_key());
        let wrong_words = recovery::encode_words(&RecoveryKey::new([0x42; 32]));
        let extra_word = Secret::new(format!("{}\nextra\n", words.expose()));
        let oversize = Secret::new(format!("{:>4095}\r\n", words.expose()));
        for input in [
            wrong_words.expose().as_bytes(),
            b"",
            b"\xff",
            b"not enough words\n",
            extra_word.expose().as_bytes(),
            oversize.expose().as_bytes(),
        ] {
            refused(
                pipe(&mut command(&vault), input),
                13,
                "recovery_input_invalid",
            );
            vault.snapshot().assert_unchanged(&before);
        }
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use credentials_core::{
            contract::{keychain_service_for, KEYCHAIN_ACCOUNT_CURRENT},
            resolver::{read_key_source, MasterKeyStore, SystemCredential},
        };
        use rustix::fs::{memfd_create, MemfdFlags};
        use std::time::Duration;

        fn stand_in(vault: &Vault) -> PathBuf {
            let program = vault.root.join("systemd-creds");
            let service = keychain_service_for(&vault.data).unwrap().replace(':', "-");
            let scope = format!("{service}.{KEYCHAIN_ACCOUNT_CURRENT}");
            // Only a sentinel reaches a credential file. The random trial key lives in
            // the anonymous descriptor inherited from this test, not in a scratch file.
            let shim = format!(
                r#"#!/bin/sh
[ "$#" = 5 ] && [ "$2 $4 $5" = '--user - -' ] || exit 1
case "$3" in --name=*) name=${{3#--name=}} ;; *) exit 1 ;; esac
scope='{scope}'
if [ "$name" = "$scope" ]; then
    fixture_key() {{
        printf '%s\n' "$scope"
        i=0
        while [ "$i" -lt 32 ]; do printf 61; i=$((i + 1)); done
        printf '\n'
    }}
    exec 4<&0
    case "$1" in
        encrypt) fixture_key | cmp -s - /proc/self/fd/4 || exit 1
                 printf 'VaultFixture\n' ;;
        decrypt) printf 'VaultFixture\n' | cmp -s - /proc/self/fd/4 || exit 1
                 fixture_key ;;
        *) exit 1 ;;
    esac
else
    [ "${{#name}}" -eq "${{#scope}}" ] && [ "${{name##*.}}" = '{KEYCHAIN_ACCOUNT_CURRENT}' ] || exit 1
    trial=/proc/self/fd/3
    [ -f "$trial" ] || exit 1
    case "$1" in
        encrypt) size=$((${{#name}} + 66))
                 dd bs=1 count=$((size + 1)) status=none >"$trial" || exit 1
                 [ "$(wc -c <"$trial")" -eq "$size" ] || exit 1
                 printf 'TrialFixture\n' ;;
        decrypt) exec 4<&0
                 printf 'TrialFixture\n' | cmp -s - /proc/self/fd/4 || exit 1
                 read -r sealed_scope <"$trial" && [ "$sealed_scope" = "$name" ] || exit 1
                 cat "$trial" ;;
        *) exit 1 ;;
    esac
fi
"#
            );
            fs::write(&program, shim).unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
            program
        }

        #[test]
        fn recovers_a_stopped_vault_from_the_pipe_and_reopens_it() {
            let vault = usual_vault("words-success").initialize();
            let systemd = stand_in(&vault);
            let backend = SystemCredential::with_program(&systemd, Duration::from_secs(10));
            assert!(backend
                .load_slot(&vault.data, KeySlot::Current)
                .unwrap()
                .is_none());

            let words = recovery::encode_words(&recovery_key());
            let at_limit = Secret::new(format!("{:>4094}\r\n", words.expose()));
            let trial = memfd_create("recovery-custody-trial", MemfdFlags::CLOEXEC).unwrap();
            let recover = command(&vault);
            let mut cli = Command::new("/bin/sh");
            isolated_cli::isolate_in(&mut cli, &home(&vault));
            // Transfer the anonymous descriptor to the child without inheriting it in any
            // other test. The shell moves it out of stderr before running ck-auth.
            cli.args(["-c", "exec 3>&2 2>&1; exec \"$@\"", "recover-test"])
                .arg(recover.get_program())
                .args(recover.get_args())
                .env(isolated_cli::SYSTEMD_CREDS, &systemd)
                .stderr(Stdio::from(trial));
            let outcome = pipe(&mut cli, at_limit.expose().as_bytes());
            assert_eq!(outcome.status.code(), Some(0));
            let id = master_key().key_id().to_hex();
            assert!(outcome.stdout == format!("recovered {id}\n").as_bytes());
            assert_eq!(
                read_key_source(&vault.data).unwrap(),
                Some(KeySource::SystemCredential)
            );

            let key = backend
                .load_slot(&vault.data, KeySlot::Current)
                .unwrap()
                .unwrap();
            assert_eq!(key.key_id(), master_key().key_id());
            let sqlite =
                credentials_core::test_support::open_ready_sqlite(&vault.descriptor()).unwrap();
            let store = EncryptedStore::open(sqlite, key).unwrap();
            assert!(store
                .confirmed_recovery_key_matches(&recovery_key())
                .unwrap());
            drop(store);

            // EOF with no trailing newline is accepted too, and the recovered vault stays openable.
            let outcome = pipe(
                command(&vault).env(isolated_cli::SYSTEMD_CREDS, &systemd),
                words.expose().as_bytes(),
            );
            assert_eq!(outcome.status.code(), Some(0));
            assert!(outcome.stdout == format!("already_recovered {id}\n").as_bytes());
            assert!(outcome.stderr.is_empty());
        }
    }
}

#[test]
fn recover_preflight_reads_db_only_without_creating_sidecars() {
    let vault = Vault::initialized("db-only");
    assert!(!vault.data.join("store.db-wal").exists());
    assert!(!vault.data.join("store.db-shm").exists());
    let before = vault.snapshot();
    let verified = RecoveryPreflight::open(&vault.descriptor())
        .and_then(|preflight| preflight.authenticate(recovery_key()))
        .unwrap();
    assert_eq!(verified.key_id(), master_key().key_id());
    drop(verified);
    vault.snapshot().assert_unchanged(&before);
}

#[test]
fn recover_preflight_reads_latest_wal_row_without_creating_shm() {
    eprintln!("bundled SQLite {}", rusqlite::version());
    let original = Vault::initialized("wal-original");
    let db = Connection::open(original.db()).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
        .unwrap();
    let update_id = "UPDATE vault_secrets SET key_id=?1 WHERE name=?2";
    assert_eq!(
        db.execute(update_id, ["0000000000000000", AUDIT_KEY_SECRET_NAME])
            .unwrap(),
        1
    );
    db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
    assert_eq!(
        db.execute(
            update_id,
            [
                master_key().key_id().to_hex().as_str(),
                AUDIT_KEY_SECRET_NAME
            ]
        )
        .unwrap(),
        1
    );

    // The checkpointed database alone points at an id with no wrap. Only the WAL
    // contains the real id whose wrap and audit envelope authenticate successfully.
    let copy = Vault::new("wal-copy");
    fs::create_dir_all(copy.wrap().parent().unwrap()).unwrap();
    let _ = fs::copy(original.wrap(), copy.wrap()).unwrap();
    drop(acquire_store_lease(&copy.descriptor()).unwrap());
    for name in ["store.db", "store.db-wal"] {
        fs::copy(original.data.join(name), copy.data.join(name)).unwrap();
    }
    assert!(!copy.data.join("store.db-shm").exists());
    let before = copy.snapshot();
    let verified = RecoveryPreflight::open(&copy.descriptor())
        .and_then(|preflight| preflight.authenticate(recovery_key()))
        .unwrap();
    assert_eq!(verified.key_id(), master_key().key_id());
    drop(verified);
    copy.snapshot().assert_unchanged(&before);
}

#[test]
fn recover_preflight_checks_path_and_missing_store_before_the_lease() {
    let vault = Vault::new("no-store");
    fs::create_dir(&vault.data).unwrap();
    refused(vault.output(&[]), 18, "recovery_store_unreadable");
    assert_eq!(fs::read_dir(&vault.data).unwrap().count(), 0);
    assert!(!vault.key_path.exists());

    let vault = Vault::initialized("path-and-lease");
    let lease = acquire_store_lease(&vault.descriptor()).unwrap();
    let alias = vault.root.join("alias");
    symlink(vault.wrap().parent().unwrap(), &alias).unwrap();
    let path = alias.join("bad.key");
    let before = vault.snapshot();
    let output = vault.command(&path).output().unwrap();
    assert_eq!(output.status.code(), Some(4));
    assert!(output.stdout.is_empty());
    assert!(!path.exists());
    let output = vault.output(&[]);
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "error: Stop the vault first: ck module stop claustrum. Then run ck auth recover \
             --data-dir '{}' again, and start it with ck module start claustrum.\n",
            vault.data.display()
        )
    );
    drop(lease);
    vault.snapshot().assert_unchanged(&before);
}

#[test]
fn recover_preflight_checks_the_audit_row_and_wrap_before_prompting() {
    let vault = Vault::initialized("wrap-structure");
    let wrap = fs::read(vault.wrap()).unwrap();
    let mut bad_tag = wrap.clone();
    bad_tag[0] ^= 1;
    fs::remove_file(vault.wrap()).unwrap();
    for replacement in [None, Some(&wrap[1..]), Some(&bad_tag)] {
        if let Some(bytes) = replacement {
            fs::write(vault.wrap(), bytes).unwrap();
        }
        let before = vault.snapshot();
        let output = vault.terminal(&[], &[]);
        output.refused(16, "recovery_wrap_missing");
        output.no_prompt();
        vault.snapshot().assert_unchanged(&before);
    }

    fs::remove_file(vault.wrap()).unwrap();
    fs::create_dir(vault.wrap()).unwrap();
    let before = vault.snapshot();
    let output = vault.terminal(&[], &[]);
    output.refused(28, "recovery_wrap_unreadable");
    output.no_prompt();
    vault.snapshot().assert_unchanged(&before);

    Connection::open(vault.db())
        .unwrap()
        .execute(
            "DELETE FROM vault_secrets WHERE name=?1",
            [AUDIT_KEY_SECRET_NAME],
        )
        .unwrap();
    let before = vault.snapshot();
    let output = vault.terminal(&[], &[]);
    output.refused(18, "recovery_store_unreadable");
    output.no_prompt();
    vault.snapshot().assert_unchanged(&before);
}

#[test]
fn recover_preflight_refuses_bad_words_stale_wrap_and_unopenable_audit_key() {
    let vault = Vault::initialized("word-refusals");
    assert!(!vault.data.join("store.db-wal").exists());
    assert!(!vault.data.join("store.db-shm").exists());
    let before = vault.snapshot();
    let phrase = recovery::encode_words(&recovery_key());
    let bad_checksum = Secret::new(format!("{}\n", "abandon ".repeat(24)));
    let extra_word = Secret::new(format!("{} abandon\n", phrase.expose()));
    let unknown_word = Secret::new(format!(
        "unknownword {}\n",
        phrase.expose().split_once(' ').unwrap().1
    ));
    for words in [bad_checksum, extra_word, unknown_word] {
        vault
            .terminal(&[], &[(WORDS_PROMPT, words.expose().as_bytes(), true)])
            .refused_with(
                13,
                "recovery_input_invalid",
                "These aren't 24 valid recovery words. Check the spelling and the order of the \
                 words.",
            );
    }
    let kept_id = recovery::recovery_key_id(&recovery_key());
    let another = RecoveryKey::new([0x44; 32]);
    vault.words(&another).refused_with(
        13,
        "recovery_input_invalid",
        &format!(
            "These words belong to another recovery key. This vault needs the one with the ID \
             {kept_id}, which stands on your paper as Key ID."
        ),
    );
    vault.snapshot().assert_unchanged(&before);

    // An older store was put back and the vault hasn't started since: the store lists the
    // entered key, but only the newer one opens the vault.
    let kept_wrap = fs::read(vault.wrap()).unwrap();
    recovery::write_wrap_file(&vault.data, &another, &master_key()).unwrap();
    vault.words(&recovery_key()).refused_with(
        13,
        "recovery_input_invalid",
        "If you made a newer recovery key, use that one.",
    );
    fs::write(vault.wrap(), kept_wrap).unwrap();

    let original_wrap = fs::read(vault.wrap()).unwrap();
    let other = MasterKey::from_bytes([0x62; 32]);
    fs::write(
        vault.wrap(),
        recovery::seal_wrap_file(&recovery_key(), &other).unwrap(),
    )
    .unwrap();
    let before = vault.snapshot();
    vault
        .words(&recovery_key())
        .refused(17, "recovery_wrap_stale");
    vault.snapshot().assert_unchanged(&before);

    fs::write(vault.wrap(), original_wrap).unwrap();
    Connection::open(vault.db())
        .unwrap()
        .execute(
            "UPDATE vault_secrets SET envelope=x'00' WHERE name=?1",
            [AUDIT_KEY_SECRET_NAME],
        )
        .unwrap();
    let before = vault.snapshot();
    vault
        .words(&recovery_key())
        .refused(18, "recovery_store_unreadable");
    vault.snapshot().assert_unchanged(&before);
}

#[test]
fn recover_preflight_needs_terminal_before_checking_either_slot() {
    let vault = Vault::initialized("no-terminal");
    vault.set_slot(KeySlot::Current, &MasterKey::from_bytes([0x62; 32]));
    let before = vault.snapshot();
    refused(vault.output(&[]), 10, "needs_terminal");
    vault.snapshot().assert_unchanged(&before);
}

#[test]
fn recover_preflight_refuses_other_keys_in_either_slot_including_leftover_next() {
    let vault = Vault::initialized("slots");
    let other = MasterKey::from_bytes([0x62; 32]);
    vault.set_slot(KeySlot::Current, &other);
    let before = vault.snapshot();
    vault.words(&recovery_key()).refused_with(
        20,
        "key_store_occupied",
        "name a file that doesn't exist yet",
    );
    vault.snapshot().assert_unchanged(&before);

    vault.set_slot(KeySlot::Current, &master_key());
    vault.set_slot(KeySlot::Next, &other);
    let before = vault.snapshot();
    vault.words(&recovery_key()).refused_with(
        20,
        "key_store_occupied",
        "name a file that doesn't exist yet",
    );
    vault.snapshot().assert_unchanged(&before);

    let next = vault.key_path.with_extension("key.next");
    fs::set_permissions(&next, fs::Permissions::from_mode(0o644)).unwrap();
    let before = vault.snapshot();
    vault.words(&recovery_key()).refused_with(
        21,
        "key_store_unavailable",
        "check the folder and its permissions",
    );
    vault.snapshot().assert_unchanged(&before);

    fs::set_permissions(&next, fs::Permissions::from_mode(0o600)).unwrap();
    vault.set_slot(KeySlot::Next, &master_key());
    let before = vault.snapshot();
    vault.words(&recovery_key()).recovered("already_recovered");
    let after = vault.snapshot();
    assert!(after.rows == before.rows, "SQLite rows changed");
    assert!(
        after.slots.expose() == before.slots.expose(),
        "custody slots changed"
    );
    assert_eq!(
        fs::read_to_string(vault.data.join("key-source")).unwrap(),
        format!("version:1\nfile:{}\n", vault.key_path.display())
    );
    let before = vault.snapshot();
    vault.words(&recovery_key()).recovered("already_recovered");
    vault.snapshot().assert_unchanged(&before);
}

#[test]
fn recover_preflight_checks_export_structure_before_prompt_and_authenticates_the_payload() {
    let vault = Vault::initialized("export-input");
    let export = vault.root.join("export");
    let flags = ["--recovery-file", export.to_str().unwrap()];
    let before = vault.snapshot();
    refused(vault.output(&flags), 14, "recovery_file_invalid");

    let password = Secret::new(" a test passphrase ".into());
    let valid = recovery::seal_export_file(&recovery_key(), &password).unwrap();
    let mut tag = valid;
    tag[0] ^= 1;
    let mut parameters = valid;
    parameters[22] ^= 1;
    let mut extra_byte = valid.to_vec();
    extra_byte.push(0);
    for bad in [&tag[..], &parameters, &valid[1..], &extra_byte] {
        fs::write(&export, bad).unwrap();
        let output = vault.terminal(&flags, &[]);
        output.refused(14, "recovery_file_invalid");
        output.no_prompt();
        vault.snapshot().assert_unchanged(&before);
    }

    fs::write(&export, valid).unwrap();
    let bad = Secret::new(b"wrong passphrase\n".to_vec());
    vault
        .terminal(&flags, &[(FILE_PROMPT, bad.expose(), true)])
        .refused_with(
            13,
            "recovery_input_invalid",
            "This isn't the password of the recovery file, or the file is damaged.",
        );
    vault.snapshot().assert_unchanged(&before);

    let answer = Secret::new(format!("{}\n", password.expose()));
    // The v1 salt, nonce and ciphertext start at these offsets. Their corruption
    // must reach authentication rather than being treated as an invalid file shape.
    for offset in [35, 51, 75] {
        let mut modified = valid;
        modified[offset] ^= 1;
        fs::write(&export, modified).unwrap();
        vault
            .terminal(&flags, &[(FILE_PROMPT, answer.expose().as_bytes(), true)])
            .refused_with(13, "recovery_input_invalid", "or the file is damaged");
        vault.snapshot().assert_unchanged(&before);
    }
    let another = RecoveryKey::new([0x45; 32]);
    let of_another = recovery::seal_export_file(&another, &password).unwrap();
    fs::write(&export, of_another).unwrap();
    vault
        .terminal(&flags, &[(FILE_PROMPT, answer.expose().as_bytes(), true)])
        .refused_with(
            13,
            "recovery_input_invalid",
            "This file belongs to another recovery key. This vault needs the one with the ID ",
        );
    vault.snapshot().assert_unchanged(&before);
    fs::write(&export, valid).unwrap();
    vault
        .terminal(&flags, &[(FILE_PROMPT, answer.expose().as_bytes(), true)])
        .recovered("recovered");
    let backend = KeySource::OperatorPath {
        path: vault.key_path.clone(),
    }
    .backend();
    let installed = backend
        .load_slot(&vault.data, KeySlot::Current)
        .unwrap()
        .unwrap();
    assert_eq!(installed.key_id(), master_key().key_id());
    assert_eq!(
        fs::read_to_string(vault.data.join("key-source")).unwrap(),
        format!("version:1\nfile:{}\n", vault.key_path.display())
    );
}

#[test]
fn recover_preflight_help_and_usage_do_not_expose_misplaced_words() {
    let vault = Vault::new("help");
    let help = vault.output(&["--help"]);
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.starts_with("ck auth recover [--data-dir <folder>] [--key-path <file>]"));
    assert!(help.contains("--recovery-file <file>"));
    assert!(help.contains(
        "--from-backup can't finish yet: it needs a stopped vault, and Backup and\n\
         Restore needs a running one."
    ));
    assert!(help.contains("opens with ck auth recover --data-dir <folder>."));
    assert!(help.lines().all(|line| line.chars().count() <= 80));

    let misplaced = Secret::new("misplacedrecoveryword".to_string());
    let output = vault.output(&[misplaced.expose()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = Secret::new(String::from_utf8(output.stderr).unwrap());
    assert!(stderr
        .expose()
        .contains("unexpected argument at position 1"));
    assert!(!stderr.expose().contains(misplaced.expose()));
    assert!(!vault.data.exists());
}
