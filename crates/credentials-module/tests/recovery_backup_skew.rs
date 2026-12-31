#![cfg(unix)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    audit::AuditEntry,
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{
        self,
        lock_entry::{LockEntry, VerifiedLockEntry},
        lock_file::{seal_lock_file_with_id_for_test, write_lock_file},
        RecoveryChange, RecoveryKey, WrapRead,
    },
    resolver::{self, KeySource, ResolverConfig},
    secret::Secret,
    store::{read_audit_read_only, EncryptedStore},
    test_support::TestTempDir,
    MasterKey,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const WORDS_PROMPT: &str = "Recovery words (hidden): ";
const REPLACED_WARNING: &str = "these words were replaced earlier; they now protect future copies too; run ck auth recovery-key create --replace if they may be exposed";

struct Vault {
    root: TestTempDir,
    data: PathBuf,
    key_path: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("backup-skew-{label}-{}", std::process::id()));
        let path = root.canonicalize().unwrap();
        Self {
            data: path.join("vault"),
            key_path: path.join("master.key"),
            root,
        }
    }

    fn provisioned(label: &str) -> Self {
        let vault = Self::new(label);
        let master = resolver::bootstrap(&vault.config()).unwrap();
        let sqlite =
            credentials_core::test_support::open_ready_sqlite(&vault.descriptor()).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        drop(EncryptedStore::open(sqlite, master).unwrap());
        vault
    }

    fn config(&self) -> ResolverConfig {
        ResolverConfig {
            data_dir: self.data.clone(),
            source: KeySource::OperatorPath {
                path: self.key_path.clone(),
            },
        }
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

    fn stage_pending(&self, key: &RecoveryKey) {
        let conn = open_sqlite(&self.descriptor()).unwrap();
        let master = resolver::resolve(&self.config(), None).unwrap();
        EncryptedStore::open_for_recovery(conn, master)
            .unwrap()
            .stage_recovery_key(RecoveryChange::Replaced, key)
            .unwrap();
    }

    fn db(&self) -> PathBuf {
        self.data.join("store.db")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        isolated_cli::isolate_in(&mut command, &self.root.join("home"));
        command
            .args(args)
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--key-path")
            .arg(&self.key_path);
        command
    }

    fn ok(&self, args: &[&str]) -> Output {
        let out = self.command(args).output().unwrap();
        assert!(out.status.success(), "{} failed: {}", args[0], out.status);
        out
    }

    fn create(&self, replace: bool) -> RecoveryKey {
        let mut args = vec!["recovery-key", "create", "--format", "lines"];
        if replace {
            args.push("--replace");
        }
        let (status, screen) = terminal_cli::run(self.command(&args), &[]);
        let screen = Secret::new(screen);
        assert!(status.success(), "create failed: {status}");
        let line = screen
            .expose()
            .lines()
            .find(|line| line.split_whitespace().count() == 24)
            .expect("missing 24-word line");
        recovery::read_words(|input| {
            input.push_str(line);
            Ok(line.len())
        })
        .expect("created words did not decode")
    }

    fn enter_words(&self, args: &[&str], key: &RecoveryKey, exit: i32) -> Secret<String> {
        let words = recovery::encode_words(key);
        let answer = Secret::new(format!("{}\n", words.expose()));
        let (status, screen) = terminal_cli::run(
            self.command(args),
            &[(WORDS_PROMPT, answer.expose().as_bytes(), true)],
        );
        let screen = Secret::new(screen);
        assert_eq!(status.code(), Some(exit), "{} exit status", args[0]);
        assert!(!screen.expose().contains(words.expose()), "words echoed");
        screen
    }

    fn audit(&self) -> Vec<AuditEntry> {
        read_audit_read_only(&self.db(), None).unwrap()
    }

    fn assert_status_key(&self, key: &RecoveryKey) {
        let out = self.ok(&["status"]);
        let status = String::from_utf8(out.stdout).unwrap();
        let ids: Vec<_> = status
            .lines()
            .filter(|line| line.starts_with("recovery key id "))
            .collect();
        assert_eq!(
            ids,
            [format!(
                "recovery key id {}",
                recovery::recovery_key_id(key)
            )]
        );
    }

    fn checkpoint(&self) {
        // The backup copies just store.db, so checkpoint the write-ahead log first.
        let busy: i64 = rusqlite::Connection::open(self.db())
            .unwrap()
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .unwrap();
        assert_eq!(busy, 0, "snapshot checkpoint did not finish");
    }

    fn snapshot(&self, name: &str) -> PathBuf {
        self.checkpoint();
        let snapshot = self.root.join(name);
        fs::create_dir(&snapshot).unwrap();
        fs::copy(self.db(), snapshot.join("store.db")).unwrap();
        let recovery = self.data.join("recovery");
        if recovery.exists() {
            copy_recovery(&recovery, &snapshot.join("recovery"));
        }
        snapshot
    }

    fn restore(label: &str, store: &Path, wraps: &Path) -> Self {
        let vault = Self::new(label);
        fs::create_dir(&vault.data).unwrap();
        fs::copy(store.join("store.db"), vault.db()).unwrap();
        copy_recovery(&wraps.join("recovery"), &vault.data.join("recovery"));
        vault
    }
}

fn copy_recovery(source: &Path, target: &Path) {
    fs::create_dir(target).unwrap();
    fs::set_permissions(target, fs::metadata(source).unwrap().permissions()).unwrap();
    for entry in source.read_dir().unwrap() {
        let entry = entry.unwrap();
        assert!(entry.file_type().unwrap().is_file());
        fs::copy(entry.path(), target.join(entry.file_name())).unwrap();
    }
}

fn assert_refusal(screen: &Secret<String>, code: &str) {
    assert!(
        screen
            .expose()
            .lines()
            .any(|line| line == format!("refused: {code}")),
        "expected refusal: {code}"
    );
}

fn refuses_wrong_words(vault: &Vault, wrong: &RecoveryKey) {
    let before = vault.audit();
    let denied = vault.enter_words(&["recover"], wrong, 13);
    assert_refusal(&denied, "recovery_input_invalid");
    assert_eq!(vault.audit(), before);
    assert!(!vault.key_path.exists());
}

fn check_atomic_adoption(vault: &Vault, key: &RecoveryKey, op: &str) {
    let conn = rusqlite::Connection::open(vault.db()).unwrap();
    conn.execute_batch(&format!(
        "CREATE TRIGGER reject_adoption BEFORE INSERT ON audit_log
         WHEN NEW.op = '{op}' BEGIN SELECT RAISE(ABORT, 'injected adoption failure'); END;"
    ))
    .unwrap();
    drop(conn);

    let before = vault.audit();
    let refused = vault.enter_words(&["recover"], key, 18);
    assert_refusal(&refused, "recovery_store_unreadable");
    assert_eq!(vault.audit(), before, "recovery_used escaped the rollback");
    assert!(!vault.key_path.exists());
    rusqlite::Connection::open(vault.db())
        .unwrap()
        .execute_batch("DROP TRIGGER reject_adoption")
        .unwrap();
}

fn assert_recovered(vault: &Vault, key: &RecoveryKey, adoption: Option<&str>, warns: bool) {
    if let Some(op) = adoption {
        check_atomic_adoption(vault, key, op);
    }
    let before = vault.audit();
    let output = vault.enter_words(&["recover"], key, 0);
    assert_eq!(
        output.expose().lines().any(|line| line == REPLACED_WARNING),
        warns
    );
    let after = vault.audit();
    assert_eq!(&after[..before.len()], before);
    let appended = &after[before.len()..];
    let mut ops = vec!["recovery_used"];
    ops.extend(adoption);
    assert_eq!(
        appended
            .iter()
            .map(|row| row.op.as_str())
            .collect::<Vec<_>>(),
        ops
    );
    if adoption.is_some() {
        assert_eq!(
            appended[1].payload_hash.as_deref(),
            Some(recovery::recovery_key_id(key).as_str())
        );
    }
    vault.assert_status_key(key);
    vault.ok(&["verify-audit"]);
}

fn lock_entry(key: &RecoveryKey) -> VerifiedLockEntry {
    let account = "01K00000000000000000000080";
    LockEntry::build(account, key, None, None)
        .unwrap()
        .validate(account)
        .unwrap()
}

fn leave_only_the_lock_file(vault: &Vault, words: &RecoveryKey, master: &MasterKey) {
    write_lock_file(&vault.data, &lock_entry(words), master).unwrap();
    let id = master.key_id().to_hex();
    fs::remove_file(vault.data.join(format!("recovery/master-key.{id}.wrapped"))).unwrap();
}

#[test]
fn recover_rewrites_the_missing_own_wrap_even_with_matching_custody_and_words() {
    let vault = Vault::provisioned("matching-key-lock-only");
    let words = vault.create(false);
    let master = resolver::resolve(&vault.config(), None).unwrap();
    let id = master.key_id().to_hex();

    let output = vault.enter_words(&["recover"], &words, 0);
    assert!(output
        .expose()
        .lines()
        .any(|line| line == format!("already_recovered {id}")));

    leave_only_the_lock_file(&vault, &words, &master);
    let output = vault.enter_words(&["recover"], &words, 0);
    assert!(output
        .expose()
        .lines()
        .any(|line| line == format!("recovered {id}")));
    let WrapRead::Present(own) =
        recovery::read_own_wrap_file(&vault.data, master.key_id()).unwrap()
    else {
        panic!("recover did not publish an own wrap");
    };
    assert_eq!(own.open(&words).unwrap().key_id(), master.key_id());
}

#[test]
fn plaintext_status_reports_missing_own_wrap_even_with_a_good_lock_file() {
    let vault = Vault::provisioned("status-lock-only");
    let words = vault.create(false);
    let master = resolver::resolve(&vault.config(), None).unwrap();
    let status = recovery::read_status(&vault.data).unwrap();
    assert_eq!(status.wrap.unwrap().as_str(), "ok");

    leave_only_the_lock_file(&vault, &words, &master);
    let status = recovery::read_status(&vault.data).unwrap();
    assert_eq!(status.key_id, Some(recovery::recovery_key_id(&words)));
    assert_eq!(status.wrap.unwrap().as_str(), "missing");
}

#[test]
fn recovery_lock_file_adopts_the_entered_words_with_or_without_an_older_wrap() {
    let newer = RecoveryKey::new([42; 32]);
    let vault = Vault::provisioned("lock-source");
    let master = resolver::resolve(&vault.config(), None).unwrap();
    let store = open_sqlite(&vault.descriptor()).unwrap();
    write_lock_file(&vault.data, &lock_entry(&newer), &master).unwrap();
    drop(store);

    let before_create = vault.snapshot("lock-only");
    let no_key = Vault::restore("lock-without-own", &before_create, &before_create);
    assert_recovered(&no_key, &newer, Some("recovery_key_created"), false);

    let older = vault.create(false);
    let both = vault.snapshot("both-files");
    let old = Vault::restore("lock-with-old-words", &both, &both);
    assert_recovered(&old, &older, None, false);

    let new = Vault::restore("lock-with-new-words", &both, &both);
    assert_recovered(&new, &newer, Some("recovery_key_replaced"), false);

    for recovered in [&no_key, &new] {
        let WrapRead::Present(own) =
            recovery::read_own_wrap_file(&recovered.data, master.key_id()).unwrap()
        else {
            panic!("recover did not publish an own wrap");
        };
        assert_eq!(own.open(&newer).unwrap().key_id(), master.key_id());
        assert!(own.open(&older).is_err());
        assert!(!recovered.data.join("recovery/earlier-key-counts").exists());
    }
}

#[test]
fn recovery_lock_file_with_a_wrong_recovery_id_is_stale_unless_the_own_wrap_opens() {
    let vault = Vault::provisioned("stale-lock-source");
    let words = vault.create(false);
    let master = resolver::resolve(&vault.config(), None).unwrap();
    let id = master.key_id().to_hex();
    let snapshot = vault.snapshot("stale-lock");
    let folder = snapshot.join("recovery");
    fs::write(
        folder.join(format!("master-key.{id}.locked")),
        seal_lock_file_with_id_for_test(&lock_entry(&words), &master, [0; 16]).unwrap(),
    )
    .unwrap();

    let covered = Vault::restore("stale-lock-with-wrap", &snapshot, &snapshot);
    assert_recovered(&covered, &words, None, false);

    fs::remove_file(folder.join(format!("master-key.{id}.wrapped"))).unwrap();
    let stale = Vault::restore("stale-lock-without-wrap", &snapshot, &snapshot);
    let before = stale.audit();
    let refused = stale.enter_words(&["recover"], &words, 17);
    assert_refusal(&refused, "recovery_wrap_stale");
    assert_eq!(stale.audit(), before);
    assert!(!stale.key_path.exists());
}

#[test]
fn rotation_backup_skew_recovers_only_when_the_wrap_directory_is_newer() {
    let vault = Vault::provisioned("rotation");
    let words = vault.create(false);
    let before = vault.snapshot("before");
    vault.ok(&["rotate-master-key"]);
    let after = vault.snapshot("after");

    let older_db = Vault::restore("older-rotation-db", &before, &after);
    assert_recovered(&older_db, &words, None, false);

    let older_wraps = Vault::restore("older-rotation-wraps", &after, &before);
    let audit = older_wraps.audit();
    let out = older_wraps.command(&["recover"]).output().unwrap();
    assert_eq!(out.status.code(), Some(16));
    assert_refusal(
        &Secret::new(String::from_utf8(out.stderr).unwrap()),
        "recovery_wrap_missing",
    );
    assert_eq!(older_wraps.audit(), audit);
    assert!(!older_wraps.key_path.exists());
}

#[test]
fn replacement_backup_skew_adopts_the_words_that_open_the_copied_wrap() {
    let vault = Vault::provisioned("replace");
    let a = vault.create(false);
    let before = vault.snapshot("before");
    let b = vault.create(true);
    let after = vault.snapshot("after");

    let older_db = Vault::restore("older-replace-db", &before, &after);
    refuses_wrong_words(&older_db, &a);
    assert_recovered(&older_db, &b, Some("recovery_key_replaced"), false);

    let older_wraps = Vault::restore("older-replace-wraps", &after, &before);
    refuses_wrong_words(&older_wraps, &b);
    assert_recovered(&older_wraps, &a, Some("recovery_key_replaced"), true);
}

#[test]
fn replacement_backup_skew_opened_with_current_heals_to_the_databases_words() {
    let vault = Vault::provisioned("in-place");
    let a = vault.create(false);
    let before = vault.snapshot("before");
    let audit = vault.audit();
    let b = vault.create(true);
    let master = Secret::new(fs::read(&vault.key_path).unwrap());
    vault.checkpoint();

    // Replace only store.db. Keep the newer recovery files and the local master key.
    fs::copy(before.join("store.db"), vault.db()).unwrap();
    let restored = vault.snapshot("restored");
    let before_heal = Vault::restore("pre-heal-control", &restored, &restored);
    assert_recovered(&before_heal, &b, Some("recovery_key_replaced"), false);

    let destination = vault.root.join("unused-export");
    let out = vault
        .command(&[
            "recovery-key",
            "export",
            "--to",
            destination.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(10));
    assert!(!destination.exists());
    assert_eq!(vault.audit(), audit);
    assert!(fs::read(&vault.key_path).unwrap() == *master.expose());
    vault.assert_status_key(&a);

    let healed = vault.snapshot("healed");
    let copy = Vault::restore("healed-copy", &healed, &healed);
    refuses_wrong_words(&copy, &b);
    assert_recovered(&copy, &a, None, false);
}

#[test]
fn backup_skew_before_first_create_adopts_the_new_words() {
    let vault = Vault::provisioned("first-create");
    let before = vault.snapshot("before");
    let words = vault.create(false);
    let after = vault.snapshot("after");

    let restored = Vault::restore("create-skew", &before, &after);
    assert_recovered(&restored, &words, Some("recovery_key_created"), false);
}

#[test]
fn backup_skew_before_first_import_adopts_the_imported_words() {
    let source = Vault::provisioned("import-source");
    let words = source.create(false);
    let id = recovery::recovery_key_id(&words);
    let vault = Vault::provisioned("first-import");
    let before = vault.snapshot("before");
    vault.enter_words(&["recovery-key", "import", "--expect-id", &id], &words, 0);
    let after = vault.snapshot("after");

    let restored = Vault::restore("import-skew", &before, &after);
    assert_recovered(&restored, &words, Some("recovery_key_created"), false);
}

fn recovery_rows(vault: &Vault) -> Vec<(String, String, Vec<u8>)> {
    rusqlite::Connection::open(vault.db())
        .unwrap()
        .prepare("SELECT name, key_id, envelope FROM vault_secrets ORDER BY name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn refusing_export_only_discards_the_pending_row_that_heal_can_resolve() {
    let vault = Vault::provisioned("refused-after-heal");
    let a = vault.create(false);
    let rows = recovery_rows(&vault);
    let audit = vault.audit();
    let master = resolver::resolve(&vault.config(), None).unwrap();
    let wrap_path = vault.data.join(format!(
        "recovery/master-key.{}.wrapped",
        master.key_id().to_hex()
    ));
    let original_wrap = fs::read(&wrap_path).unwrap();
    let source = fs::read(vault.data.join("key-source")).unwrap();
    vault.stage_pending(&RecoveryKey::new([0x27; 32]));
    assert_eq!(recovery_rows(&vault).len(), rows.len() + 1);

    let destination = vault.root.join("existing-export");
    fs::write(&destination, b"pre-existing destination").unwrap();
    let out = vault
        .command(&[
            "recovery-key",
            "export",
            "--to",
            destination.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(22));
    assert_refusal(
        &Secret::new(String::from_utf8(out.stderr).unwrap()),
        "export_destination_exists",
    );
    assert!(
        recovery_rows(&vault) == rows,
        "only the pending row may disappear"
    );
    assert_eq!(vault.audit(), audit);
    assert_eq!(fs::read(wrap_path).unwrap(), original_wrap);
    assert_eq!(fs::read(vault.data.join("key-source")).unwrap(), source);
    assert_eq!(fs::read(destination).unwrap(), b"pre-existing destination");
    vault.assert_status_key(&a);
}

#[test]
fn importing_the_confirmed_words_cannot_bypass_an_unopenable_pending_row() {
    let vault = Vault::provisioned("unchanged-import-pending");
    let a = vault.create(false);
    vault.stage_pending(&RecoveryKey::new([0x27; 32]));
    rusqlite::Connection::open(vault.db())
        .unwrap()
        .execute(
            "UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key_pending'",
            [],
        )
        .unwrap();
    let rows = recovery_rows(&vault);
    let audit = vault.audit();
    let id = recovery::recovery_key_id(&a);
    let output = vault.enter_words(
        &["recovery-key", "import", "--replace", "--expect-id", &id],
        &a,
        26,
    );
    assert_refusal(&output, "recovery_change_unfinished");
    assert!(!output.expose().contains(WORDS_PROMPT));
    assert!(!output.expose().contains("unchanged "));
    assert!(recovery_rows(&vault) == rows);
    assert_eq!(vault.audit(), audit);
}
