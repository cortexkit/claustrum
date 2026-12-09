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
    recovery::{self, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{self, KeySlot, KeySource},
    secret::Secret,
    store::{
        migrate_through_for_test, newest_migration_version, read_audit_read_only, EncryptedStore,
    },
    test_support::TestTempDir,
    usable::open_store_read_only,
    KeyId, MasterKey,
};
use rusqlite::Connection;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const CREDENTIAL: &str = "apikey:recover-test";
const PAYLOAD: &[u8] = b"recovery round-trip test payload";

struct Vault {
    root: TestTempDir,
    data: PathBuf,
    key_path: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("recover-write-{label}-{}", std::process::id()));
        let absolute = root.canonicalize().unwrap();
        Self {
            data: absolute.join("vault"),
            key_path: absolute.join("master.key"),
            root,
        }
    }

    fn provisioned(label: &str) -> Self {
        let vault = Self::new(label);
        vault.run(&["bootstrap"]);
        let payload = vault.root.join("payload");
        fs::write(&payload, PAYLOAD).unwrap();
        vault.run(&[
            "put",
            "--id",
            CREDENTIAL,
            "--payload-file",
            payload.to_str().unwrap(),
        ]);
        vault
    }

    fn copy(&self, label: &str) -> Self {
        fn copy_tree(from: &Path, to: &Path) {
            fs::create_dir(to).unwrap();
            fs::set_permissions(to, fs::metadata(from).unwrap().permissions()).unwrap();
            for entry in fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                let dest = to.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy_tree(&entry.path(), &dest);
                } else {
                    fs::copy(entry.path(), dest).unwrap();
                }
            }
        }
        let dest = Self::new(label);
        copy_tree(&self.data, &dest.data);
        assert!(!dest.key_path.exists());
        dest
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

    fn current(&self) -> Option<MasterKey> {
        self.source()
            .backend()
            .load_slot(&self.data, KeySlot::Current)
            .unwrap()
    }

    fn source(&self) -> KeySource {
        KeySource::OperatorPath {
            path: self.key_path.clone(),
        }
    }

    fn assert_source(&self) {
        assert_eq!(
            resolver::read_key_source(&self.data).unwrap(),
            Some(self.source())
        );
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

    fn run(&self, args: &[&str]) {
        assert!(
            self.command(args).output().unwrap().status.success(),
            "{} failed",
            args[0]
        );
    }

    fn create(&self, replace: bool) -> (RecoveryKey, Secret<String>) {
        let mut command = self.command(&["recovery-key", "create", "--format", "lines"]);
        if replace {
            command.arg("--replace");
        }
        let (status, screen) = terminal_cli::run(command, &[]);
        assert_eq!(status.code(), Some(0), "create failed");
        let screen = Secret::new(screen);
        let mut lines = screen.expose().lines();
        let words = lines
            .find(|line| line.split_whitespace().count() == 24)
            .expect("missing 24-word line");
        let key = recovery::read_words(|line| {
            line.push_str(words);
            Ok(words.len())
        })
        .expect("created words did not decode");
        let id = recovery::recovery_key_id(&key);
        assert!(lines
            .next()
            .is_some_and(|line| line == format!("recovery key id {id}")));
        assert!(lines.any(|line| line == format!("done {id}")));
        (key, Secret::new(format!("{words}\n")))
    }

    fn export(&self, path: &Path, answer: &Secret<String>) {
        let command = self.command(&["recovery-key", "export", "--to", path.to_str().unwrap()]);
        let answer = answer.expose().as_bytes();
        let (status, _) = terminal_cli::run(
            command,
            &[
                ("Recovery export password (hidden): ", answer, true),
                ("Confirm recovery export password (hidden): ", answer, true),
            ],
        );
        assert_eq!(status.code(), Some(0), "export failed");
    }

    fn recover(&self, answer: &Secret<String>, file: Option<&Path>) -> RecoveryOutput {
        let mut cli = self.command(&["recover"]);
        let prompt = if let Some(path) = file {
            cli.arg("--recovery-file").arg(path);
            "Recovery file password (hidden): "
        } else {
            "Recovery words (hidden): "
        };
        let capture = self.root.join("recover.stdout");
        let mut shell = Command::new("sh");
        for (name, value) in cli.get_envs() {
            match value {
                Some(value) => {
                    shell.env(name, value);
                }
                None => {
                    shell.env_remove(name);
                }
            }
        }
        shell
            .args([
                "-c",
                r#"file=$1; shift; exec "$@" >"$file""#,
                "recover-test",
            ])
            .arg(&capture)
            .arg(cli.get_program())
            .args(cli.get_args());
        let (status, screen) =
            terminal_cli::run(shell, &[(prompt, answer.expose().as_bytes(), true)]);
        let screen = Secret::new(screen);
        assert!(
            !screen.expose().contains(answer.expose().trim()),
            "recover echoed its input"
        );
        RecoveryOutput {
            code: status.code(),
            stdout: Secret::new(fs::read_to_string(capture).unwrap()),
            screen,
        }
    }

    fn audit(&self) -> Vec<AuditEntry> {
        read_audit_read_only(&self.db(), None).unwrap()
    }

    fn used_count(&self) -> usize {
        self.audit()
            .iter()
            .filter(|row| row.op == "recovery_used")
            .count()
    }

    fn assert_credential(&self) {
        self.run(&["verify-audit"]);
        let store = EncryptedStore::open_for_recovery(
            open_sqlite(&self.descriptor()).unwrap(),
            self.current().unwrap(),
        )
        .unwrap();
        let record = store.get(CREDENTIAL).unwrap();
        assert!(
            record.payload.expose() == PAYLOAD,
            "recovered payload differs"
        );
    }
}

struct RecoveryOutput {
    code: Option<i32>,
    stdout: Secret<String>,
    screen: Secret<String>,
}

impl RecoveryOutput {
    fn success(&self, verb: &str, id: KeyId) {
        assert_eq!(self.code, Some(0), "{verb} failed");
        assert!(
            *self.stdout.expose() == format!("{verb} {}\n", id.to_hex()),
            "unexpected recover stdout"
        );
    }

    fn refusal(&self, code: i32, name: &str) {
        assert_eq!(self.code, Some(code));
        assert!(self.stdout.expose().is_empty(), "refusal emitted stdout");
        assert!(self
            .screen
            .expose()
            .lines()
            .any(|line| line == format!("refused: {name}")));
    }
}

#[test]
fn recovery_write_restores_credential_and_audit_with_words_or_file() {
    let vault = Vault::provisioned("roundtrip");
    let (_, words) = vault.create(false);
    let master_id = vault.current().unwrap().key_id();
    let copy = vault.copy("words-copy");
    fs::write(
        copy.data.join("key-source"),
        b"version:1\nfile:/nonexistent/old\n",
    )
    .unwrap();
    copy.recover(&words, None).success("recovered", master_id);
    copy.assert_source();
    copy.assert_credential();
    assert_eq!(copy.used_count(), 1);

    let file = vault.root.join("exported-key");
    let password = Secret::new(" test passphrase with edge spaces \n".to_owned());
    vault.export(&file, &password);
    let copy = vault.copy("file-copy");
    copy.recover(&password, Some(&file))
        .success("recovered", master_id);
    copy.assert_source();
    copy.assert_credential();
    assert_eq!(copy.used_count(), 1);
}

#[test]
fn recovery_write_retries_after_install_without_a_second_used_row() {
    let vault = Vault::provisioned("install-cut");
    let (_, words) = vault.create(false);
    let master_id = vault.current().unwrap().key_id();
    let copy = vault.copy("install-cut-copy");
    let record = copy.data.join("key-source");
    let original = fs::read(&record).unwrap();
    fs::remove_file(&record).unwrap();
    // A directory in the record's place makes publication fail after Current is installed.
    fs::create_dir(&record).unwrap();
    let failed = copy.recover(&words, None);
    assert_ne!(failed.code, Some(0));
    assert!(failed.stdout.expose().is_empty());
    assert_eq!(copy.current().unwrap().key_id(), master_id);
    assert_eq!(copy.used_count(), 1);
    assert!(!fs::read_dir(&copy.data).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".key-source.")
    }));

    fs::remove_dir(&record).unwrap();
    fs::write(&record, original).unwrap();
    copy.recover(&words, None)
        .success("already_recovered", master_id);
    assert_eq!(copy.used_count(), 1);
    copy.assert_source();
    copy.assert_credential();
}

#[test]
fn recovery_write_replace_preserves_old_copy_and_warns_when_old_words_are_readopted() {
    let vault = Vault::provisioned("replace");
    let (old_key, old_words) = vault.create(false);
    let before = vault.copy("before-replace");
    let (_, new_words) = vault.create(true);
    let master_id = vault.current().unwrap().key_id();
    vault
        .recover(&old_words, None)
        .refusal(13, "recovery_input_invalid");
    vault
        .recover(&new_words, None)
        .success("already_recovered", master_id);
    assert_eq!(vault.used_count(), 0);
    before
        .recover(&old_words, None)
        .success("recovered", master_id);
    before.assert_credential();

    let mixed = vault.copy("old-wrap-new-store");
    let wrap = format!("recovery/master-key.{}.wrapped", master_id.to_hex());
    fs::copy(before.data.join(&wrap), mixed.data.join(&wrap)).unwrap();
    let recovered = mixed.recover(&old_words, None);
    recovered.success("recovered", master_id);
    let old_id = recovery::recovery_key_id(&old_key);
    assert!(recovered
        .screen
        .expose()
        .lines()
        .any(|line| { line == format!("recovery key id {old_id} is now kept by this vault") }));
    assert!(recovered.screen.expose().lines().any(|line| line ==
        "these words were replaced earlier; they now protect future copies too; run ck auth recovery-key create --replace if they may be exposed"
    ));
    let events = mixed.audit();
    let [used, adopted] = &events[events.len() - 2..] else {
        panic!("missing recovery audit rows")
    };
    assert_eq!(used.op, "recovery_used");
    assert_eq!(
        used.payload_hash.as_deref(),
        Some(master_id.to_hex().as_str())
    );
    assert_eq!(adopted.op, "recovery_key_replaced");
    assert_eq!(adopted.payload_hash.as_deref(), Some(old_id.as_str()));
    let conn = open_store_read_only(&mixed.db()).unwrap();
    let kept = recovery::read_recovery_key(&conn, &mixed.current().unwrap())
        .unwrap()
        .unwrap();
    assert!(
        kept.expose() == old_key.expose(),
        "recovery did not adopt the words that opened the wrap"
    );
    drop(conn);
    mixed.assert_credential();
}

#[test]
fn recovery_write_discards_unopenable_pending_and_same_words_still_work_after_rotation() {
    let vault = Vault::provisioned("corrupt-pending");
    let (_, words) = vault.create(false);
    let master_id = vault.current().unwrap().key_id();
    let store = EncryptedStore::open_for_recovery(
        open_sqlite(&vault.descriptor()).unwrap(),
        vault.current().unwrap(),
    )
    .unwrap();
    store
        .stage_recovery_key(RecoveryChange::Replaced, &RecoveryKey::new([0x71; 32]))
        .unwrap();
    drop(store);
    Connection::open(vault.db())
        .unwrap()
        .execute(
            "UPDATE vault_secrets SET envelope = x'00' WHERE name = 'recovery_key_pending'",
            [],
        )
        .unwrap();

    let copy = vault.copy("corrupt-pending-copy");
    copy.recover(&words, None).success("recovered", master_id);
    let conn = open_store_read_only(&copy.db()).unwrap();
    assert!(!recovery::has_pending_recovery_key(&conn).unwrap());
    drop(conn);
    assert_eq!(copy.audit().last().unwrap().op, "recovery_used");
    copy.export(
        &copy.root.join("export-after-recover"),
        &Secret::new("test export passphrase\n".into()),
    );
    let rotated = copy.command(&["rotate-master-key"]).output().unwrap();
    assert!(
        rotated.status.success(),
        "rotation failed: {}",
        String::from_utf8_lossy(&rotated.stderr)
    );
    let rotated_id = copy.current().unwrap().key_id();
    assert_ne!(rotated_id, master_id);
    assert!(copy
        .data
        .join("recovery")
        .join(format!("master-key.{}.wrapped", rotated_id.to_hex()))
        .is_file());
    let rotated = copy.copy("rotated-copy");
    rotated
        .recover(&words, None)
        .success("recovered", rotated_id);
    rotated.assert_credential();
}

#[test]
fn recovery_write_migrates_under_the_held_lease_and_refuses_a_migration_failure() {
    let vault = Vault::new("old-schema");
    let newest = newest_migration_version();
    let master = MasterKey::from_bytes([0x61; 32]);
    let master_id = master.key_id();
    let key = RecoveryKey::new([0x43; 32]);
    let words = Secret::new(format!("{}\n", recovery::encode_words(&key).expose()));
    let sqlite = open_sqlite(&vault.descriptor()).unwrap();
    migrate_through_for_test(&sqlite, newest - 1).unwrap();
    let store = EncryptedStore::open(sqlite, master).unwrap();
    store
        .stage_recovery_key(RecoveryChange::Created, &key)
        .unwrap();
    store.publish_recovery_wrap(&vault.data, &key).unwrap();
    store
        .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
        .unwrap();
    drop(store);

    let version = |vault: &Vault| -> u32 {
        open_store_read_only(&vault.db())
            .unwrap()
            .query_row(
                "SELECT MAX(version) FROM cortexkit_schema_version",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(version(&vault), newest - 1);
    let failure = vault.copy("failed-migration");
    Connection::open(failure.db())
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER reject_migration BEFORE INSERT ON cortexkit_schema_version
           BEGIN SELECT RAISE(ABORT, 'injected migration failure'); END;",
        )
        .unwrap();
    failure
        .recover(&words, None)
        .refusal(18, "recovery_store_unreadable");
    assert_eq!(version(&failure), newest - 1);
    assert_eq!(failure.used_count(), 0);
    assert!(!failure.key_path.exists());
    assert!(!failure.data.join("key-source").exists());

    vault.recover(&words, None).success("recovered", master_id);
    assert_eq!(version(&vault), newest);
    assert_eq!(vault.used_count(), 1);
    vault.run(&["verify-audit"]);
}

#[test]
fn recovery_write_refuses_if_open_fails_after_authenticating_the_audit_key() {
    let vault = Vault::provisioned("bad-open");
    let (_, words) = vault.create(false);
    let copy = vault.copy("bad-open-copy");
    // This leaves the recovery and audit-key rows readable, but enrollment sweeping
    // during the write-open cannot run against the damaged store.
    Connection::open(copy.db())
        .unwrap()
        .execute_batch("DROP TABLE pending_enrollments;")
        .unwrap();
    copy.recover(&words, None)
        .refusal(18, "recovery_store_unreadable");
    assert_eq!(copy.used_count(), 0);
    assert!(!copy.key_path.exists());
    assert_ne!(
        resolver::read_key_source(&copy.data).unwrap(),
        Some(copy.source())
    );
}

#[test]
fn recovery_write_adopts_pending_import_op_and_rolls_back_if_its_audit_append_fails() {
    let vault = Vault::provisioned("pending-import");
    vault.create(false);
    let key = RecoveryKey::new([0x75; 32]);
    let words = Secret::new(format!("{}\n", recovery::encode_words(&key).expose()));
    let recovery_id = recovery::recovery_key_id(&key);
    let master = vault.current().unwrap();
    let master_id = master.key_id();
    let store =
        EncryptedStore::open_for_recovery(open_sqlite(&vault.descriptor()).unwrap(), master)
            .unwrap();
    store
        .stage_recovery_key(RecoveryChange::Imported, &key)
        .unwrap();
    store.publish_recovery_wrap(&vault.data, &key).unwrap();
    drop(store);

    let failure = vault.copy("failed-import-adoption");
    Connection::open(failure.db())
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER reject_import_audit BEFORE INSERT ON audit_log
          WHEN NEW.op = 'recovery_key_imported'
          BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
        )
        .unwrap();
    failure
        .recover(&words, None)
        .refusal(18, "recovery_store_unreadable");
    assert_eq!(failure.used_count(), 0);
    assert!(!failure.key_path.exists());
    let conn = open_store_read_only(&failure.db()).unwrap();
    assert!(recovery::has_pending_recovery_key(&conn).unwrap());
    let confirmed = recovery::read_recovery_key(&conn, &vault.current().unwrap())
        .unwrap()
        .unwrap();
    assert!(
        confirmed.expose() != key.expose(),
        "failed adoption changed the confirmed row"
    );

    let copy = vault.copy("pending-import-copy");
    let result = copy.recover(&words, None);
    result.success("recovered", master_id);
    assert!(!result.screen.expose().contains("replaced earlier"));
    let audit = copy.audit();
    assert_eq!(audit[audit.len() - 2].op, "recovery_used");
    assert_eq!(audit.last().unwrap().op, "recovery_key_imported");
    assert_eq!(
        audit.last().unwrap().payload_hash.as_deref(),
        Some(recovery_id.as_str())
    );
    let conn = open_store_read_only(&copy.db()).unwrap();
    assert!(!recovery::has_pending_recovery_key(&conn).unwrap());
    let kept = recovery::read_recovery_key(&conn, &copy.current().unwrap())
        .unwrap()
        .unwrap();
    assert!(
        kept.expose() == key.expose(),
        "recovery did not adopt the imported words"
    );
    drop(conn);
    copy.assert_credential();
}
