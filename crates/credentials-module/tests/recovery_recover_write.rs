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
        approver_key::NewApproverKey, migrate_through_for_test, newest_migration_version,
        read_audit_read_only, EncryptedStore,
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
const MACHINE: &str = "test-machine";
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

    /// In the folder that commands use without `--data-dir`.
    fn usual(label: &str) -> Self {
        let mut vault = Self::new(label);
        let home = vault.root.canonicalize().unwrap().join("home");
        vault.data = home.join("share/cortexkit/claustrum");
        vault
    }

    fn provisioned(label: &str) -> Self {
        Self::new(label).provision()
    }

    fn provision(self) -> Self {
        let vault = self;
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

    /// `recover` as a person types it, without naming a folder or a key file.
    fn plain_recover(&self) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate_in(&mut command, &self.root.join("home"));
        command.arg("recover");
        command
    }

    fn recover(&self, answer: &Secret<String>, file: Option<&Path>) -> RecoveryOutput {
        self.recover_with(self.command(&["recover"]), answer, file)
    }

    fn recover_with(
        &self,
        mut cli: Command,
        answer: &Secret<String>,
        file: Option<&Path>,
    ) -> RecoveryOutput {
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

    /// An approver key and a device of the fleet, which a recovery puts on hold.
    fn put_what_a_recovery_resets(&self) {
        let store = EncryptedStore::open_for_recovery(
            open_sqlite(&self.descriptor()).unwrap(),
            self.current().unwrap(),
        )
        .unwrap();
        store
            .keep_approver_key(MACHINE, NewApproverKey::generate().unwrap())
            .unwrap();
        drop(store);
        Connection::open(self.db())
            .unwrap()
            .execute_batch(
                "INSERT INTO fleet_counted_device_keys
                     (fingerprint, public_key, fleet_since_ms, is_local, state)
                 VALUES ('device', x'ABCD', 12, 0, 'counting')",
            )
            .unwrap();
    }

    /// Whether there is an approver key, and the state of the device.
    #[cfg(target_os = "linux")]
    fn what_a_recovery_resets(&self, key: MasterKey) -> (bool, String) {
        let store =
            EncryptedStore::open_for_recovery(open_sqlite(&self.descriptor()).unwrap(), key)
                .unwrap();
        let approver = store.approver_key(MACHINE).unwrap().is_some();
        drop(store);
        let state = open_store_read_only(&self.db())
            .unwrap()
            .query_row("SELECT state FROM fleet_counted_device_keys", [], |row| {
                row.get(0)
            })
            .unwrap();
        (approver, state)
    }

    /// Every row of the store, and the record of where the key is.
    fn everything(&self) -> (Vec<String>, String) {
        let conn = open_store_read_only(&self.db()).unwrap();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let mut rows = Vec::new();
        for table in tables {
            let mut all = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
            let columns = all.column_count();
            let mut found = all.query([]).unwrap();
            while let Some(row) = found.next().unwrap() {
                let values: Vec<rusqlite::types::Value> = (0..columns)
                    .map(|column| row.get(column).unwrap())
                    .collect();
                rows.push(format!("{table}: {values:?}"));
            }
        }
        let source = fs::read_to_string(self.data.join("key-source")).unwrap();
        (rows, source)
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

/// This computer's own vault, whose key is in a key file that the short command doesn't name.
#[test]
fn recover_without_a_folder_changes_nothing_in_a_vault_that_opens() {
    let vault = Vault::usual("default-opens").provision();
    let (_, words) = vault.create(false);
    let master_id = vault.current().unwrap().key_id();
    vault.put_what_a_recovery_resets();
    let before = vault.everything();
    vault
        .recover_with(vault.plain_recover(), &words, None)
        .success("already_recovered", master_id);
    assert!(vault.everything() == before, "a healthy vault was changed");
    vault.assert_source();
    vault.assert_credential();
}

#[cfg(target_os = "linux")]
#[test]
fn recover_without_a_folder_recovers_a_vault_whose_key_is_gone() {
    // A lost key file, and records that name no key at all.
    for (record, invalid) in [
        (None, None),
        (Some(""), Some("unknown version")),
        (Some("version:1\nunknown\n"), Some("unknown backend")),
        (
            Some("version:1\nfile:relative.key\n"),
            Some("must be absolute"),
        ),
    ] {
        let vault = Vault::usual("default-lost").provision();
        let (_, words) = vault.create(false);
        let master_id = vault.current().unwrap().key_id();
        let bytes = *vault.current().unwrap().as_bytes();
        let master = || MasterKey::from_bytes(bytes);
        vault.put_what_a_recovery_resets();
        assert_eq!(
            vault.what_a_recovery_resets(master()),
            (true, "counting".into())
        );
        fs::remove_file(&vault.key_path).unwrap();
        let marker = vault.data.join("key-source");
        match record {
            Some(record) => fs::write(&marker, record).unwrap(),
            None => fs::remove_file(&marker).unwrap(),
        }
        if let Some(detail) = invalid {
            let setup = vault.command(&["bootstrap"]).output().unwrap();
            assert_eq!(setup.status.code(), Some(4));
            assert!(String::from_utf8_lossy(&setup.stderr).contains(detail));
            assert_eq!(
                fs::read_to_string(&marker).unwrap().as_str(),
                record.unwrap()
            );
            assert!(vault.current().is_none());
        }
        vault
            .recover_with(with_systemd(vault.plain_recover(), &vault), &words, None)
            .success("recovered", master_id);
        assert_eq!(
            resolver::read_key_source(&vault.data).unwrap(),
            Some(KeySource::SystemCredential)
        );
        assert_eq!(vault.used_count(), 1);
        assert_eq!(
            vault.what_a_recovery_resets(master()),
            (false, "unreconciled".into())
        );
        // Now it opens, so the same command again has nothing to do.
        let before = vault.everything();
        vault
            .recover_with(with_systemd(vault.plain_recover(), &vault), &words, None)
            .success("already_recovered", master_id);
        assert!(vault.everything() == before);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn recovery_write_refuses_unrepairable_versions_before_the_lease_or_slots() {
    let vault = Vault::usual("unrepairable-record").provision();
    let marker = vault.data.join("key-source");
    vault
        .source()
        .backend()
        .store_slot(
            &vault.data,
            KeySlot::Next,
            &MasterKey::from_bytes([0x45; 32]),
        )
        .unwrap();
    let slots = [&vault.key_path, &vault.root.join("master.key.next")];
    let before_slots = slots.map(|path| Secret::new(fs::read(path).unwrap()));
    let lease = cortexkit_store::acquire_store_lease(&vault.descriptor()).unwrap();
    for (bytes, detail) in [
        ("version:9\nkeychain\n", "unknown version"),
        ("version:2\nscope:bad\npending\n", "malformed version:2"),
        ("version:1 \nunknown\n", "unknown version"),
    ] {
        fs::write(&marker, bytes).unwrap();
        let before = vault.everything();
        let output = with_systemd(vault.plain_recover(), &vault)
            .arg("--words-stdin")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(4));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(detail));
        assert!(vault.everything() == before);
        for (path, before) in slots.into_iter().zip(&before_slots) {
            assert!(fs::read(path).unwrap() == *before.expose());
        }
        assert!(!vault.root.join("arguments").exists());
    }
    drop(lease);
}

/// A stand-in for `systemd-creds`, so that this computer keeps a key by itself.
#[cfg(target_os = "linux")]
fn with_systemd(mut command: Command, vault: &Vault) -> Command {
    let link = vault.root.join("systemd-creds");
    if !link.exists() {
        std::os::unix::fs::symlink(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../credentials-core/tests/fixtures/systemd-creds-stand-in.sh"
            ),
            &link,
        )
        .unwrap();
    }
    command.env(isolated_cli::SYSTEMD_CREDS, link);
    command
}

#[test]
fn recover_uses_the_folder_that_is_named_and_not_the_usual_one() {
    let usual = Vault::usual("named-folder").provision();
    let (_, words) = usual.create(false);
    let master_id = usual.current().unwrap().key_id();
    let before = usual.everything();
    let named = usual.copy("named-folder-copy");
    let mut command = usual.plain_recover();
    command.arg("--data-dir").arg(&named.data);
    command.arg("--key-path").arg(&named.key_path);
    usual
        .recover_with(command, &words, None)
        .success("recovered", master_id);
    named.assert_source();
    assert_eq!(named.used_count(), 1);
    assert!(usual.everything() == before);

    // A copied record may name a key that is there too. It doesn't decide for a named folder.
    #[cfg(target_os = "linux")]
    {
        let named = usual.copy("named-folder-record");
        let mut command = with_systemd(usual.plain_recover(), &usual);
        command.arg("--data-dir").arg(&named.data);
        usual
            .recover_with(command, &words, None)
            .success("recovered", master_id);
        assert_eq!(
            resolver::read_key_source(&named.data).unwrap(),
            Some(KeySource::SystemCredential)
        );
    }
    assert!(usual.everything() == before);
}

#[test]
fn recover_without_a_folder_says_how_to_stop_a_running_vault() {
    let vault = Vault::usual("default-running").provision();
    vault.create(false);
    let before = vault.everything();
    let running = cortexkit_store::acquire_store_lease(&vault.descriptor()).unwrap();
    let output = vault.plain_recover().output().unwrap();
    drop(running);
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "error: Stop the vault first: ck module stop claustrum. Then run ck auth recover again, \
         and start it with ck module start claustrum.\n"
    );
    assert!(vault.everything() == before);
}

#[test]
fn recovery_write_refuses_a_directory_at_key_source_before_install() {
    let vault = Vault::provisioned("install-cut");
    vault.create(false);
    let mut copy = vault.copy("install-cut-copy");
    let destination = copy.root.join("home/share/cortexkit/claustrum");
    fs::create_dir_all(destination.parent().unwrap()).unwrap();
    fs::rename(&copy.data, &destination).unwrap();
    copy.data = destination;
    let record = copy.data.join("key-source");
    let before = fs::read(copy.db()).unwrap();
    fs::remove_file(&record).unwrap();
    fs::create_dir(&record).unwrap();
    let failed = copy.plain_recover().arg("--words-stdin").output().unwrap();
    assert_eq!(failed.status.code(), Some(4));
    assert!(failed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("key-source must be a regular file"));
    assert!(copy.current().is_none());
    assert_eq!(copy.used_count(), 0);
    assert_eq!(fs::read(copy.db()).unwrap(), before);
    assert!(record.is_dir());
    assert!(!fs::read_dir(&copy.data).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".key-source.")
    }));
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
    let master = [0x61; 32];
    let master_id = MasterKey::from_bytes(master).key_id();
    let key = RecoveryKey::new([0x43; 32]);
    let words = Secret::new(format!("{}\n", recovery::encode_words(&key).expose()));
    let sqlite = open_sqlite(&vault.descriptor()).unwrap();
    migrate_through_for_test(&sqlite, newest - 1).unwrap();
    drop(EncryptedStore::open(sqlite, MasterKey::from_bytes(master)).unwrap());

    // This version can keep a recovery key only in a database that has its newest tables. The
    // older one gets the rows and the wrap from there.
    let current = Vault::new("current-schema");
    let sqlite = open_sqlite(&current.descriptor()).unwrap();
    migrate_through_for_test(&sqlite, newest).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes(master)).unwrap();
    store
        .stage_recovery_key(RecoveryChange::Created, &key)
        .unwrap();
    store.publish_recovery_wrap(&vault.data, &key).unwrap();
    store
        .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
        .unwrap();
    drop(store);
    let conn = Connection::open(vault.db()).unwrap();
    conn.execute(
        "ATTACH DATABASE ?1 AS current",
        [current.db().to_str().unwrap()],
    )
    .unwrap();
    let copied = conn
        .execute(
            "INSERT INTO main.vault_secrets SELECT * FROM current.vault_secrets
             WHERE name LIKE 'recovery_key%'",
            [],
        )
        .unwrap();
    assert!(copied > 0);
    drop(conn);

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

/// Grants, plugins and handles that were taken away after the backup are back with it, and
/// nothing in the restored store shows that they were. So the command names them.
#[test]
fn recover_names_the_access_that_a_restored_copy_grants_again() {
    const NOTICE: &str = "If this vault comes from a backup, access that you took away after";
    let vault = Vault::provisioned("access-again");
    let (_, words) = vault.create(false);
    let master_id = vault.current().unwrap().key_id();
    let quiet = vault.copy("access-again-none").recover(&words, None);
    quiet.success("recovered", master_id);
    assert!(!quiet.screen.expose().contains(NOTICE));
    assert!(!quiet.screen.expose().contains("ck auth grants"));

    vault.run(&["mint-handle", "--id", CREDENTIAL]);
    vault.run(&[
        "grant",
        "--principal",
        "reserved:notes",
        "--selector-kind",
        "exact",
        "--selector",
        CREDENTIAL,
        "--operation",
        "read",
    ]);
    Connection::open(vault.db())
        .unwrap()
        .execute(
            "INSERT INTO enrolled_consumers
                 (enrollment_id, name, token_hash, token_generation, approved_at_ms, approved_by)
             VALUES ('enrollment', 'notes-helper', ?1, 1, 1, 'operator')",
            ["a".repeat(64)],
        )
        .unwrap();
    let copy = vault.copy("access-again-copy");
    for verb in ["recovered", "already_recovered"] {
        let output = copy.recover(&words, None);
        output.success(verb, master_id);
        let folder = copy.data.to_str().unwrap();
        for line in [
            format!("{NOTICE} the backup counts again. Check:"),
            format!("  1 program permission: ck auth grants --data-dir '{folder}'"),
            format!("  1 connected plugin: ck auth enroll list --data-dir '{folder}'"),
            format!(
                "  1 access handle for {CREDENTIAL}. To end the handles of a key: \
                 ck auth revoke-all-handles --id <id> --data-dir '{folder}'"
            ),
        ] {
            assert!(
                output.screen.expose().lines().any(|shown| shown == line),
                "{verb}: missing {line}\n{}",
                output.screen.expose()
            );
        }
    }
}

/// A damaged row must not stop the recovery, and must not look like a vault without access.
#[test]
fn recover_says_when_it_could_not_check_the_access() {
    let vault = Vault::provisioned("access-unread");
    let (_, words) = vault.create(false);
    let master_id = vault.current().unwrap().key_id();
    vault.run(&["mint-handle", "--id", CREDENTIAL]);
    let copy = vault.copy("access-unread-copy");
    Connection::open(copy.db())
        .unwrap()
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             UPDATE handles SET credential_id = x'ff';",
        )
        .unwrap();
    for verb in ["recovered", "already_recovered"] {
        let output = copy.recover(&words, None);
        output.success(verb, master_id);
        let folder = copy.data.to_str().unwrap();
        for text in [
            "The access that programs have in this vault couldn't be checked.".to_owned(),
            format!("ck auth grants --data-dir '{folder}'"),
            format!("ck auth enroll list --data-dir '{folder}'"),
        ] {
            assert!(
                output.screen.expose().contains(&text),
                "{verb}: missing {text}\n{}",
                output.screen.expose()
            );
        }
    }
}
