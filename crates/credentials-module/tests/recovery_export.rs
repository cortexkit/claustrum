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
    recovery::{self, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{self, KeySource, ResolverConfig},
    secret::Secret,
    store::{self, EncryptedStore},
    test_support::TestTempDir,
    usable::open_store_read_only,
};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

const PASSWORD_PROMPT: &str = "Recovery export password (hidden): ";
const CONFIRM_PROMPT: &str = "Confirm recovery export password (hidden): ";

struct Vault {
    root: TestTempDir,
    data: PathBuf,
    key_path: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("recovery-export-{label}-{}", std::process::id()));
        let path = root.canonicalize().unwrap();
        Self {
            root,
            data: path.join("vault"),
            key_path: path.join("master.key"),
        }
    }

    fn initialized(label: &str) -> Self {
        let vault = Self::new(label);
        assert!(vault
            .command(&["bootstrap"])
            .output()
            .unwrap()
            .status
            .success());
        credentials_core::test_support::write_ready_store(&vault.data);
        let sqlite = open_sqlite(&vault.descriptor()).unwrap();
        let key = vault.master();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        drop(EncryptedStore::open(sqlite, key).unwrap());
        vault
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

    fn master(&self) -> credentials_core::MasterKey {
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

    fn keep(&self) -> RecoveryKey {
        let key = RecoveryKey::new([0x61; 32]);
        let store = self.store();
        store
            .stage_recovery_key(RecoveryChange::Created, &key)
            .unwrap();
        store.publish_recovery_wrap(&self.data, &key).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        key
    }

    fn sql(&self, sql: &str) {
        rusqlite::Connection::open(self.db())
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn audit(&self) -> Vec<AuditEntry> {
        store::read_audit_read_only(&self.db(), None).unwrap()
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

    fn export(&self, dest: &Path) -> Command {
        self.command(&["recovery-key", "export", "--to", dest.to_str().unwrap()])
    }

    fn enter_passwords(
        &self,
        dest: &Path,
        first: &str,
        second: &str,
    ) -> (Option<i32>, Secret<String>) {
        let first = Secret::new(format!("{first}\n"));
        let second = Secret::new(format!("{second}\n"));
        let steps = [
            (PASSWORD_PROMPT, first.expose().as_bytes(), true),
            (CONFIRM_PROMPT, second.expose().as_bytes(), true),
        ];
        let (status, screen) = terminal_cli::run(self.export(dest), &steps);
        let screen = Secret::new(screen);
        assert!(screen.expose().contains(PASSWORD_PROMPT));
        assert!(screen.expose().contains(CONFIRM_PROMPT));
        (status.code(), screen)
    }
}

fn assert_refusal(output: Output, exit: i32, code: &str) {
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr
        .lines()
        .any(|line| line == format!("refused: {code}")));
    assert!(!stderr.contains(PASSWORD_PROMPT));
}

#[test]
fn recovery_export_path_and_store_checks_precede_the_writer_lease() {
    let missing = Vault::new("missing-store");
    let before = fs::read_dir(&*missing.root).unwrap().count();
    assert_refusal(
        missing
            .export(&missing.root.join("absent/export"))
            .output()
            .unwrap(),
        24,
        "export_destination_invalid",
    );
    assert_refusal(
        missing
            .export(&missing.root.join("export"))
            .output()
            .unwrap(),
        18,
        "recovery_store_unreadable",
    );
    assert_eq!(fs::read_dir(&*missing.root).unwrap().count(), before);
    assert!(!missing.data.exists());
    assert!(!missing.key_path.exists());

    let vault = Vault::initialized("lease");
    let alias = vault.root.join("vault-alias");
    symlink(&vault.data, &alias).unwrap();
    let _lease = acquire_store_lease(&vault.descriptor()).unwrap();
    for path in [vault.data.join("export"), alias.join("export")] {
        assert_refusal(
            vault.export(&path).output().unwrap(),
            23,
            "export_destination_in_vault",
        );
        assert!(!path.exists());
    }
    assert_refusal(
        vault
            .export(&vault.root.join("absent/export"))
            .output()
            .unwrap(),
        24,
        "export_destination_invalid",
    );
    let blocked = vault.export(&vault.root.join("export")).output().unwrap();
    assert_eq!(blocked.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&blocked.stderr).contains(PASSWORD_PROMPT));
    assert!(vault.audit().is_empty());
}

#[test]
fn recovery_export_unfinished_change_precedes_confirmed_row_and_destination_checks() {
    for (label, confirmed) in [("pending-alone", false), ("pending-and-confirmed", true)] {
        let vault = Vault::initialized(label);
        if confirmed {
            let _key = vault.keep();
        }
        vault
            .store()
            .stage_recovery_key(RecoveryChange::Imported, &RecoveryKey::new([0x62; 32]))
            .unwrap();
        // Corrupt the pending row. The repair every offline command runs first can't
        // open it, so the row stays and export must refuse until it is discarded.
        vault.sql("UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key_pending'");
        let dest = vault.root.join("occupied");
        fs::write(&dest, b"pre-existing bytes").unwrap();
        let before = vault.audit().len();
        let outcome = vault.export(&dest).output().unwrap();
        assert!(String::from_utf8_lossy(&outcome.stderr).contains(
            "a recovery key change is unfinished: run ck auth recovery-key create --replace --discard-pending"
        ));
        assert_refusal(outcome, 26, "recovery_change_unfinished");
        assert_eq!(fs::read(dest).unwrap(), b"pre-existing bytes");
        assert_eq!(vault.audit().len(), before);
        assert!(
            recovery::has_pending_recovery_key(&open_store_read_only(&vault.db()).unwrap())
                .unwrap()
        );
    }
}

#[test]
fn recovery_export_refuses_in_order_without_prompting_or_auditing() {
    let vault = Vault::initialized("refusal-order");
    let occupied = vault.root.join("occupied");
    fs::write(&occupied, b"pre-existing bytes").unwrap();
    assert_refusal(
        vault.export(&occupied).output().unwrap(),
        12,
        "no_recovery_key",
    );
    assert!(vault.audit().is_empty());

    let _key = vault.keep();
    let dir = vault.root.join("directory");
    fs::create_dir(&dir).unwrap();
    let fresh = vault.root.join("export");
    assert_refusal(
        vault.export(&dir).output().unwrap(),
        22,
        "export_destination_exists",
    );
    assert_refusal(vault.export(&fresh).output().unwrap(), 10, "needs_terminal");

    vault.sql("UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key'");
    assert_refusal(
        vault.export(&occupied).output().unwrap(),
        22,
        "export_destination_exists",
    );
    assert_refusal(
        vault.export(&fresh).output().unwrap(),
        19,
        "recovery_key_unreadable",
    );
    assert_eq!(fs::read(occupied).unwrap(), b"pre-existing bytes");
    assert!(!fresh.exists());
    assert_eq!(vault.audit().len(), 1);
}

#[test]
fn export_password_accepts_12_scalars_and_refuses_11() {
    let vault = Vault::initialized("password-boundary");
    let key = vault.keep();
    let dest = vault.root.join("export");
    let short = "Åβ中🙂e\u{301}🙂éΩλ ";
    let accepted = " Åβ中🙂e\u{301}🙂éΩλ ";
    assert_eq!(short.chars().count(), 11);
    assert_eq!(accepted.chars().count(), 12);
    let (exit, screen) = vault.enter_passwords(&dest, short, short);
    assert_eq!(exit, Some(25));
    assert!(screen.expose().contains("refused: password_rejected"));
    assert!(!screen.expose().contains(short));
    assert!(!dest.exists());
    assert_eq!(vault.audit().len(), 1);

    let (exit, screen) = vault.enter_passwords(&dest, accepted, accepted);
    let id = recovery::recovery_key_id(&key);
    assert_eq!(exit, Some(0));
    assert!(screen
        .expose()
        .lines()
        .any(|line| line == format!("exported {id}")));
    assert!(!screen.expose().contains(accepted));
    let metadata = fs::metadata(&dest).unwrap();
    assert_eq!(metadata.len(), 123);
    assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
    let opened = recovery::read_export_file(&dest)
        .unwrap()
        .open(&Secret::new(accepted.into()))
        .unwrap();
    assert!(
        opened.expose() == key.expose(),
        "export contains a different key"
    );

    let audit = vault.audit();
    assert_eq!(audit.len(), 2);
    let row = &audit[1];
    assert_eq!(row.op, AuditOp::RecoveryKeyExported.as_str());
    assert_eq!(row.actor, "offline-cli");
    assert!(row.alarm);
    assert_eq!(
        row.alarm_reason.as_deref(),
        Some(AlarmReason::AdminWrite.as_str())
    );
    assert!(row.credential_id.is_none());
    assert_eq!(row.payload_hash.as_deref(), Some(id.as_str()));
    assert!(vault
        .command(&["verify-audit"])
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn recovery_export_json_accepts_1024_password_bytes_and_refuses_1025() {
    let vault = Vault::initialized("json-password-bytes");
    let key = vault.keep();
    let id = recovery::recovery_key_id(&key);
    let dest = vault.root.join("export.ckrec");
    for (suffix, length, exit) in [("a", 1025, 25), ("", 1024, 0)] {
        let password = Secret::new(format!("{}{suffix}", "é".repeat(512)));
        assert_eq!(password.expose().len(), length);
        let input = Secret::new(format!("{}\n", password.expose()));
        let mut command = vault.export(&dest);
        command.arg("--json");
        let (status, screen, stdout) = terminal_cli::run_with_stdout(
            command,
            &[
                (PASSWORD_PROMPT, input.expose().as_bytes(), true),
                (CONFIRM_PROMPT, input.expose().as_bytes(), true),
            ],
            Duration::from_secs(30),
        );
        let screen = Secret::new(screen);
        assert_eq!(status.code(), Some(exit));
        assert!(screen.expose().contains(CONFIRM_PROMPT));
        assert!(!screen.expose().contains(password.expose()));
        if exit == 25 {
            assert!(screen.expose().contains("refused: password_rejected"));
            assert!(stdout.is_empty());
            assert!(!dest.exists());
            assert_eq!(vault.audit().len(), 1);
        } else {
            assert!(
                stdout
                    == format!(
                        "{{\"recovery_key_id\":\"{id}\",\"path\":\"{}\"}}\n",
                        recovery_destination::printed_destination(&dest).display()
                    )
                    .as_bytes()
            );
            let opened = recovery::read_export_file(&dest)
                .unwrap()
                .open(&password)
                .unwrap();
            assert!(
                opened.expose() == key.expose(),
                "export contains a different key"
            );
            let audit = vault.audit();
            assert_eq!(audit.len(), 2);
            assert_eq!(audit[1].op, AuditOp::RecoveryKeyExported.as_str());
            assert_eq!(audit[1].actor, "offline-cli");
        }
    }
}

#[test]
fn recovery_export_rejects_mismatched_password_bytes_without_audit() {
    let vault = Vault::initialized("mismatch");
    let _key = vault.keep();
    let dest = vault.root.join("export");
    let first = " wordse\u{301} and spaces ";
    let second = " wordsé and spaces ";
    let (exit, screen) = vault.enter_passwords(&dest, first, second);
    assert_eq!(exit, Some(25));
    assert!(screen.expose().contains("refused: password_rejected"));
    assert!(!screen.expose().contains(first));
    assert!(!screen.expose().contains(second));
    assert!(!dest.exists());
    assert_eq!(vault.audit().len(), 1);
}

#[test]
fn recovery_export_is_listed_in_offline_help() {
    let vault = Vault::new("help");
    for (args, usage, note) in [
        (
            &["recovery-key", "--help"][..],
            "export   write a password-protected",
            "Create and export work whether the vault module is running or stopped.",
        ),
        (
            &["recovery-key", "export", "--help"][..],
            "ck auth recovery-key export --to <path>",
            "Use at least 12 Unicode scalar values and at most 1,024 UTF-8 bytes.",
        ),
    ] {
        let output = vault.command(args).output().unwrap();
        assert!(output.status.success());
        let page = String::from_utf8(output.stdout).unwrap();
        assert!(page.contains(usage));
        assert!(page.contains(note));
        assert!(page.lines().all(|line| line.chars().count() <= 80));
    }
    assert!(!vault.data.exists());
}
