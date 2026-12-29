#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{keychain_service_for, MODULE_ID, STORAGE_NAMESPACE},
    recovery::{self, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{encode_key_source_v2, KeyScope, KeySlot, KeySource},
    secret::Secret,
    store::{read_audit_read_only, EncryptedStore},
    test_support::{open_ready_sqlite, TestTempDir},
    MasterKey,
};
use std::{
    ffi::CString,
    fs,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{symlink, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::SystemTime,
};

const SCOPE: KeyScope = KeyScope::from_bytes([0x42; 16]);
const MACHINE: &str = "0123456789abcdef0123456789abcdef";
const NATIVE: KeySource = KeySource::SystemCredential;

struct Vault {
    _root: TestTempDir,
    home: PathBuf,
    dir: PathBuf,
    keys: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("scoped-recover-{label}"));
        let home = root.canonicalize().unwrap();
        let dir = home.join("share/cortexkit/claustrum");
        let keys = dir.with_file_name("claustrum-key");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir(&keys).unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(home.join("memory")).unwrap();
        symlink(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../credentials-core/tests/fixtures/systemd-creds-stand-in.sh"
            ),
            home.join("systemd-creds"),
        )
        .unwrap();
        fs::write(dir.with_file_name("machine-id"), format!("{MACHINE}\n")).unwrap();
        let name = dir.with_file_name("vault-key-name");
        fs::write(
            &name,
            format!("version:1\nmachine-id:{MACHINE}\nscope:{SCOPE}\n"),
        )
        .unwrap();
        cortexkit_lease::protect_file(&name).unwrap();
        let vault = Self {
            _root: root,
            home,
            dir,
            keys,
        };
        vault.legacy_files().iter().for_each(|path| {
            fs::write(path, b"unscoped fixture, not a key").unwrap();
        });
        vault
    }

    fn marker(&self) -> PathBuf {
        self.dir.join("key-source")
    }

    fn db(&self) -> PathBuf {
        self.dir.join("store.db")
    }

    fn legacy_files(&self) -> [PathBuf; 3] {
        ["master-key.cred", "master-key-next.cred", "sealed-key.json"].map(|p| self.keys.join(p))
    }

    fn credential_file(&self, next: bool) -> (String, PathBuf) {
        let slot = if next {
            "master-key-next"
        } else {
            "master-key"
        };
        let service = keychain_service_for(&self.dir).unwrap().replace(':', "-");
        (
            format!("{service}-{SCOPE}.{slot}"),
            self.keys.join(format!("{slot}-{SCOPE}.cred")),
        )
    }

    fn put_credential(&self, next: bool, key: &MasterKey) {
        let (name, path) = self.credential_file(next);
        let hex = Secret::new(
            key.as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        );
        fs::write(
            &path,
            STANDARD.encode(format!("{name}\n{name}\n{}\n", hex.expose())),
        )
        .unwrap();
        cortexkit_lease::protect_file(&path).unwrap();
    }

    fn source(&self, source: Option<&KeySource>) {
        fs::write(self.marker(), encode_key_source_v2(SCOPE, source).unwrap()).unwrap();
    }

    fn seal(&self) {
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.db().to_str().unwrap().into(),
            },
        };
        let sqlite = open_ready_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master()).unwrap();
        let store = EncryptedStore::open(sqlite, master()).unwrap();
        let key = words();
        store
            .stage_recovery_key(RecoveryChange::Created, &key)
            .unwrap();
        store.publish_recovery_wrap(&self.dir, &key).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate_in(&mut command, &self.home);
        command
            .env(isolated_cli::SYSTEMD_CREDS, self.home.join("systemd-creds"))
            .env("CK_TEST_KEY_MEMORY", self.home.join("memory"))
            .args(args);
        command
    }

    fn recover(&self) -> Output {
        let mut child = self
            .command(&["recover", "--words-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = Secret::new(format!("{}\n", recovery::encode_words(&words()).expose()));
        match child
            .stdin
            .take()
            .unwrap()
            .write_all(input.expose().as_bytes())
        {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
            Err(_) => panic!("could not send recovery input"),
        }
        let result = child.wait_with_output().unwrap();
        assert!([&result.stdout, &result.stderr].into_iter().all(|bytes| {
            let phrase = input.expose().trim_end().as_bytes();
            !bytes.windows(phrase.len()).any(|part| part == phrase)
        }));
        result
    }

    fn used_count(&self) -> usize {
        read_audit_read_only(&self.db(), None)
            .unwrap()
            .iter()
            .filter(|row| row.op == "recovery_used")
            .count()
    }

    fn assert_key_opens(&self, source: KeySource) {
        assert_eq!(
            fs::read(self.marker()).unwrap(),
            encode_key_source_v2(SCOPE, Some(&source)).unwrap()
        );
        // A new process must be able to read the key under the selected name.
        let output = self.command(&["key", "status", "--json"]).output().unwrap();
        assert!(output.status.success());
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["open"], true);
    }

    fn assert_opens(&self, source: KeySource) {
        self.assert_key_opens(source);
        assert!(self
            .command(&["verify-audit", "--store"])
            .output()
            .unwrap()
            .status
            .success());
    }
}

fn master() -> MasterKey {
    MasterKey::from_bytes([0x36; 32])
}

fn words() -> RecoveryKey {
    RecoveryKey::new([0x57; 32])
}

#[derive(PartialEq, Eq)]
struct FileState {
    bytes: Vec<u8>,
    mode: u32,
    modified: SystemTime,
}

fn snapshot(path: &Path) -> FileState {
    let metadata = fs::metadata(path).unwrap();
    FileState {
        bytes: fs::read(path).unwrap(),
        mode: metadata.permissions().mode(),
        modified: metadata.modified().unwrap(),
    }
}

fn assert_recovered(output: Output, verb: &str) {
    assert!(
        output.status.success(),
        "recovery failed with {:?}",
        output.status.code()
    );
    assert_eq!(
        output.stdout,
        format!("{verb} {}\n", master().key_id().to_hex()).as_bytes()
    );
}

fn assert_refusal(output: Output, code: i32, text: &str) {
    assert_eq!(output.status.code(), Some(code));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains(text));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("--set-aside"));
}

#[test]
fn scoped_words_stdin_installs_into_pending_absent_and_repairable_custody() {
    for (label, record) in [
        ("pending", Some(encode_key_source_v2(SCOPE, None).unwrap())),
        ("absent", None),
        (
            "selected",
            Some(encode_key_source_v2(SCOPE, Some(&NATIVE)).unwrap()),
        ),
        ("wrong-v1", Some(b"version:1\npassword\n".to_vec())),
        ("empty", Some(Vec::new())),
        ("malformed-v1", Some(b"version:1\nunknown\n".to_vec())),
        (
            "wrong-v2",
            Some(b"version:2\nscope:wrong\nkeychain\n".to_vec()),
        ),
        (
            "wrong-scope",
            Some(encode_key_source_v2(KeyScope::from_bytes([0x21; 16]), Some(&NATIVE)).unwrap()),
        ),
    ] {
        let vault = Vault::new(label);
        vault.seal();
        if let Some(record) = record {
            fs::write(vault.marker(), record).unwrap();
        }
        let legacy = vault.legacy_files().map(|p| snapshot(&p));
        let authority = snapshot(&vault.dir.with_file_name("vault-key-name"));
        assert_recovered(vault.recover(), "recovered");
        vault.assert_opens(NATIVE);
        assert!(vault.credential_file(false).1.is_file());
        assert!(!vault.credential_file(true).1.exists());
        assert!(vault.legacy_files().map(|p| snapshot(&p)) == legacy);
        assert!(snapshot(&vault.dir.with_file_name("vault-key-name")) == authority);
        assert_eq!(vault.used_count(), 1);
        assert_recovered(vault.recover(), "already_recovered");
        assert_eq!(vault.used_count(), 1);
    }
}

#[test]
fn scoped_recovery_repairs_a_record_that_names_a_working_operator_file() {
    let vault = Vault::new("wrong-operator-file");
    vault.seal();
    let path = vault.home.join("operator-key");
    KeySource::OperatorPath { path: path.clone() }
        .backend()
        .store_slot(&vault.dir, KeySlot::Current, &master())
        .unwrap();
    fs::write(
        vault.marker(),
        format!("version:1\nfile:{}\n", path.display()),
    )
    .unwrap();
    let before = snapshot(&path);
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: inotify_init1 takes only flags and returns a fresh descriptor on success.
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    assert!(fd >= 0, "could not monitor operator file opens");
    // SAFETY: the successful call above transferred the descriptor to this test.
    let mut opens = unsafe { fs::File::from_raw_fd(fd) };
    // SAFETY: opens owns the live inotify descriptor and c_path is NUL terminated.
    assert!(
        unsafe { libc::inotify_add_watch(opens.as_raw_fd(), c_path.as_ptr(), libc::IN_OPEN) } >= 0
    );

    assert_recovered(vault.recover(), "recovered");
    vault.assert_opens(NATIVE);
    let mut event = [0; 512];
    assert_eq!(
        opens.read(&mut event).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(snapshot(&path) == before);
    assert!(
        opens.read(&mut event).unwrap() > 0,
        "the monitor missed a known open"
    );
    assert_eq!(vault.used_count(), 1);
}

#[test]
fn scoped_recovery_keeps_unknown_and_nonregular_key_source_records() {
    for (label, detail) in [
        ("unknown", "unknown version"),
        ("directory", "must be a regular file"),
        ("link", "must not be a link"),
    ] {
        let vault = Vault::new(label);
        vault.seal();
        vault.put_credential(false, &master());
        vault.put_credential(true, &MasterKey::from_bytes([0x63; 32]));
        let marker = vault.marker();
        let target = vault.home.join("outside-record");
        match label {
            "unknown" => fs::write(&marker, b"version:9\nkeychain\n").unwrap(),
            "directory" => fs::create_dir(&marker).unwrap(),
            _ => {
                fs::write(&target, b"version:1\npassword\n").unwrap();
                symlink(&target, &marker).unwrap();
            }
        }
        let tracked = [
            vault.dir.with_file_name("vault-key-name"),
            vault.db(),
            vault.credential_file(false).1,
            vault.credential_file(true).1,
        ];
        let before = tracked.each_ref().map(|p| snapshot(p));
        let marker_before = fs::symlink_metadata(&marker).unwrap();
        assert_refusal(vault.recover(), 4, detail);
        assert!(tracked.each_ref().map(|p| snapshot(p)) == before);
        assert_eq!(vault.used_count(), 0);
        assert!(!vault.home.join("arguments").exists());
        let marker_after = fs::symlink_metadata(&marker).unwrap();
        assert_eq!(marker_after.file_type(), marker_before.file_type());
        assert_eq!(
            marker_after.modified().unwrap(),
            marker_before.modified().unwrap()
        );
        match label {
            "unknown" => assert_eq!(fs::read(marker).unwrap(), b"version:9\nkeychain\n"),
            "directory" => assert!(fs::read_dir(marker).unwrap().next().is_none()),
            _ => {
                assert_eq!(fs::read_link(marker).unwrap(), target);
                assert_eq!(fs::read(target).unwrap(), b"version:1\npassword\n");
            }
        }
    }
}

#[test]
fn scoped_matching_current_repairs_pending_absent_and_wrong_without_reinstall() {
    for (label, record) in [
        ("pending", Some(encode_key_source_v2(SCOPE, None).unwrap())),
        ("absent", None),
        ("wrong", Some(b"version:2\nmalformed\n".to_vec())),
    ] {
        let vault = Vault::new(label);
        vault.seal();
        if let Some(record) = record {
            fs::write(vault.marker(), record).unwrap();
        }
        vault.put_credential(false, &master());
        let current = vault.credential_file(false).1;
        let before = snapshot(&current);
        assert_recovered(vault.recover(), "already_recovered");
        assert!(snapshot(&current) == before);
        assert_eq!(vault.used_count(), 0);
        vault.assert_opens(NATIVE);
    }
}

#[test]
fn scoped_mixed_slots_are_refused_in_both_orders_without_changes() {
    for (label, current_matches, record) in [
        ("matching-current", true, Some(NATIVE)),
        ("matching-next", false, Some(NATIVE)),
        ("pending-other-current", false, None),
    ] {
        let vault = Vault::new(label);
        vault.seal();
        vault.source(record.as_ref());
        let other = MasterKey::from_bytes([0x67; 32]);
        vault.put_credential(!current_matches, &master());
        vault.put_credential(current_matches, &other);
        let tracked = [
            vault.marker(),
            vault.credential_file(false).1,
            vault.credential_file(true).1,
            vault.db(),
        ];
        let before = tracked.each_ref().map(|p| snapshot(p));
        assert_refusal(vault.recover(), 20, "key_store_occupied");
        assert!(tracked.each_ref().map(|p| snapshot(p)) == before);
        assert_eq!(vault.used_count(), 0);
    }
}

#[test]
fn scoped_unopenable_credential_is_preserved_before_install() {
    let vault = Vault::new("unopenable-credential");
    vault.seal();
    vault.source(Some(&NATIVE));
    let current = vault.credential_file(false).1;
    let old = STANDARD.encode("not-the-scoped-credential-name\n");
    fs::write(&current, &old).unwrap();
    cortexkit_lease::protect_file(&current).unwrap();
    let old_path = current.with_extension("cred.unopened");
    assert_recovered(vault.recover(), "recovered");
    assert!(fs::read(old_path).unwrap() == old.as_bytes());
    vault.assert_opens(NATIVE);
}

#[test]
fn scoped_rotation_keeps_the_recovered_scope_and_leaves_legacy_slots_alone() {
    let vault = Vault::new("rotate-after-recovery");
    vault.seal();
    vault.source(None);
    assert_recovered(vault.recover(), "recovered");
    let marker = snapshot(&vault.marker());
    let legacy = vault.legacy_files().map(|p| snapshot(&p));
    let current = vault.credential_file(false).1;
    let previous = fs::read(&current).unwrap();
    let rotated = vault.command(&["rotate-master-key"]).output().unwrap();
    assert!(rotated.status.success());
    assert!(snapshot(&vault.marker()) == marker);
    assert!(vault.legacy_files().map(|p| snapshot(&p)) == legacy);
    assert!(fs::read(current).unwrap() != previous);
    assert!(!vault.credential_file(true).1.exists());
    vault.assert_opens(NATIVE);
}

#[test]
fn scoped_never_keyed_uncertain_and_operator_override_refuse_before_input() {
    let vault = Vault::new("early-refusal");
    vault.source(None);
    let recover = || {
        vault
            .command(&["recover", "--words-stdin"])
            .output()
            .unwrap()
    };
    let before = snapshot(&vault.marker());
    assert_refusal(recover(), 18, "put the backup's files into this folder");
    fs::write(vault.db(), b"not SQLite").unwrap();
    assert_refusal(recover(), 18, "recovery_store_unreadable");
    let operator = vault.home.join("operator-file");
    fs::write(&operator, b"not a key").unwrap();
    let operator_before = snapshot(&operator);
    let with_override = |from_env| {
        let mut command = vault.command(&["recover"]);
        if from_env {
            command
                .arg("--words-stdin")
                .env("CK_MASTER_KEY_PATH", &operator);
        } else {
            command.arg("--key-path").arg(&operator);
        }
        command.output().unwrap()
    };
    assert_refusal(with_override(false), 4, "operator key file");
    assert_refusal(with_override(true), 4, "operator key file");
    assert!(snapshot(&operator) == operator_before);
    assert!(snapshot(&vault.marker()) == before);
    assert!(!vault.home.join("arguments").exists());
}

#[test]
fn scoped_wrong_record_names_the_setup_step_only_when_never_keyed() {
    let vault = Vault::new("wrong-record-store-state");
    let marker = vault.marker();
    fs::write(&marker, b"version:1\npassword\n").unwrap();
    let before = snapshot(&marker);
    let authority = vault.dir.with_file_name("vault-key-name");
    let authority_before = snapshot(&authority);
    let legacy = vault.legacy_files().map(|p| snapshot(&p));
    let check = || vault.command(&["bootstrap", "--check"]).output().unwrap();

    assert_refusal(
        vault.recover(),
        18,
        "put the backup's files into this folder",
    );
    assert_refusal(check(), 4, "move key-source out of the vault folder");

    fs::write(vault.db(), b"not SQLite").unwrap();
    let uncertain = vault.recover();
    assert!(!String::from_utf8_lossy(&uncertain.stderr).contains("move key-source"));
    assert_refusal(uncertain, 18, "recovery_store_unreadable");
    let uncertain = check();
    assert!(!String::from_utf8_lossy(&uncertain.stderr).contains("move key-source"));
    assert_refusal(uncertain, 4, "the store must be readable");
    assert!(snapshot(&marker) == before);
    assert!(!vault.home.join("arguments").exists());

    fs::remove_file(vault.db()).unwrap();
    let moved = vault.home.join("saved-key-source");
    fs::rename(&marker, &moved).unwrap();
    assert!(vault
        .command(&["bootstrap"])
        .output()
        .unwrap()
        .status
        .success());
    vault.assert_key_opens(NATIVE);
    assert!(vault.credential_file(false).1.is_file());
    assert!(!vault.credential_file(true).1.exists());
    assert!(snapshot(&moved) == before);
    assert!(snapshot(&authority) == authority_before);
    assert!(vault.legacy_files().map(|p| snapshot(&p)) == legacy);
}

#[test]
fn scoped_recovery_needs_a_selected_record_to_ignore_unsafe_key_name() {
    let vault = Vault::new("unsafe-key-name");
    vault.seal();
    vault.put_credential(false, &master());
    let name = vault.dir.with_file_name("vault-key-name");
    fs::set_permissions(&name, fs::Permissions::from_mode(0o644)).unwrap();
    let name_before = snapshot(&name);
    let slot = vault.credential_file(false).1;
    let current_before = snapshot(&slot);

    assert_refusal(vault.recover(), 4, "vault-key-name");
    assert!(!vault.marker().exists());
    vault.source(None);
    let pending = snapshot(&vault.marker());
    assert_refusal(vault.recover(), 4, "vault-key-name");
    assert!(snapshot(&vault.marker()) == pending);
    assert!(!vault.home.join("arguments").exists());

    vault.source(Some(&NATIVE));
    let selected = snapshot(&vault.marker());
    assert_recovered(vault.recover(), "already_recovered");
    vault.assert_opens(NATIVE);
    assert!(snapshot(&vault.marker()) == selected);
    assert!(snapshot(&name) == name_before);
    assert!(snapshot(&slot) == current_before);
    assert_eq!(vault.used_count(), 0);
}

#[test]
fn scoped_forgotten_password_is_preserved_when_native_custody_is_unavailable() {
    let vault = Vault::new("forgotten-password");
    vault.source(Some(&KeySource::Password));
    let no_native = |args: &[&str]| {
        let mut command = vault.command(args);
        command.env(
            isolated_cli::SYSTEMD_CREDS,
            vault.home.join("no-systemd-creds"),
        );
        command
    };
    let first = Secret::new("synthetic forgotten password\n".to_owned());
    let mut child = no_native(&["bootstrap", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(first.expose().as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
    for key in fs::read_dir(vault.home.join("memory")).unwrap() {
        fs::remove_file(key.unwrap().path()).unwrap();
    }
    vault.seal();
    let old = fs::read(vault.keys.join(format!("sealed-key-{SCOPE}.json"))).unwrap();
    let phrase = Secret::new(format!("{}\n", recovery::encode_words(&words()).expose()));
    let password = Secret::new("synthetic replacement password\n".to_owned());
    let (status, screen) = terminal_cli::run(
        no_native(&["recover"]),
        &[
            (
                "Recovery words (hidden): ",
                phrase.expose().as_bytes(),
                true,
            ),
            (
                "New vault password (hidden): ",
                password.expose().as_bytes(),
                true,
            ),
            ("Again (hidden): ", password.expose().as_bytes(), true),
        ],
    );
    assert!(!screen.contains(phrase.expose().trim_end()));
    assert!(!screen.contains(password.expose().trim_end()));
    assert_eq!(status.code(), Some(0));
    assert!(screen.contains(&format!("recovered {}", master().key_id().to_hex())));
    assert!(fs::read(vault.keys.join(format!("sealed-key-{SCOPE}.replaced.json"))).unwrap() == old);
    vault.assert_opens(KeySource::Password);
    assert_eq!(vault.used_count(), 1);

    let current = vault.keys.join(format!("sealed-key-{SCOPE}.json"));
    let before = snapshot(&current);
    vault.source(Some(&NATIVE));
    assert_recovered(vault.recover(), "already_recovered");
    assert!(snapshot(&current) == before);
    assert!(!vault.credential_file(false).1.exists());
    assert_eq!(vault.used_count(), 1);
    vault.assert_opens(KeySource::Password);
}

#[test]
fn scoped_backup_and_move_refusals_precede_input_and_store_reads() {
    let vault = Vault::new("refusal-order");
    fs::write(vault.db(), b"store state is uncertain").unwrap();
    fs::write(vault.marker(), b"version:9\n").unwrap();
    let backup = || vault.command(&["recover", "--from-backup", "--account-file", "not-read"]);
    assert_refusal(
        backup().arg("--set-aside").output().unwrap(),
        54,
        "another empty folder",
    );
    assert_refusal(backup().output().unwrap(), 4, "key-source");
    assert_eq!(fs::read(vault.marker()).unwrap(), b"version:9\n");
    vault.source(None);
    assert_refusal(
        backup()
            .env("CK_MASTER_KEY_PATH", vault.home.join("not-read"))
            .output()
            .unwrap(),
        4,
        "operator key file",
    );
    assert_refusal(backup().output().unwrap(), 32, "backup_vault_exists");
    assert!(!vault.home.join("arguments").exists());
}
