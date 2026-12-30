#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{keychain_service_for, MODULE_ID, STORAGE_NAMESPACE},
    recovery::{self, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{Custody, CustodyState, KeyNameState, KeyScope, KeySlot, KeySource},
    secret::Secret,
    store::EncryptedStore,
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
            fs::{symlink, DirBuilderExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::SystemTime,
};

const SLOTS: [&str; 2] = ["master-key", "master-key-next"];

struct Fixture {
    _root: TestTempDir,
    home: PathBuf,
    data: PathBuf,
    live: PathBuf,
    vault: PathBuf,
    service: String,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("keep-both-{label}"));
        let home = root.canonicalize().unwrap();
        let data = home.join("share");
        let live = data.join("cortexkit");
        let vault = live.join("claustrum");
        fs::create_dir(&data).unwrap();
        private_dir(&live);
        private_dir(&vault);
        private_dir(&live.join("claustrum-key"));
        fs::write(live.join("machine-id"), format!("{:032x}\n", 0)).unwrap();
        fs::write(vault.join("key-source"), b"version:1\nsystem-credential\n").unwrap();
        symlink(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../credentials-core/tests/fixtures/systemd-creds-stand-in.sh"
            ),
            home.join("systemd-creds"),
        )
        .unwrap();
        // Keep only the backend's verb and credential-name trace, not its inputs.
        for file in ["input", "environment"] {
            symlink("/dev/null", home.join(file)).unwrap();
        }
        let service = keychain_service_for(&vault).unwrap().replace(':', "-");
        Self {
            _root: root,
            home,
            data,
            live,
            vault,
            service,
        }
    }

    fn command(&self, binary: &str) -> Command {
        let mut command = dev_command(ckdev_binary(binary));
        isolated_cli::isolate_in(&mut command, &self.home);
        command.env(isolated_cli::SYSTEMD_CREDS, self.home.join("systemd-creds"));
        command
    }

    fn auth(&self, args: &[&str]) -> Command {
        let mut command = self.command(env!("CARGO_BIN_EXE_ck-auth"));
        command.args(args);
        command
    }

    fn prepare_and_swap(&self, step: u8, operator: Option<&Path>) -> (KeyScope, PathBuf) {
        let prepared = self
            .data
            .join(format!("cortexkit.before-20400101-{step:06}"));
        private_dir(&prepared);
        let vault = prepared.join("claustrum");
        private_dir(&vault);
        let name = prepared.join("vault-key-name");
        let id = format!("{step:032x}");
        fs::write(prepared.join("machine-id"), format!("{id}\n")).unwrap();
        let mut command = self.command(env!("CARGO_BIN_EXE_ck-claustrum"));
        command
            .args(["copied", "--separate"])
            .arg(&vault)
            .arg("--record")
            .arg(&name)
            .args(["--machine-id", &id, "--json"]);
        if let Some(path) = operator {
            command.env("CK_MASTER_KEY_PATH", path);
        }
        let before = self.trace();
        let out = success(command.output().unwrap());
        let expected = if operator.is_some() {
            "{\"separate\":true,\"operator_key\":true}\n"
        } else {
            "{\"separate\":true}\n"
        };
        assert_eq!(out, expected.as_bytes());
        assert_eq!(self.trace(), before, "preparation called the key backend");
        assert!(!prepared.join("claustrum-key").exists());

        // Emulate the service's stopped swap. Nothing ran in the prepared root.
        let saved = self.home.join(format!("saved-{step}"));
        fs::rename(&self.live, &saved).unwrap();
        fs::rename(&prepared, &self.live).unwrap();
        let custody = Custody::read(&self.vault, &self.data);
        let scope = custody.scope().expect("the swap must preserve a scope");
        assert!(matches!(custody.state(), CustodyState::Pending));
        assert!(matches!(custody.key_name(), KeyNameState::Matching(_)));
        assert_eq!(
            fs::read_to_string(self.live.join("vault-key-name")).unwrap(),
            format!("version:1\nmachine-id:{id}\nscope:{scope}\n")
        );
        assert_eq!(
            fs::read_to_string(self.vault.join("key-source")).unwrap(),
            format!("version:2\nscope:{scope}\npending\n")
        );
        (scope, saved)
    }

    fn setup(&self, scope: KeyScope) -> Vec<u8> {
        let out = success(self.auth(&["bootstrap"]).output().unwrap());
        self.assert_selected(scope);
        out
    }

    fn assert_selected(&self, scope: KeyScope) {
        let custody = Custody::read(&self.vault, &self.data);
        assert!(matches!(custody.key_name(), KeyNameState::Matching(_)));
        assert_eq!(
            fs::read_to_string(self.vault.join("key-source")).unwrap(),
            format!("version:2\nscope:{scope}\nsystem-credential\n")
        );
        let status = success(self.auth(&["key", "status", "--json"]).output().unwrap());
        let status: serde_json::Value = serde_json::from_slice(&status).unwrap();
        assert_eq!(status["key_source"], "system-credential");
        assert_eq!(status["open"], true);
    }

    fn restore_original(&self, saved: &Path) {
        fs::rename(&self.live, self.home.join("scoped-tree")).unwrap();
        fs::rename(saved, &self.live).unwrap();
        self.assert_store_opens();
    }

    fn assert_store_opens(&self) {
        let output = self
            .command(env!("CARGO_BIN_EXE_ck-claustrum"))
            .args(["copied", "--check", "--json"])
            .output()
            .unwrap();
        assert_eq!(success(output), b"{\"opens\":true}\n");
    }

    fn put_original_slots(&self, root: &Path) {
        for (slot, byte) in SLOTS.into_iter().zip([0x36, 0x37]) {
            let name = format!("{}.{slot}", self.service);
            let hex = Secret::new(format!("{byte:02x}").repeat(32));
            let sealed =
                Secret::new(STANDARD.encode(format!("{name}\n{name}\n{}\n", hex.expose())));
            let file = credential(root, slot, None);
            fs::write(&file, sealed.expose()).unwrap();
            cortexkit_lease::protect_file(&file).unwrap();
        }
    }

    fn expose_original_names(&self, saved: &Path) -> Vec<UnopenedFile> {
        // Make the legacy names visible at the live path even though the swap moved
        // the original sibling folder. This also covers a backend that returns late.
        if !self.live.join("claustrum-key").exists() {
            private_dir(&self.live.join("claustrum-key"));
        }
        SLOTS
            .into_iter()
            .flat_map(|slot| {
                let old = credential(saved, slot, None);
                let visible = credential(&self.live, slot, None);
                fs::copy(&old, &visible).unwrap();
                [UnopenedFile::new(old), UnopenedFile::new(visible)]
            })
            .collect()
    }

    fn trace(&self) -> String {
        match fs::read_to_string(self.home.join("arguments")) {
            Ok(args) => args,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => panic!("could not read key backend trace: {error}"),
        }
    }

    fn assert_scoped_trace(&self, scope: KeyScope) {
        let trace = self.trace();
        for slot in SLOTS {
            let legacy = format!("--name={}.{slot}", self.service);
            assert!(
                !trace.lines().any(|line| line == legacy),
                "used legacy {slot}"
            );
        }
        let wanted = format!("--name={}-{scope}.master-key", self.service);
        assert!(
            trace.lines().any(|line| line == wanted),
            "did not use scoped Current"
        );
    }

    fn recover(&self) -> Output {
        let mut child = self
            .auth(&["recover", "--words-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let words = recovery::encode_words(&recovery_key());
        child
            .stdin
            .take()
            .unwrap()
            .write_all(words.expose().as_bytes())
            .expect("send synthetic recovery words");
        child.wait_with_output().unwrap()
    }
}

fn private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn credential(root: &Path, slot: &str, scope: Option<KeyScope>) -> PathBuf {
    let file = match scope {
        Some(scope) => format!("{slot}-{scope}.cred"),
        None => format!("{slot}.cred"),
    };
    root.join("claustrum-key").join(file)
}

fn original_key() -> MasterKey {
    MasterKey::from_bytes([0x36; 32])
}

fn recovery_key() -> RecoveryKey {
    RecoveryKey::new([0x57; 32])
}

fn seal(vault: &Path, key: MasterKey, recoverable: bool) {
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: vault.join("store.db").to_str().unwrap().into(),
        },
    };
    let sqlite = open_ready_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
    let store = EncryptedStore::open(sqlite, key).unwrap();
    if recoverable {
        let key = recovery_key();
        store
            .stage_recovery_key(RecoveryChange::Created, &key)
            .unwrap();
        store.publish_recovery_wrap(vault, &key).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }
}

fn copy_tree(from: &Path, to: &Path) {
    private_dir(to);
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            assert!(entry.file_type().unwrap().is_file());
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn synthetic_key(path: &Path, name: &str) -> MasterKey {
    // Decode the synthetic systemd credential without running a native key store.
    let sealed = Secret::new(fs::read(path).unwrap());
    let encoded = std::str::from_utf8(sealed.expose()).unwrap();
    let encoded = Secret::new(encoded.lines().collect::<String>());
    let plaintext = Secret::new(
        STANDARD
            .decode(encoded.expose())
            .unwrap_or_else(|_| panic!("decode test credential")),
    );
    let plaintext = std::str::from_utf8(plaintext.expose()).unwrap();
    let mut lines = plaintext.lines();
    assert!(lines.next() == Some(name));
    assert!(lines.next() == Some(name));
    let hex = lines.next().unwrap();
    assert_eq!(hex.len(), 64);
    assert!(lines.next().is_none());
    let mut bytes = Secret::new([0u8; 32]).into_inner();
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    MasterKey::from_bytes(*bytes)
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "command exited with {}",
        output.status
    );
    output.stdout
}

#[derive(PartialEq, Eq)]
struct Snapshot {
    bytes: Vec<u8>,
    mode: u32,
    modified: SystemTime,
}

fn snapshot(path: &Path) -> Snapshot {
    let metadata = fs::metadata(path).unwrap();
    Snapshot {
        bytes: fs::read(path).unwrap(),
        mode: metadata.permissions().mode(),
        modified: metadata.modified().unwrap(),
    }
}

struct UnopenedFile {
    path: PathBuf,
    before: Snapshot,
    events: fs::File,
}

impl UnopenedFile {
    fn new(path: PathBuf) -> Self {
        let before = snapshot(&path);
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: inotify_init1 takes only flags and returns a fresh descriptor on success.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "could not monitor file opens");
        // SAFETY: the successful call above transferred the descriptor to this test.
        let events = unsafe { fs::File::from_raw_fd(fd) };
        // SAFETY: events owns the descriptor and name is NUL terminated.
        assert!(
            unsafe { libc::inotify_add_watch(events.as_raw_fd(), name.as_ptr(), libc::IN_OPEN) }
                >= 0
        );
        Self {
            path,
            before,
            events,
        }
    }

    fn assert_untouched(mut self) {
        let mut events = [0; 512];
        assert_eq!(
            self.events.read(&mut events).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "{} was opened or removed",
            self.path.display()
        );
        assert!(
            snapshot(&self.path) == self.before,
            "{} changed",
            self.path.display()
        );
        assert!(
            self.events.read(&mut events).unwrap() > 0,
            "monitor missed a known open"
        );
    }
}

#[test]
fn keep_both_never_uses_legacy_current_or_next_even_if_they_appear_late() {
    for early in [true, false] {
        let f = Fixture::new(if early { "early-slots" } else { "late-slots" });
        seal(&f.vault, original_key(), false);
        let mut original_watch = Vec::new();
        if early {
            f.put_original_slots(&f.live);
            original_watch
                .extend(SLOTS.map(|slot| UnopenedFile::new(credential(&f.live, slot, None))));
        }
        let (scope, saved) = f.prepare_and_swap(1, None);
        for (mut watch, slot) in original_watch.into_iter().zip(SLOTS) {
            watch.path = credential(&saved, slot, None);
            watch.assert_untouched();
        }
        if !early {
            f.setup(scope);
            f.put_original_slots(&saved);
        }
        let legacy = f.expose_original_names(&saved);
        let current = credential(&f.live, SLOTS[0], Some(scope));
        let previous_current = (!early).then(|| snapshot(&current));
        f.setup(scope);
        if let Some(previous) = previous_current {
            assert!(snapshot(&current) == previous);
        }
        assert!(!credential(&f.live, SLOTS[1], Some(scope)).exists());
        let key = synthetic_key(&current, &format!("{}-{scope}.master-key", f.service));
        assert_ne!(key.key_id(), original_key().key_id());
        seal(&f.vault, key, false);
        f.assert_store_opens();
        f.assert_scoped_trace(scope);
        legacy.into_iter().for_each(UnopenedFile::assert_untouched);
        f.restore_original(&saved);
    }
}

#[test]
fn keep_both_twice_keeps_distinct_scopes_and_a_whole_data_home_copy_matches() {
    let f = Fixture::new("twice");
    f.put_original_slots(&f.live);
    seal(&f.vault, original_key(), false);
    let (first, original) = f.prepare_and_swap(1, None);
    f.setup(first);
    let first_current = snapshot(&credential(&f.live, SLOTS[0], Some(first)));
    let first_name = snapshot(&f.live.join("vault-key-name"));
    let (second, first_tree) = f.prepare_and_swap(2, None);
    assert_ne!(first, second);
    f.setup(second);
    assert!(snapshot(&credential(&first_tree, SLOTS[0], Some(first))) == first_current);
    assert!(snapshot(&first_tree.join("vault-key-name")) == first_name);
    assert!(!credential(&f.live, SLOTS[0], Some(first)).exists());
    f.assert_scoped_trace(first);
    f.assert_scoped_trace(second);

    let copied_home = f.home.join("copied-data");
    copy_tree(&f.data, &copied_home);
    let copied_dir = copied_home.join("cortexkit/claustrum");
    let custody = Custody::read(&copied_dir, &copied_home);
    assert!(matches!(custody.key_name(), KeyNameState::Matching(_)));
    assert!(matches!(
        custody.state(),
        CustodyState::Selected(KeySource::SystemCredential)
    ));
    assert_eq!(custody.scope(), Some(second));
    fs::remove_file(copied_dir.join("key-source")).unwrap();
    let custody = Custody::read(&copied_dir, &copied_home);
    assert!(matches!(custody.state(), CustodyState::Pending));
    assert_eq!(custody.scope(), Some(second));
    f.restore_original(&original);
}

#[test]
fn keep_both_setup_after_folder_loss_adopts_only_its_own_current() {
    let f = Fixture::new("lost-folder");
    f.put_original_slots(&f.live);
    seal(&f.vault, original_key(), false);
    let (scope, saved) = f.prepare_and_swap(1, None);
    f.setup(scope);
    let current = credential(&f.live, SLOTS[0], Some(scope));
    let before = snapshot(&current);
    let name = snapshot(&f.live.join("vault-key-name"));
    let legacy = f.expose_original_names(&saved);
    fs::remove_dir_all(&f.vault).unwrap();
    let output = success(
        f.auth(&["bootstrap", "--check", "--json"])
            .output()
            .unwrap(),
    );
    let reply: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(reply["existing"], true);
    assert_eq!(reply["key_source"], "system-credential");
    assert!(!f.vault.exists());
    assert!(f.setup(scope).starts_with(b"already provisioned"));
    assert!(snapshot(&current) == before);
    assert!(snapshot(&f.live.join("vault-key-name")) == name);
    f.assert_scoped_trace(scope);
    legacy.into_iter().for_each(UnopenedFile::assert_untouched);
    f.restore_original(&saved);
}

#[test]
fn keep_both_backup_restore_reinstalls_the_key_under_the_same_scope() {
    let f = Fixture::new("backup-restore");
    f.put_original_slots(&f.live);
    seal(&f.vault, original_key(), false);
    let (scope, saved) = f.prepare_and_swap(1, None);
    f.setup(scope);
    let current = credential(&f.live, SLOTS[0], Some(scope));
    let name = format!("{}-{scope}.master-key", f.service);
    let key = synthetic_key(&current, &name);
    let expected_key = key.key_id();
    seal(&f.vault, key, true);
    f.assert_store_opens();

    let restored = f.home.join("restored");
    private_dir(&restored);
    assert!(!f.vault.join("store.db-wal").exists());
    fs::copy(f.vault.join("store.db"), restored.join("store.db")).unwrap();
    copy_tree(&f.vault.join("recovery"), &restored.join("recovery"));
    fs::remove_dir_all(&f.vault).unwrap();
    fs::rename(restored, &f.vault).unwrap();
    fs::remove_file(&current).unwrap();
    let key_name = snapshot(&f.live.join("vault-key-name"));
    let legacy = f.expose_original_names(&saved);

    assert!(!f.vault.join("key-source").exists());
    assert_eq!(
        success(f.recover()),
        format!("recovered {}\n", expected_key.to_hex()).as_bytes()
    );
    f.assert_selected(scope);
    assert_eq!(synthetic_key(&current, &name).key_id(), expected_key);
    assert!(!credential(&f.live, SLOTS[1], Some(scope)).exists());
    assert!(snapshot(&f.live.join("vault-key-name")) == key_name);
    f.assert_store_opens();
    f.assert_scoped_trace(scope);
    legacy.into_iter().for_each(UnopenedFile::assert_untouched);
    f.restore_original(&saved);
}

#[test]
fn keep_both_reports_but_never_reads_or_adopts_the_operator_override() {
    let f = Fixture::new("operator-override");
    private_dir(&f.home.join("operator"));
    let path = f.home.join("operator/key");
    let operator_key = MasterKey::from_bytes([0x38; 32]);
    KeySource::OperatorPath { path: path.clone() }
        .backend()
        .store_slot(&f.vault, KeySlot::Current, &operator_key)
        .unwrap();
    let watched = UnopenedFile::new(path.clone());
    let (scope, _) = f.prepare_and_swap(1, Some(&path));
    let pending = snapshot(&f.vault.join("key-source"));
    let key_name = snapshot(&f.live.join("vault-key-name"));
    let setup = f
        .auth(&["bootstrap"])
        .env("CK_MASTER_KEY_PATH", &path)
        .output()
        .unwrap();
    assert_override_refusal(setup);
    assert!(snapshot(&f.vault.join("key-source")) == pending);
    assert!(f.trace().is_empty());
    f.setup(scope);

    let current = credential(&f.live, SLOTS[0], Some(scope));
    let name = format!("{}-{scope}.master-key", f.service);
    let key = synthetic_key(&current, &name);
    let expected_key = key.key_id();
    assert_ne!(expected_key, operator_key.key_id());
    seal(&f.vault, key, true);
    fs::remove_file(&current).unwrap();
    fs::remove_file(f.vault.join("key-source")).unwrap();
    let before = f.trace();
    let recover = f
        .auth(&["recover", "--words-stdin"])
        .env("CK_MASTER_KEY_PATH", &path)
        .output()
        .unwrap();
    assert_override_refusal(recover);
    assert_eq!(f.trace(), before);
    assert!(!current.exists());
    assert!(!f.vault.join("key-source").exists());
    assert_eq!(
        success(f.recover()),
        format!("recovered {}\n", expected_key.to_hex()).as_bytes()
    );
    f.assert_selected(scope);
    f.assert_store_opens();
    assert!(snapshot(&f.live.join("vault-key-name")) == key_name);
    watched.assert_untouched();
}

fn assert_override_refusal(output: Output) {
    assert_eq!(output.status.code(), Some(4));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("operator key file"));
    assert!(stderr.contains("remove"));
}
