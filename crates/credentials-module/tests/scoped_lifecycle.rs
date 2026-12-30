#![cfg(target_os = "linux")]

mod common;
#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{keychain_service_for, MODULE_ID, STORAGE_NAMESPACE},
    resolver::{encode_key_source_v2, Custody, KeyScope, KeySource, MasterKeyError},
    store::EncryptedStore,
    test_support::TestTempDir,
    usable::{open_store_read_only, read_db_key_id_read_only},
    MasterKey,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::SystemTime,
};
use subc_protocol::{
    session::{HealthStatus, ModuleControlResponse},
    Flags, Frame, FrameType, Priority, PROTOCOL_VERSION,
};
use subc_transport::write_frame;

const SCOPE: KeyScope = KeyScope::from_bytes([0x42; 16]);
const KEY: u8 = 0x37;
const MACHINE: &str = "0123456789abcdef0123456789abcdef";
const NATIVE: KeySource = KeySource::SystemCredential;
const SECRET: &[u8] = b"synthetic scoped lifecycle passphrase\n";

struct Vault {
    _root: TestTempDir,
    home: PathBuf,
    dir: PathBuf,
    keys: PathBuf,
}

impl Vault {
    fn new(label: &str, source: Option<&KeySource>) -> Self {
        let root = TestTempDir::new(format!("scoped-lifecycle-{label}"));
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
        let vault = Self {
            _root: root,
            home,
            dir,
            keys,
        };
        vault.source(source);
        fs::write(
            vault.dir.with_file_name("machine-id"),
            format!("{MACHINE}\n"),
        )
        .unwrap();
        fs::write(
            vault.name(),
            format!("version:1\nmachine-id:{MACHINE}\nscope:{SCOPE}\n"),
        )
        .unwrap();
        cortexkit_lease::protect_file(&vault.name()).unwrap();
        vault.credential(false, false);
        vault.credential(false, true);
        fs::write(vault.keys.join("sealed-key.json"), b"not scoped").unwrap();
        vault
    }

    fn marker(&self) -> PathBuf {
        self.dir.join("key-source")
    }
    fn name(&self) -> PathBuf {
        self.dir.with_file_name("vault-key-name")
    }
    fn data_home(&self) -> PathBuf {
        self.home.join("share")
    }

    fn source(&self, source: Option<&KeySource>) {
        fs::write(self.marker(), encode_key_source_v2(SCOPE, source).unwrap()).unwrap();
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.dir.join("store.db").to_str().unwrap().into(),
            },
        }
    }

    fn seal(&self) {
        let sqlite = open_sqlite(&self.descriptor()).unwrap();
        let key = MasterKey::from_bytes([KEY; 32]);
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        drop(EncryptedStore::open(sqlite, key).unwrap());
    }

    fn credential_file(&self, scoped: bool, next: bool) -> (String, PathBuf) {
        let slot = if next {
            "master-key-next"
        } else {
            "master-key"
        };
        let service = keychain_service_for(&self.dir).unwrap().replace(':', "-");
        if scoped {
            (
                format!("{service}-{SCOPE}.{slot}"),
                self.keys.join(format!("{slot}-{SCOPE}.cred")),
            )
        } else {
            (
                format!("{service}.{slot}"),
                self.keys.join(format!("{slot}.cred")),
            )
        }
    }

    fn credential(&self, scoped: bool, next: bool) {
        let (name, path) = self.credential_file(scoped, next);
        let key = format!("{KEY:02x}").repeat(32);
        fs::write(&path, STANDARD.encode(format!("{name}\n{name}\n{key}\n"))).unwrap();
        cortexkit_lease::protect_file(&path).unwrap();
    }

    fn command(&self, binary: &str) -> Command {
        let mut command = dev_command(ckdev_binary(binary));
        isolated_cli::isolate_in(&mut command, &self.home);
        command.env("CK_TEST_SYSTEMD_CREDS", self.home.join("systemd-creds"));
        command.env("CK_TEST_KEY_MEMORY", self.home.join("memory"));
        command
    }

    fn cli(&self, args: &[&str]) -> Output {
        self.command(env!("CARGO_BIN_EXE_ck-auth"))
            .args(args)
            .output()
            .unwrap()
    }

    fn preflight(&self, source: &str, existing: bool) {
        let report: Value =
            serde_json::from_slice(&ok(self.cli(&["bootstrap", "--check", "--json"]))).unwrap();
        assert_eq!(report["key_source"], source);
        assert_eq!(report["existing"], existing);
    }

    fn status(&self, source: Value, open: bool) {
        let report: Value =
            serde_json::from_slice(&ok(self.cli(&["key", "status", "--json"]))).unwrap();
        assert_eq!(report["key_source"], source);
        assert_eq!(report["open"], open);
    }

    fn selected_without_store(&self, expected: Option<KeySource>) {
        let result = Custody::read(&self.dir, &self.data_home()).select_source_without_store(None);
        match expected {
            Some(source) => assert_eq!(result.unwrap(), source),
            None => assert!(
                matches!(result, Err(MasterKeyError::KeySourceInvalid(reason)) if reason.contains("`ck auth bootstrap`") && reason.contains("`ck auth recover`"))
            ),
        }
    }

    fn assert_no_native_access(&self) {
        assert!(
            !self.home.join("arguments").exists(),
            "systemd was called before custody allowed slot access"
        );
    }
}

fn ok(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn refused(output: Output, expected: &str) {
    assert!(!output.status.success());
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains(expected), "{text}");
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

fn kept(vault: &Vault) -> Vec<(PathBuf, FileState)> {
    let mut paths: Vec<_> = fs::read_dir(&vault.keys)
        .unwrap()
        .chain(fs::read_dir(vault.home.join("memory")).unwrap())
        .map(|file| file.unwrap().path())
        .collect();
    paths.extend([
        vault.marker(),
        vault.name(),
        vault.dir.with_file_name("machine-id"),
    ]);
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let state = snapshot(&path);
            (path, state)
        })
        .collect()
}

fn control_frame(kind: FrameType, corr: u64, body: Vec<u8>) -> Frame {
    Frame::build(
        kind,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        body,
    )
    .unwrap()
}

async fn start(vault: &Vault, health: Option<HealthStatus>) -> Output {
    let storage = vault.descriptor();
    let supervisor = common::route_daemon::spawn_route_server(
        &vault.home,
        move |mut peer| async move {
            let hello = common::read_frame_timeout(&mut peer).await;
            assert_eq!(hello.header.ty, FrameType::Hello);
            let ack = json!({"negotiated_ver": PROTOCOL_VERSION, "subc_ops": [], "subc_capabilities": [], "storage": storage});
            write_frame(
                &mut peer,
                &control_frame(
                    FrameType::HelloAck,
                    hello.header.corr,
                    serde_json::to_vec(&ack).unwrap(),
                ),
            )
            .await
            .unwrap();
            if let Some(expected) = health {
                let result = common::control_rpc(&mut peer, 2, json!({"op":"health.check"})).await;
                assert_eq!(result.header.ty, FrameType::Response);
                let ModuleControlResponse::HealthCheck { status, .. } =
                    serde_json::from_slice(&result.body).unwrap()
                else {
                    panic!("expected a vault health report")
                };
                assert_eq!(status, expected);
                write_frame(&mut peer, &control_frame(FrameType::Goodbye, 3, Vec::new()))
                    .await
                    .unwrap();
            } else {
                // Keep the connection alive so closing it can't masquerade as a start refusal.
                while subc_transport::read_frame(&mut peer)
                    .await
                    .unwrap()
                    .is_some()
                {}
            }
        },
    );
    let mut command = vault.command(env!("CARGO_BIN_EXE_ck-claustrum"));
    command.arg("--subc").arg(&supervisor.connection);
    let output = tokio::time::timeout(
        common::SETUP_TIMEOUT,
        tokio::process::Command::from(command)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    drop(supervisor);
    output
}

#[tokio::test]
async fn pending_status_and_start_do_not_look_for_a_key_and_use_the_store_state() {
    let recovery = "this folder holds a vault whose key isn't set up here; run `ck auth recover`";
    for (state, start_error, refusal) in [
        ("empty", "no master key has been provisioned", None),
        ("keyed", recovery, Some(recovery)),
        ("corrupt", "cannot determine", Some("cannot determine")),
        ("dangling", "could not confirm", Some("could not confirm")),
    ] {
        let vault = Vault::new(state, None);
        vault.credential(true, false);
        vault.credential(true, true);
        let db = vault.dir.join("store.db");
        let missing = vault.dir.join("absent");
        match state {
            "keyed" => vault.seal(),
            "corrupt" => fs::write(&db, b"this is not SQLite").unwrap(),
            "dangling" => symlink(&missing, &db).unwrap(),
            _ => {}
        }
        let expected = kept(&vault);
        if state == "corrupt" {
            // Damage doesn't end the vault: it stays reachable, says so and gives nothing out.
            ok(start(&vault, Some(HealthStatus::Failing)).await);
        } else {
            refused(start(&vault, None).await, start_error);
        }
        vault.selected_without_store(None);
        if let Some(message) = refusal {
            for args in [
                ["key", "status"].as_slice(),
                &["bootstrap", "--check"],
                &["bootstrap"],
            ] {
                refused(vault.cli(args), message);
                assert!(
                    kept(&vault) == expected,
                    "{state}: {args:?} changed a slot or record"
                );
            }
        } else {
            let status = String::from_utf8(ok(vault.cli(&["key", "status"]))).unwrap();
            assert!(
                status.contains("has been chosen yet") && status.contains("`ck auth bootstrap`")
            );
            assert!(!status.contains("has no key"));
            vault.status(Value::Null, false);
        }
        assert!(!missing.exists());
        vault.assert_no_native_access();
        assert!(
            kept(&vault) == expected,
            "{state}: a slot or record changed"
        );
    }
}

#[tokio::test]
async fn selected_empty_slots_resume_setup_and_selected_current_is_adopted() {
    let vault = Vault::new("resume", Some(&NATIVE));
    let before = kept(&vault);
    refused(
        start(&vault, None).await,
        "the first vault setup did not finish",
    );
    vault.selected_without_store(Some(NATIVE));
    vault.status(json!("system-credential"), false);
    vault.preflight("system-credential", false);
    assert!(kept(&vault) == before);

    ok(vault.cli(&["bootstrap"]));
    let (_, current) = vault.credential_file(true, false);
    let note = current.with_extension("cred.folder");
    let after = kept(&vault);
    assert!(current.is_file());
    assert!(note.is_file());
    assert_eq!(after.len(), before.len() + 2);
    assert!(after
        .iter()
        .filter(|(path, _)| path != &current && path != &note)
        .eq(before.iter()));
    vault.preflight("system-credential", true);
    vault.status(json!("system-credential"), true);
    ok(vault.cli(&["bootstrap"]));
    ok(start(&vault, Some(HealthStatus::Ok)).await);
    assert!(
        kept(&vault) == after,
        "adopting or starting replaced a slot or record"
    );
}

#[tokio::test]
async fn selected_next_only_and_unclear_slots_are_not_missing_setup() {
    for (case, expected) in [("next", "remove"), ("damaged", "system-credential")] {
        let vault = Vault::new(case, Some(&NATIVE));
        if case == "next" {
            vault.credential(true, true);
        } else {
            let (_, path) = vault.credential_file(true, false);
            fs::write(&path, b"not an openable credential").unwrap();
            cortexkit_lease::protect_file(&path).unwrap();
        }
        let before = kept(&vault);
        vault.selected_without_store(Some(NATIVE));
        for args in [["bootstrap", "--check"].as_slice(), &["bootstrap"]] {
            let output = vault.cli(args);
            if case == "next" {
                refused(
                    output,
                    &format!("move master-key-next-{SCOPE}.cred out of claustrum-key"),
                );
            } else {
                refused(output, expected);
            }
        }
        let status = String::from_utf8(ok(vault.cli(&["key", "status"]))).unwrap();
        vault.status(json!("system-credential"), false);
        if case == "next" {
            assert!(status.contains(&format!(
                "move master-key-next-{SCOPE}.cred out of claustrum-key"
            )));
            refused(
                start(&vault, None).await,
                &format!("move master-key-next-{SCOPE}.cred out of claustrum-key"),
            );
        } else {
            assert!(status.contains(expected));
            ok(start(&vault, Some(HealthStatus::Degraded)).await);
        }
        assert!(kept(&vault) == before, "{case}: a slot or record changed");
    }
}

#[test]
fn pending_setup_adopts_a_scoped_current_without_writing_any_slot() {
    let vault = Vault::new("pending-adopt", None);
    vault.credential(true, false);
    vault.credential(true, true);
    let before = kept(&vault);
    vault.preflight("system-credential", true);
    assert!(kept(&vault) == before);
    ok(vault.cli(&["bootstrap"]));
    let after = kept(&vault);
    let marker = vault.marker();
    assert!(after
        .iter()
        .filter(|(p, _)| p != &marker)
        .eq(before.iter().filter(|(p, _)| p != &marker)));
    assert_eq!(
        fs::read(marker).unwrap(),
        encode_key_source_v2(SCOPE, Some(&NATIVE)).unwrap()
    );
}

#[tokio::test]
async fn selected_uncertain_can_adopt_a_current_but_cannot_make_a_key() {
    let vault = Vault::new("selected-uncertain", Some(&NATIVE));
    let db = vault.dir.join("store.db");
    fs::write(&db, b"this is not SQLite").unwrap();
    let before = kept(&vault);
    for args in [["bootstrap", "--check"].as_slice(), &["bootstrap"]] {
        refused(vault.cli(args), "could not confirm");
    }
    assert!(kept(&vault) == before);
    vault.selected_without_store(Some(NATIVE));
    vault.status(json!("system-credential"), false);
    vault.credential(true, false);
    let installed = kept(&vault);
    vault.status(json!("system-credential"), true);
    vault.preflight("system-credential", true);
    ok(vault.cli(&["bootstrap"]));
    let output = start(&vault, Some(HealthStatus::Failing)).await;
    assert!(!String::from_utf8_lossy(&output.stderr).contains("first vault setup"));
    ok(output);
    assert!(kept(&vault) == installed);
    assert_eq!(fs::read(db).unwrap(), b"this is not SQLite");
}

#[tokio::test]
async fn selected_locked_current_is_kept_even_when_setup_is_given_a_password() {
    let vault = Vault::new("locked-password", Some(&KeySource::Password));
    let setup = |secret: &[u8]| {
        let mut child = vault
            .command(env!("CARGO_BIN_EXE_ck-auth"))
            .args(["bootstrap", "--password-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        match child.stdin.take().unwrap().write_all(secret) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(error) => panic!("could not send the test input: {error}"),
        }
        let output = child.wait_with_output().unwrap();
        assert!(![&output.stdout, &output.stderr]
            .into_iter()
            .any(|bytes| bytes
                .windows(secret.len() - 1)
                .any(|part| part == &secret[..secret.len() - 1])));
        ok(output)
    };
    setup(SECRET);
    for path in fs::read_dir(vault.home.join("memory")).unwrap() {
        fs::remove_file(path.unwrap().path()).unwrap();
    }
    let before = kept(&vault);
    vault.selected_without_store(Some(KeySource::Password));
    vault.preflight("password", true);
    vault.status(json!("password"), false);
    for report in [ok(vault.cli(&["bootstrap"])), setup(b"qz7\n")] {
        let text = String::from_utf8(report).unwrap();
        assert!(text.contains("already provisioned") && text.contains("ck auth unlock"));
    }
    ok(start(&vault, Some(HealthStatus::Degraded)).await);
    vault.assert_no_native_access();
    assert!(kept(&vault) == before);
}

#[tokio::test]
async fn selected_keyed_opens_and_copied_check_requires_a_selected_valid_record() {
    let vault = Vault::new("selected-keyed", Some(&NATIVE));
    vault.seal();
    vault.credential(true, false);
    vault.credential(true, true);
    let copy_check = || {
        vault
            .command(env!("CARGO_BIN_EXE_ck-claustrum"))
            .args(["copied", "--check", "--json"])
            .output()
            .unwrap()
    };
    for marker in [
        encode_key_source_v2(SCOPE, None).unwrap(),
        b"version:3\n".to_vec(),
    ] {
        fs::write(vault.marker(), marker).unwrap();
        let before = kept(&vault);
        let copied = copy_check();
        assert_eq!(copied.status.code(), Some(1));
        assert!(copied.stdout.is_empty());
        vault.assert_no_native_access();
        assert!(kept(&vault) == before);
    }
    vault.source(Some(&NATIVE));
    let before = kept(&vault);
    vault.selected_without_store(Some(NATIVE));
    assert_eq!(ok(copy_check()), b"{\"opens\":true}\n");
    vault.preflight("system-credential", true);
    vault.status(json!("system-credential"), true);
    ok(vault.cli(&["bootstrap"]));
    ok(start(&vault, Some(HealthStatus::Ok)).await);
    assert!(kept(&vault) == before);
    let conn = open_store_read_only(&vault.dir.join("store.db")).unwrap();
    assert_eq!(
        read_db_key_id_read_only(&conn),
        Some(MasterKey::from_bytes([KEY; 32]).key_id())
    );
}

#[tokio::test]
async fn wrong_source_advice_depends_on_store_state_but_never_probes_a_slot() {
    for (state, advice) in [
        (
            "empty",
            "move key-source out of the vault folder and run `ck auth bootstrap`",
        ),
        ("keyed", "run `ck auth recover`"),
        (
            "uncertain",
            "the store must be readable before you change the record",
        ),
    ] {
        let vault = Vault::new(&format!("wrong-{state}"), Some(&NATIVE));
        vault.credential(true, false);
        match state {
            "keyed" => vault.seal(),
            "uncertain" => fs::write(vault.dir.join("store.db"), b"not SQLite").unwrap(),
            _ => {}
        }
        for wrong in [
            b"version:1\nsystem-credential\n".to_vec(),
            b"version:2\nmalformed\n".to_vec(),
            encode_key_source_v2(KeyScope::from_bytes([6; 16]), Some(&NATIVE)).unwrap(),
            b"version:3\n".to_vec(),
        ] {
            fs::write(vault.marker(), &wrong).unwrap();
            let before = kept(&vault);
            let unknown = wrong.starts_with(b"version:3");
            let selected =
                Custody::read(&vault.dir, &vault.data_home()).select_source_without_store(None);
            let Err(MasterKeyError::KeySourceInvalid(reason)) = selected else {
                panic!("a wrong or unknown record was accepted")
            };
            if unknown {
                assert!(reason.contains("version"));
                assert!(!reason.contains("doesn't belong"));
            } else {
                assert!(
                    reason.contains("if the store is keyed")
                        && reason.contains("if the store has never been keyed")
                );
            }
            for output in [
                start(&vault, None).await,
                vault.cli(&["bootstrap", "--check"]),
                vault.cli(&["bootstrap"]),
                vault.cli(&["key", "status"]),
            ] {
                let text = String::from_utf8_lossy(&output.stderr);
                if unknown {
                    assert!(!text.contains("doesn't belong"));
                    refused(output, "version");
                } else {
                    assert!(text.contains("doesn't belong to this computer"), "{text}");
                    assert_eq!(text.contains("move key-source"), state == "empty");
                    refused(output, advice);
                }
                assert!(kept(&vault) == before);
                vault.assert_no_native_access();
            }
        }
    }
}

#[tokio::test]
async fn unsafe_key_name_refuses_pending_but_selected_custody_still_opens() {
    let vault = Vault::new("unsafe-name", None);
    vault.credential(true, false);
    fs::set_permissions(vault.name(), fs::Permissions::from_mode(0o644)).unwrap();
    let before = kept(&vault);
    let cause = "vault-key-name is not owner-only; make it readable only for you";
    assert!(
        matches!(Custody::read(&vault.dir, &vault.data_home()).select_source_without_store(None), Err(MasterKeyError::KeySourceInvalid(reason)) if reason == cause)
    );
    for output in [
        start(&vault, None).await,
        vault.cli(&["bootstrap", "--check"]),
        vault.cli(&["bootstrap"]),
        vault.cli(&["key", "status"]),
    ] {
        refused(output, cause);
        vault.assert_no_native_access();
        assert!(kept(&vault) == before);
    }
    vault.source(Some(&NATIVE));
    let before = kept(&vault);
    vault.selected_without_store(Some(NATIVE));
    vault.preflight("system-credential", true);
    vault.status(json!("system-credential"), true);
    ok(vault.cli(&["bootstrap"]));
    ok(start(&vault, Some(HealthStatus::Ok)).await);
    assert!(kept(&vault) == before);
}
