#![cfg(target_os = "linux")]

mod common;
#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    test_support::TestTempDir,
    usable::{open_store_read_only, read_db_key_id_read_only},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::SystemTime,
};
use subc_protocol::{
    session::{HealthStatus, ModuleControlResponse},
    Flags, Frame, FrameType, Priority, PROTOCOL_VERSION,
};
use subc_transport::write_frame;

const SCOPE: &str = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";
const MACHINE: &str = "0123456789abcdef0123456789abcdef";
const FIRST: &[u8] = b"synthetic initial passphrase\n";
const SECOND: &[u8] = b"synthetic different passphrase\n";
const SHORT: &[u8] = b"z52v\n";
const PLAIN_SETUP: &[&str] = &["bootstrap"];
const PASSWORD_SETUP: &[&str] = &["bootstrap", "--password-stdin"];
const UNLOCK: &[&str] = &["unlock", "--password-stdin"];

struct Vault {
    _root: TestTempDir,
    home: PathBuf,
    data: PathBuf,
    keys: PathBuf,
    memory: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("scoped-password-{label}-{}", std::process::id()));
        let home = root.canonicalize().unwrap();
        let parent = home.join("share/cortexkit");
        let data = parent.join("claustrum");
        let keys = parent.join("claustrum-key");
        let memory = home.join("memory");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir(&memory).unwrap();
        fs::write(
            data.join("key-source"),
            format!("version:2\nscope:{SCOPE}\npending\n"),
        )
        .unwrap();
        let name = parent.join("vault-key-name");
        fs::write(
            &name,
            format!("version:1\nmachine-id:{MACHINE}\nscope:{SCOPE}\n"),
        )
        .unwrap();
        cortexkit_lease::protect_file(&name).unwrap();
        fs::write(parent.join("machine-id"), format!("{MACHINE}\n")).unwrap();
        Self {
            _root: root,
            home,
            data,
            keys,
            memory,
        }
    }

    fn command(&self, binary: &str) -> Command {
        let mut command = dev_command(ckdev_binary(binary));
        isolated_cli::isolate_in(&mut command, &self.home);
        command.env("CK_TEST_KEY_MEMORY", &self.memory);
        command
    }

    fn cli(&self, args: &[&str], input: Option<&[u8]>) -> Output {
        let mut command = self.command(env!("CARGO_BIN_EXE_ck-auth"));
        command.args(args);
        let output = if let Some(input) = input {
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            if let Err(error) = child.stdin.take().unwrap().write_all(input) {
                assert_eq!(error.kind(), ErrorKind::BrokenPipe);
            }
            child.wait_with_output().unwrap()
        } else {
            command.output().unwrap()
        };
        for password in [FIRST, SECOND, SHORT] {
            let password = &password[..password.len() - 1];
            assert!(![&output.stdout, &output.stderr]
                .into_iter()
                .any(|bytes| bytes.windows(password.len()).any(|part| part == password)));
        }
        output
    }

    fn marker(&self) -> PathBuf {
        self.data.join("key-source")
    }

    fn sealed(&self) -> PathBuf {
        self.keys.join(format!("sealed-key-{SCOPE}.json"))
    }

    fn assert_password_source(&self) {
        assert_eq!(
            fs::read(self.marker()).unwrap(),
            format!("version:2\nscope:{SCOPE}\npassword\n").as_bytes()
        );
    }

    fn lose_folder_and_memory(&self) {
        assert!(!self.data.join("store.db").exists());
        fs::remove_dir_all(&self.data).unwrap();
        for entry in fs::read_dir(&self.memory).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
    }

    fn check(&self, existing: bool) {
        let outcome = self.cli(&["bootstrap", "--check", "--json"], None);
        let report: Value = serde_json::from_str(&succeeded(&outcome)).unwrap();
        assert_eq!(report["key_source"], "password");
        assert_eq!(report["existing"], existing);
    }
}

fn succeeded(output: &Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn key_id(report: &str) -> &str {
    report
        .split_once("key_id ")
        .unwrap()
        .1
        .split_once(')')
        .unwrap()
        .0
}

fn snapshot(path: &Path) -> (Vec<u8>, u32, SystemTime) {
    let m = fs::metadata(path).unwrap();
    (
        fs::read(path).unwrap(),
        m.permissions().mode(),
        m.modified().unwrap(),
    )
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

async fn start_vault_and_read_key(vault: &Vault) -> String {
    let path = vault.data.join("store.db");
    let storage = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    };
    let supervisor =
        common::route_daemon::spawn_route_server(&vault.home, move |mut peer| async move {
            let hello = common::read_frame_timeout(&mut peer).await;
            assert_eq!(hello.header.ty, FrameType::Hello);
            let ack = json!({
                "negotiated_ver": PROTOCOL_VERSION,
                "subc_ops": [],
                "subc_capabilities": [],
                "storage": storage,
            });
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
            let health = common::control_rpc(&mut peer, 2, json!({"op":"health.check"})).await;
            assert_eq!(health.header.ty, FrameType::Response);
            let ModuleControlResponse::HealthCheck { status, .. } =
                serde_json::from_slice(&health.body).unwrap()
            else {
                panic!("expected a vault health report");
            };
            assert_eq!(status, HealthStatus::Ok);
            write_frame(&mut peer, &control_frame(FrameType::Goodbye, 3, Vec::new()))
                .await
                .unwrap();
        });

    let mut command = vault.command(env!("CARGO_BIN_EXE_ck-claustrum"));
    command.arg("--subc").arg(&supervisor.connection);
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let status = tokio::time::timeout(common::SETUP_TIMEOUT, child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "vault exited with {status}");
    drop(supervisor);
    let conn = open_store_read_only(&path).unwrap();
    read_db_key_id_read_only(&conn)
        .expect("first start sealed the vault")
        .to_hex()
}

#[tokio::test]
async fn a_locked_current_survives_folder_loss_and_opens_with_its_original_password() {
    let vault = Vault::new("adopt");
    let original = succeeded(&vault.cli(PASSWORD_SETUP, Some(FIRST)));
    let before = snapshot(&vault.sealed());
    let name = vault.data.with_file_name("vault-key-name");
    let name_before = snapshot(&name);
    let legacy = vault.keys.join("sealed-key.json");
    fs::write(&legacy, b"unscoped file must not be used by a scoped vault").unwrap();
    let legacy_before = snapshot(&legacy);

    for (args, input) in [(PLAIN_SETUP, None), (PASSWORD_SETUP, Some(SHORT))] {
        vault.lose_folder_and_memory();
        vault.check(true);
        assert!(
            !vault.data.exists(),
            "preflight must remove the folder it created"
        );
        let kept = succeeded(&vault.cli(args, input));
        assert!(kept.contains("already provisioned"));
        assert!(kept.contains("ck auth unlock"));
        if input.is_some() {
            assert!(kept.contains("No new password was set."));
        }
        vault.assert_password_source();
        assert_eq!(fs::read_dir(&vault.memory).unwrap().count(), 0);
        assert!(!vault.data.join("store.db").exists());
        assert!(snapshot(&vault.sealed()) == before);
    }

    let selected = snapshot(&vault.marker());
    let wrong = vault.cli(UNLOCK, Some(SECOND));
    assert_eq!(wrong.status.code(), Some(52));
    assert!(wrong.stdout.is_empty());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("nothing was changed"));
    assert_eq!(fs::read_dir(&vault.memory).unwrap().count(), 0);
    assert!(!vault.data.join("store.db").exists());
    assert!(snapshot(&vault.marker()) == selected);
    assert!(snapshot(&vault.sealed()) == before);

    succeeded(&vault.cli(UNLOCK, Some(FIRST)));
    assert_eq!(start_vault_and_read_key(&vault).await, key_id(&original));
    assert!(snapshot(&vault.marker()) == selected);
    assert!(snapshot(&vault.sealed()) == before);
    assert!(snapshot(&name) == name_before);
    assert!(snapshot(&legacy) == legacy_before);
}

#[test]
fn moving_the_forgotten_file_leaves_password_selected_for_a_new_first_key() {
    let vault = Vault::new("forgotten");
    let original = succeeded(&vault.cli(PASSWORD_SETUP, Some(FIRST)));
    vault.lose_folder_and_memory();
    let kept = succeeded(&vault.cli(PLAIN_SETUP, None));
    assert!(kept.contains(&format!(
        "move sealed-key-{SCOPE}.json out of claustrum-key and run `ck auth bootstrap` again"
    )));
    let before = snapshot(&vault.sealed());
    let moved = vault.home.join(vault.sealed().file_name().unwrap());
    fs::rename(vault.sealed(), &moved).unwrap();
    let selected = snapshot(&vault.marker());

    vault.check(false);
    let refused = vault.cli(PLAIN_SETUP, None);
    assert_eq!(refused.status.code(), Some(50));
    assert!(snapshot(&vault.marker()) == selected);
    assert!(!vault.sealed().exists());
    assert_eq!(fs::read_dir(&vault.memory).unwrap().count(), 0);

    let provisioned = succeeded(&vault.cli(PASSWORD_SETUP, Some(SECOND)));
    assert_ne!(key_id(&provisioned), key_id(&original));
    vault.check(true);
    assert!(snapshot(&vault.marker()) == selected);
    assert!(snapshot(&moved) == before);
    assert!(vault.sealed().is_file());
}
