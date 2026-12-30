#![cfg(target_os = "linux")]

mod common;
#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{keychain_service_for, MODULE_ID, STORAGE_NAMESPACE},
    store::EncryptedStore,
    test_support::TestTempDir,
    MasterKey,
};
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
};
use subc_protocol::{
    session::{HealthStatus, ModuleControlResponse},
    Flags, Frame, FrameType, Priority, PROTOCOL_VERSION,
};

const OLD: &str = "0123456789abcdef0123456789abcdef";
const NEW: &str = "fedcba9876543210fedcba9876543210";
const SCOPE: &str = "42424242424242424242424242424242";
const KEY: u8 = 0x37;

struct Vault {
    _root: TestTempDir,
    home: PathBuf,
    group: PathBuf,
    dir: PathBuf,
    credential: PathBuf,
}

impl Vault {
    fn new(label: &str, ordinary: bool) -> Self {
        let root = TestTempDir::new(format!("key-name-record-{label}"));
        let home = root.canonicalize().unwrap();
        let group = home.join("share/cortexkit");
        fs::create_dir_all(group.join(MODULE_ID)).unwrap();
        let dir = if ordinary {
            group.join(MODULE_ID)
        } else {
            home.join("another-home").join(MODULE_ID)
        };
        fs::create_dir_all(&dir).unwrap();
        let keys = dir.with_file_name("claustrum-key");
        fs::create_dir(&keys).unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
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
            group,
            dir,
            credential: keys.join(format!("master-key-{SCOPE}.cred")),
        };
        fs::write(vault.dir.join("key-source"), Self::source_bytes()).unwrap();
        vault.machine_id(OLD);
        fs::write(vault.name(), Self::name_bytes(OLD)).unwrap();
        cortexkit_lease::protect_file(&vault.name()).unwrap();
        fs::write(&vault.credential, vault.credential_bytes()).unwrap();
        cortexkit_lease::protect_file(&vault.credential).unwrap();
        let sqlite = open_sqlite(&vault.descriptor()).unwrap();
        let key = MasterKey::from_bytes([KEY; 32]);
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        drop(EncryptedStore::open(sqlite, key).unwrap());
        vault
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

    fn name(&self) -> PathBuf {
        self.group.join("vault-key-name")
    }

    fn machine_id(&self, id: &str) {
        let temp = self.group.join("machine-id.tmp");
        fs::write(&temp, id).unwrap();
        fs::rename(&temp, self.group.join("machine-id")).unwrap();
    }

    fn credential_bytes(&self) -> String {
        let service = keychain_service_for(&self.dir).unwrap().replace(':', "-");
        let slot_name = format!("{service}-{SCOPE}.master-key");
        let key = format!("{KEY:02x}").repeat(32);
        STANDARD.encode(format!("{slot_name}\n{slot_name}\n{key}\n"))
    }

    fn name_bytes(id: &str) -> String {
        format!("version:1\nmachine-id:{id}\nscope:{SCOPE}\n")
    }

    fn source_bytes() -> String {
        format!("version:2\nscope:{SCOPE}\nsystem-credential\n")
    }

    fn command(&self, binary: &str) -> Command {
        let mut command = dev_command(ckdev_binary(binary));
        isolated_cli::isolate_in(&mut command, &self.home);
        command.env("CK_TEST_SYSTEMD_CREDS", self.home.join("systemd-creds"));
        command
    }

    fn cli(&self, arguments: &[&str]) -> Vec<u8> {
        ok(self
            .command(env!("CARGO_BIN_EXE_ck-auth"))
            .args(arguments)
            .output()
            .unwrap())
    }

    fn assert_unchanged_custody(&self) {
        assert_eq!(
            fs::read_to_string(self.dir.join("key-source")).unwrap(),
            Self::source_bytes()
        );
        assert!(fs::read(&self.credential).unwrap() == self.credential_bytes().as_bytes());
        assert!(!self.dir.join("vault-key-name").exists());
        assert!(!fs::read_dir(&self.group).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".vault-key-name.")
        }));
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

async fn start(vault: &Vault) -> Output {
    use subc_transport::write_frame;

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
            let result = common::control_rpc(&mut peer, 2, json!({"op":"health.check"})).await;
            assert_eq!(result.header.ty, FrameType::Response);
            let ModuleControlResponse::HealthCheck { status, .. } =
                serde_json::from_slice(&result.body).unwrap()
            else {
                panic!("expected a vault health report");
            };
            assert_eq!(status, HealthStatus::Ok);
            write_frame(&mut peer, &control_frame(FrameType::Goodbye, 3, Vec::new()))
                .await
                .unwrap();
        },
    );
    let mut command = vault.command(env!("CARGO_BIN_EXE_ck-claustrum"));
    command.arg("--subc").arg(&supervisor.connection);
    tokio::time::timeout(
        common::SETUP_TIMEOUT,
        tokio::process::Command::from(command)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn leased_daemon_renames_a_stale_record_and_serves_with_the_same_key() {
    let vault = Vault::new("changed-id", true);
    vault.machine_id(&format!("{NEW}\n"));
    let stale = Vault::name_bytes(OLD).replace(SCOPE, "12121212121212121212121212121212");
    fs::write(vault.name(), &stale).unwrap();
    let old_inode = vault.home.join("old-record");
    fs::hard_link(vault.name(), &old_inode).unwrap();
    ok(start(&vault).await);

    assert_eq!(
        fs::read_to_string(vault.name()).unwrap(),
        Vault::name_bytes(NEW)
    );
    assert_eq!(fs::read_to_string(old_inode).unwrap(), stale);
    assert_eq!(
        fs::metadata(vault.name()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    vault.assert_unchanged_custody();

    let catalog: Value =
        serde_json::from_slice(&fs::read(vault.dir.join("engram-catalog.json")).unwrap()).unwrap();
    let name = vault.name();
    for entry in catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["class"] == "portable")
    {
        let path = Path::new(entry["path"].as_str().unwrap());
        assert!(path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_))));
        assert!(!name.starts_with(vault.dir.join(path)));
    }
}

#[test]
fn only_the_leased_cli_open_creates_a_missing_record_with_a_valid_machine_id() {
    let vault = Vault::new("missing-name", true);
    fs::remove_file(vault.name()).unwrap();
    fs::remove_file(vault.group.join("machine-id")).unwrap();
    vault.cli(&["secret", "local-programs", "off"]);
    assert!(!vault.name().exists());

    vault.machine_id(NEW);
    let status: Value = serde_json::from_slice(&vault.cli(&["key", "status", "--json"])).unwrap();
    assert_eq!(status["open"], true);
    assert!(!vault.name().exists());

    vault.cli(&["secret", "local-programs", "on"]);
    assert_eq!(
        fs::read_to_string(vault.name()).unwrap(),
        Vault::name_bytes(NEW)
    );
    assert_eq!(
        fs::metadata(vault.name()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    vault.assert_unchanged_custody();
}

#[test]
fn leased_recovery_key_creation_refreshes_the_record_without_exporting_it() {
    let vault = Vault::new("recovery-writer", true);
    vault.machine_id(NEW);
    let export = vault.home.join("recovery.ckrecovery");
    let mut command = vault.command(env!("CARGO_BIN_EXE_ck-auth"));
    command
        .args(["recovery-key", "create", "--to"])
        .arg(&export);
    let password = b"synthetic key-name test export password\n";
    let (status, _) = terminal_cli::run(
        command,
        &[
            ("Recovery export password (hidden): ", password, true),
            (
                "Confirm recovery export password (hidden): ",
                password,
                true,
            ),
        ],
    );
    assert_eq!(status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(vault.name()).unwrap(),
        Vault::name_bytes(NEW)
    );
    assert!(credentials_core::recovery::read_export_file(&export).is_ok());
    vault.assert_unchanged_custody();
}

#[tokio::test]
async fn leased_daemon_serves_even_when_it_cannot_write_the_record() {
    let vault = Vault::new("unwritable", true);
    vault.machine_id(NEW);
    fs::set_permissions(&vault.group, fs::Permissions::from_mode(0o500)).unwrap();
    let error = fs::write(vault.group.join("write-probe"), b"").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    let output = start(&vault).await;
    fs::set_permissions(&vault.group, fs::Permissions::from_mode(0o700)).unwrap();
    ok(output);
    assert_eq!(
        fs::read_to_string(vault.name()).unwrap(),
        Vault::name_bytes(OLD)
    );
    vault.assert_unchanged_custody();

    ok(start(&vault).await);
    assert_eq!(
        fs::read_to_string(vault.name()).unwrap(),
        Vault::name_bytes(NEW)
    );
}

#[tokio::test]
async fn leased_daemon_does_not_replace_an_unsafe_record_or_one_for_another_folder() {
    for (label, ordinary, mode) in [("unsafe", true, 0o644), ("other-folder", false, 0o600)] {
        let vault = Vault::new(label, ordinary);
        vault.machine_id(NEW);
        fs::set_permissions(vault.name(), fs::Permissions::from_mode(mode)).unwrap();
        ok(start(&vault).await);
        assert_eq!(
            fs::read_to_string(vault.name()).unwrap(),
            Vault::name_bytes(OLD)
        );
        assert_eq!(
            fs::metadata(vault.name()).unwrap().permissions().mode() & 0o777,
            mode
        );
        vault.assert_unchanged_custody();
    }
}
