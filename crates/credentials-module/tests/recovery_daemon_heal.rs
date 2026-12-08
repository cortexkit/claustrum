#![cfg(unix)]
#![forbid(unsafe_code)]

mod common;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use common::{control_rpc, credential_get, read_frame_timeout, tmp_root, Route, SETUP_TIMEOUT};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{self, KeySource, ResolverConfig},
    secret::Secret,
    store::{mint_handle, EncryptedStore},
    test_support::TestTempDir,
    CredentialKind, MasterKey, VaultRecord,
};
use serde_json::json;
use std::{fs, net::Ipv4Addr, os::unix::fs::PermissionsExt, path::PathBuf, process::Output};
use subc_protocol::{
    session::{HealthStatus, ModuleControlRequest, ModuleControlResponse},
    BindIdentity, Flags, Frame, FrameType, Principal, Priority, RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{authenticate_server, connection_file, write_frame, ConnectionInfo, Endpoint};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::timeout,
};

const RECORD_ID: &str = "apikey:recovery-heal-fixture";
const PAYLOAD: &[u8] = b"stored recovery heal test payload";
const CONFIRMED_FAILURE: &str =
    "recovery maintenance failed: stop the vault module and run ck auth recovery-key create --replace";
const PENDING_FAILURE: &str = "recovery maintenance failed: a recovery key change is unfinished: stop the vault module and run ck auth recovery-key create --replace --discard-pending";
const IO_FAILURE: &str = "recovery maintenance failed: fix space or permissions on recovery/ and restart the vault module";
const NO_RECOVERY: &str = "no recovery key kept: run ck auth recovery-key create";
const UNFINISHED: &str = "recovery key change unfinished: it completes or is discarded when the vault next opens; if this persists, stop the vault module and run ck auth recovery-key create --replace --discard-pending";
const MISSING: &str = "recovery wrap missing for the current master key";
const UNREADABLE: &str =
    "recovery wrap unreadable for the current master key: check permissions on recovery/";

struct Vault {
    root: TestTempDir,
    config: ResolverConfig,
    descriptor: StorageDescriptor,
    wrap: PathBuf,
    handle: Secret<String>,
}

impl Vault {
    fn new(
        label: &str,
        use_next: bool,
        seed_recovery: impl FnOnce(&Self, &EncryptedStore),
    ) -> Self {
        let root = tmp_root(label);
        let path = root.canonicalize().unwrap();
        let data_dir = path.join("vault");
        let db_path = data_dir.join("store.db");
        let config = ResolverConfig {
            data_dir: data_dir.clone(),
            source: KeySource::OperatorPath {
                path: path.join("master.key"),
            },
        };
        let current = resolver::bootstrap(&config).unwrap();
        let key = if use_next {
            // Model a database that has committed under Next but has not promoted it.
            let next = MasterKey::from_bytes([0x41; 32]);
            assert_ne!(current.key_id(), next.key_id());
            resolver::stage_next(&config, &next).unwrap();
            next
        } else {
            current
        };
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: db_path.to_string_lossy().into_owned(),
            },
        };
        let wrap = data_dir
            .join("recovery")
            .join(format!("master-key.{}.wrapped", key.key_id().to_hex()));
        let sqlite = open_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        let store = EncryptedStore::open(sqlite, key).unwrap();
        store
            .create(
                RECORD_ID,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "operator",
                    PAYLOAD.to_vec(),
                    None,
                ),
            )
            .unwrap();
        let handle = mint_handle().unwrap();
        store
            .put_handle_hash(
                &handle.hash,
                RECORD_ID,
                AuditCtx::admin(AuditOp::MintHandle),
            )
            .unwrap();
        let vault = Self {
            root,
            config,
            descriptor,
            wrap,
            handle: Secret::new(handle.raw),
        };
        seed_recovery(&vault, &store);
        vault
    }

    fn connection(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.config.data_dir.join("store.db")).unwrap()
    }

    fn store(&self) -> EncryptedStore {
        let master = resolver::resolve(&self.config, None).unwrap();
        EncryptedStore::open_for_recovery(open_sqlite(&self.descriptor).unwrap(), master).unwrap()
    }

    fn corrupt_row(&self, name: &str) {
        assert_eq!(
            self.connection()
                .execute(
                    "UPDATE vault_secrets SET envelope = X'00' WHERE name = ?1",
                    [name]
                )
                .unwrap(),
            1
        );
    }

    fn cli(&self) -> std::process::Command {
        let KeySource::OperatorPath { path } = &self.config.source else {
            unreachable!("recovery test uses an operator key path");
        };
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .arg("--data-dir")
            .arg(&self.config.data_dir)
            .arg("--key-path")
            .arg(path);
        command
    }

    async fn assert_status_parity(&self, daemon: &mut RunningVault, expected: &[&str]) {
        // The metadata path must work even while this daemon holds the writer lease.
        let offline = self.cli().arg("status").output().unwrap();
        // Give the CLI its own listener so the vault's outbound routes cannot be
        // mistaken for the CLI's request.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let connection_path = self.root.join("status-connection.json");
        let connection = write_connection(&listener, &connection_path);
        let mut command = self.cli();
        command.arg("status").arg("--subc").arg(&connection_path);
        let mut command = Command::from(command);
        command.kill_on_drop(true);
        let (online, ()) = tokio::join!(
            timeout(SETUP_TIMEOUT, command.output()),
            daemon.relay_status(&listener, &connection),
        );
        let online = online.expect("live status did not exit").unwrap();

        let offline = recovery_stdout(offline);
        let online = recovery_stdout(online);
        assert_eq!(online.as_bytes(), offline.as_bytes());
        assert_eq!(offline, expected.join("\n") + "\n");
    }

    async fn start(&self) -> RunningVault {
        // Stand in for the supervisor so the built module runs its real HELLO,
        // store open, health probe and credential route without a second daemon.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let connection_path = self.root.join("connection.json");
        let connection = write_connection(&listener, &connection_path);
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-claustrum")));
        command
            .env_clear()
            .env("HOME", self.root.canonicalize().unwrap())
            .arg("--subc")
            .arg(&connection_path);
        let mut child = Command::from(command).kill_on_drop(true).spawn().unwrap();
        let (mut peer, _) = tokio::select! {
            accepted = timeout(SETUP_TIMEOUT, listener.accept()) => accepted.expect("module did not connect").unwrap(),
            status = child.wait() => panic!("module exited before HELLO: {:?}", status.unwrap()),
        };
        authenticate_server(
            &mut peer,
            &connection.key,
            &connection.daemon_id,
            "test",
            SETUP_TIMEOUT,
        )
        .await
        .unwrap();
        let hello = read_frame_timeout(&mut peer).await;
        assert_eq!(hello.header.ty, FrameType::Hello);
        let ack = json!({
            "negotiated_ver": PROTOCOL_VERSION,
            "subc_ops": [],
            "subc_capabilities": [],
            "storage": self.descriptor,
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
        RunningVault {
            _supervisor_listener: listener,
            peer,
            child,
            next_status_channel: 8,
        }
    }

    async fn assert_serves_with_health(&self, expected_detail: Option<&str>) {
        let mut daemon = self.start().await;
        daemon.assert_health(expected_detail).await;
        let route = Route {
            channel: 7,
            epoch: 1,
        };
        daemon.bind(route).await;
        let reply = credential_get(&mut daemon.peer, route, 4, self.handle.expose()).await;
        assert!(
            reply["result"]["payload"] == json!(PAYLOAD),
            "stored credential did not read back"
        );
        daemon.stop().await;
    }

    fn assert_logged_once(&self, detail: &str) {
        let count: usize = fs::read_dir(self.config.data_dir.join("logs"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "log"))
            .map(|path| fs::read_to_string(path).unwrap().matches(detail).count())
            .sum();
        assert_eq!(count, 1, "heal must log its advice once per startup");
    }
}

struct RunningVault {
    _supervisor_listener: TcpListener,
    peer: TcpStream,
    child: Child,
    next_status_channel: u16,
}

impl RunningVault {
    async fn relay_status(&mut self, listener: &TcpListener, connection: &ConnectionInfo) {
        // The supervisor stub answers discovery and binds the route. The real vault
        // issues the challenge and authenticates the CLI's signed status request.
        let (mut client, _) = timeout(SETUP_TIMEOUT, listener.accept())
            .await
            .expect("ck-auth did not connect")
            .unwrap();
        authenticate_server(
            &mut client,
            &connection.key,
            &connection.daemon_id,
            "test",
            SETUP_TIMEOUT,
        )
        .await
        .unwrap();
        let catalog = read_frame_timeout(&mut client).await;
        let body: serde_json::Value = serde_json::from_slice(&catalog.body).unwrap();
        assert_eq!(body["op"], "catalog.list");
        write_frame(
            &mut client,
            &control_frame(
                FrameType::Response,
                catalog.header.corr,
                serde_json::to_vec(&json!({"modules": [{"module_id": MODULE_ID}]})).unwrap(),
            ),
        )
        .await
        .unwrap();
        let open = read_frame_timeout(&mut client).await;
        let body: serde_json::Value = serde_json::from_slice(&open.body).unwrap();
        assert_eq!(body["op"], "route.open");
        let route = Route {
            channel: self.next_status_channel,
            epoch: 1,
        };
        self.next_status_channel += 1;
        self.bind(route).await;
        write_frame(
            &mut client,
            &control_frame(
                FrameType::Response,
                open.header.corr,
                serde_json::to_vec(
                    &json!({"route_channel": route.channel, "route_epoch": route.epoch}),
                )
                .unwrap(),
            ),
        )
        .await
        .unwrap();
        for method in ["admin.challenge", "admin.op"] {
            let request = read_frame_timeout(&mut client).await;
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["method"], method);
            write_frame(&mut self.peer, &request).await.unwrap();
            let reply = read_frame_timeout(&mut self.peer).await;
            assert_eq!(reply.header.corr, request.header.corr);
            assert_eq!(reply.header.ty, FrameType::Response, "{method}");
            write_frame(&mut client, &reply).await.unwrap();
        }
    }

    async fn assert_health(&mut self, expected_detail: Option<&str>) {
        let response = control_rpc(&mut self.peer, 2, json!({"op":"health.check"})).await;
        assert_eq!(response.header.ty, FrameType::Response);
        let ModuleControlResponse::HealthCheck { status, detail, .. } =
            serde_json::from_slice(&response.body).unwrap()
        else {
            panic!("expected a health report");
        };
        assert_eq!(status, HealthStatus::Ok);
        assert_eq!(detail.as_deref(), expected_detail, "recovery health detail");
    }

    async fn bind(&mut self, route: Route) {
        let bind = ModuleControlRequest::RouteBind {
            route_channel: route.channel,
            epoch: route.epoch,
            target: RouteTarget::ManagementSurface {
                module_id: MODULE_ID.into(),
            },
            identity: BindIdentity::new("recovery-test", "test"),
            principal: Some(Principal::Direct),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        };
        let bind_reply = control_rpc(&mut self.peer, 3, serde_json::to_value(bind).unwrap()).await;
        assert_eq!(bind_reply.header.ty, FrameType::Response);
        assert!(matches!(
            serde_json::from_slice::<ModuleControlResponse>(&bind_reply.body).unwrap(),
            ModuleControlResponse::RouteBindAck {}
        ));
    }

    async fn stop(mut self) {
        write_frame(
            &mut self.peer,
            &control_frame(FrameType::Goodbye, 5, Vec::new()),
        )
        .await
        .unwrap();
        let status = timeout(SETUP_TIMEOUT, self.child.wait())
            .await
            .expect("module did not exit")
            .unwrap();
        assert!(
            status.success(),
            "module did not shut down cleanly: {status}"
        );
    }
}

fn recovery_stdout(output: Output) -> String {
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "status failed: {stderr}");
    assert!(!stderr.contains("recovery maintenance failed"));
    String::from_utf8(output.stdout)
        .unwrap()
        .split_inclusive('\n')
        .filter(|line| line.starts_with("recovery ") || line.starts_with("no recovery "))
        .collect()
}

fn write_connection(listener: &TcpListener, path: &std::path::Path) -> ConnectionInfo {
    let addr = listener.local_addr().unwrap();
    let connection = ConnectionInfo {
        schema: connection_file::SCHEMA_VERSION,
        wire_version: None,
        endpoints: vec![Endpoint {
            host: addr.ip().to_string(),
            port: addr.port(),
        }],
        key: vec![7; 32],
        daemon_id: [11; 16],
        pid: std::process::id(),
        daemon_ver: "test".into(),
    };
    connection_file::write_atomic(path, &connection).unwrap();
    connection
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

fn publish_pending(vault: &Vault, store: &EncryptedStore) {
    let recovery = RecoveryKey::new([0x52; 32]);
    store
        .stage_recovery_key(RecoveryChange::Created, &recovery)
        .unwrap();
    store
        .publish_recovery_wrap(&vault.config.data_dir, &recovery)
        .unwrap();
}

fn keep_recovery(vault: &Vault, store: &EncryptedStore) {
    publish_pending(vault, store);
    store
        .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
        .unwrap();
}

#[tokio::test]
async fn daemon_serves_with_unopenable_confirmed_recovery() {
    let vault = Vault::new("confirmed-recovery", false, keep_recovery);
    vault.corrupt_row("recovery_key");
    vault
        .assert_serves_with_health(Some(CONFIRMED_FAILURE))
        .await;
    vault.assert_logged_once(CONFIRMED_FAILURE);
}

#[tokio::test]
async fn daemon_serves_with_unopenable_pending_recovery() {
    let vault = Vault::new("pending-recovery", false, |vault, store| {
        keep_recovery(vault, store);
        store
            .stage_recovery_key(RecoveryChange::Replaced, &RecoveryKey::new([0x53; 32]))
            .unwrap();
    });
    vault.corrupt_row("recovery_key_pending");
    vault.assert_serves_with_health(Some(PENDING_FAILURE)).await;
    vault.assert_logged_once(PENDING_FAILURE);
}

#[tokio::test]
async fn daemon_serves_when_deleted_wrap_cannot_be_rewritten() {
    let vault = Vault::new("read-only-recovery", false, keep_recovery);
    fs::remove_file(&vault.wrap).unwrap();
    let folder = vault.wrap.parent().unwrap();
    fs::set_permissions(folder, fs::Permissions::from_mode(0o500)).unwrap();
    vault.assert_serves_with_health(Some(IO_FAILURE)).await;
    assert!(
        !vault.wrap.exists(),
        "read-only recovery directory gained a wrap"
    );
    vault.assert_logged_once(IO_FAILURE);
}

#[tokio::test]
async fn daemon_serves_without_a_recovery_key() {
    let vault = Vault::new("absent-recovery", false, |_, _| {});
    vault.assert_serves_with_health(Some(NO_RECOVERY)).await;
}

#[tokio::test]
async fn daemon_confirms_pending_recovery_with_the_database_key_and_vault_actor() {
    let vault = Vault::new("next-slot-recovery", true, publish_pending);
    vault.assert_serves_with_health(None).await;

    let conn = vault.connection();
    assert!(!credentials_core::recovery::has_pending_recovery_key(&conn).unwrap());
    assert!(credentials_core::recovery::has_recovery_key(&conn).unwrap());
    let (actor, alarm_reason): (String, String) = conn
        .query_row(
            "SELECT actor, alarm_reason FROM audit_log WHERE op = 'recovery_key_created'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(actor, "vault");
    assert_eq!(alarm_reason, "admin_write");
}

#[tokio::test]
async fn live_and_lease_free_status_emit_the_same_recovery_lines() {
    let vault = Vault::new("status-parity", false, |_, _| {});
    let mut daemon = vault.start().await;
    daemon.assert_health(Some(NO_RECOVERY)).await;
    vault
        .assert_status_parity(&mut daemon, &[NO_RECOVERY])
        .await;
    daemon.stop().await;

    keep_recovery(&vault, &vault.store());
    let id: String = vault
        .connection()
        .query_row(
            "SELECT payload_hash FROM audit_log WHERE op = 'recovery_key_created'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let kept = format!("recovery key id {id}");
    let mut daemon = vault.start().await;
    daemon.assert_health(None).await;
    vault.assert_status_parity(&mut daemon, &[&kept]).await;
    daemon.stop().await;

    vault
        .store()
        .stage_recovery_key(RecoveryChange::Replaced, &RecoveryKey::new([0x61; 32]))
        .unwrap();
    vault.corrupt_row("recovery_key_pending");

    let mut daemon = vault.start().await;
    daemon.assert_health(Some(PENDING_FAILURE)).await;
    vault
        .assert_status_parity(&mut daemon, &[&kept, UNFINISHED])
        .await;
    fs::remove_file(&vault.wrap).unwrap();
    vault
        .assert_status_parity(&mut daemon, &[&kept, UNFINISHED, MISSING])
        .await;
    assert!(!vault.wrap.exists(), "status healed the missing wrap");
    // Both subprocesses see the same inconclusive read: the exact wrap path
    // exists but is not a regular file. Permission bits would depend on the caller.
    fs::create_dir(&vault.wrap).unwrap();
    vault
        .assert_status_parity(&mut daemon, &[&kept, UNFINISHED, UNREADABLE])
        .await;
    assert!(vault.wrap.is_dir());
    let envelope: Vec<u8> = vault
        .connection()
        .query_row(
            "SELECT envelope FROM vault_secrets WHERE name = 'recovery_key_pending'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(envelope == [0], "status changed the unopenable pending row");
    daemon.stop().await;
}
