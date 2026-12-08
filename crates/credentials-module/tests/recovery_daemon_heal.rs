#![cfg(unix)]
#![forbid(unsafe_code)]

mod common;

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
use std::{fs, net::Ipv4Addr, os::unix::fs::PermissionsExt, path::PathBuf};
use subc_protocol::{
    session::{HealthStatus, ModuleControlRequest, ModuleControlResponse},
    BindIdentity, Flags, Frame, FrameType, Principal, Priority, RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{authenticate_server, connection_file, write_frame, ConnectionInfo, Endpoint};
use tokio::{net::TcpListener, process::Command, time::timeout};

const RECORD_ID: &str = "apikey:recovery-heal-fixture";
const PAYLOAD: &[u8] = b"stored recovery heal test payload";
const CONFIRMED_FAILURE: &str =
    "recovery maintenance failed: stop the vault module and run ck auth recovery-key create --replace";
const PENDING_FAILURE: &str = "recovery maintenance failed: a recovery key change is unfinished: stop the vault module and run ck auth recovery-key create --replace --discard-pending";
const IO_FAILURE: &str = "recovery maintenance failed: fix space or permissions on recovery/ and restart the vault module";
const NO_RECOVERY: &str = "no recovery key kept: run ck auth recovery-key create";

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

    async fn assert_serves_with_health(&self, expected_detail: Option<&str>) {
        // Stand in for the supervisor so the built module runs its real HELLO,
        // store open, health probe and credential route without a second daemon.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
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
        let connection_path = self.root.join("connection.json");
        connection_file::write_atomic(&connection_path, &connection).unwrap();
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-claustrum")));
        command
            .env_clear()
            .env("HOME", self.root.canonicalize().unwrap())
            .arg("--subc")
            .arg(connection_path);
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

        let response = control_rpc(&mut peer, 2, json!({"op":"health.check"})).await;
        assert_eq!(response.header.ty, FrameType::Response);
        let ModuleControlResponse::HealthCheck { status, detail, .. } =
            serde_json::from_slice(&response.body).unwrap()
        else {
            panic!("expected a health report");
        };
        assert_eq!(status, HealthStatus::Ok);
        assert_eq!(detail.as_deref(), expected_detail, "recovery health detail");

        let route = Route {
            channel: 7,
            epoch: 1,
        };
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
        let bind_reply = control_rpc(&mut peer, 3, serde_json::to_value(bind).unwrap()).await;
        assert_eq!(bind_reply.header.ty, FrameType::Response);
        assert!(matches!(
            serde_json::from_slice::<ModuleControlResponse>(&bind_reply.body).unwrap(),
            ModuleControlResponse::RouteBindAck {}
        ));
        let reply = credential_get(&mut peer, route, 4, self.handle.expose()).await;
        assert!(
            reply["result"]["payload"] == json!(PAYLOAD),
            "stored credential did not read back"
        );

        write_frame(&mut peer, &control_frame(FrameType::Goodbye, 5, Vec::new()))
            .await
            .unwrap();
        let status = timeout(SETUP_TIMEOUT, child.wait())
            .await
            .expect("module did not exit")
            .unwrap();
        assert!(
            status.success(),
            "module did not shut down cleanly: {status}"
        );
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
