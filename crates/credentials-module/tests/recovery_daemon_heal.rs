#![cfg(unix)]
#![deny(unsafe_code)]

mod common;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/terminal_cli.rs"]
#[allow(unsafe_code)] // Opening a terminal needs system calls.
mod terminal_cli;

use common::{control_rpc, credential_get, read_frame_timeout, tmp_root, Route, SETUP_TIMEOUT};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{
        lock_acceptance::{LockPeer, LockPeerSnapshot, LockSyncInput, LockSyncState},
        lock_entry::LockEntry,
        lock_row::LockSetActor,
        RecoveryChange, RecoveryChangeActor, RecoveryKey,
    },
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
const DAMAGED: &str = "The Credential Vault can't open its database, because the file is damaged. Run `ck doctor` before you change anything.";
const CLOSED_WITH_KEY: &str = "The Credential Vault isn't open, although its key is available. Wait a minute and try again. If it stays closed, run `ck doctor`.";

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
        let sqlite = credentials_core::test_support::open_ready_sqlite(&descriptor).unwrap();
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
        RunningVault::start(&self.root, &self.descriptor, &[]).await
    }

    async fn assert_serves_with_health(&self, expected_detail: Option<&str>) {
        let mut daemon = self.start().await;
        daemon.assert_health(expected_detail).await;
        self.assert_serves(&mut daemon).await;
        daemon.stop().await;
    }

    async fn assert_serves(&self, daemon: &mut RunningVault) {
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
    }

    /// Run `ck auth` with `args` beside the running vault.
    async fn cli_beside(&self, daemon: &mut RunningVault, args: &[&str]) -> Output {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let connection_path = self.root.join("closed-connection.json");
        let connection = write_connection(&listener, &connection_path);
        let mut command = self.cli();
        command.args(args).arg("--subc").arg(&connection_path);
        let mut command = Command::from(command);
        command.kill_on_drop(true);
        let (output, ()) = tokio::join!(
            timeout(SETUP_TIMEOUT, command.output()),
            daemon.relay(
                &listener,
                &connection,
                &["admin.challenge"],
                FrameType::Error
            ),
        );
        output.expect("ck-auth did not exit").unwrap()
    }

    fn assert_logged_once(&self, detail: &str) {
        let count: usize = fs::read_dir(self.config.data_dir.join("logs"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "log"))
            .map(|path| fs::read_to_string(path).unwrap().matches(detail).count())
            .sum();
        assert_eq!(count, 1, "expected one startup log line: {detail}");
    }
}

struct RunningVault {
    _supervisor_listener: TcpListener,
    peer: TcpStream,
    child: Child,
    next_status_channel: u16,
}

impl RunningVault {
    async fn start(
        root: &std::path::Path,
        descriptor: &StorageDescriptor,
        envs: &[(&str, &std::ffi::OsStr)],
    ) -> Self {
        Self::start_program(
            root,
            descriptor,
            envs,
            dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-claustrum"))),
        )
        .await
    }

    async fn start_program(
        root: &std::path::Path,
        descriptor: &StorageDescriptor,
        envs: &[(&str, &std::ffi::OsStr)],
        mut command: std::process::Command,
    ) -> Self {
        // Stand in for the supervisor so the built module runs its real HELLO,
        // store open, health probe and credential route without a second daemon.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let connection_path = root.join("connection.json");
        let connection = write_connection(&listener, &connection_path);
        command
            .env_clear()
            .env("HOME", root.canonicalize().unwrap())
            .envs(envs.iter().copied())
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
            "storage": descriptor,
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
        Self {
            _supervisor_listener: listener,
            peer,
            child,
            next_status_channel: 8,
        }
    }

    /// Wait until the vault has noticed its key. Until its next look it answers as closed.
    async fn opened(&mut self) {
        let opened = timeout(SETUP_TIMEOUT, async {
            while self.health().await["metrics"].get("locked").is_some() {
                tokio::task::yield_now().await;
            }
        });
        opened.await.expect("the vault did not open");
    }

    async fn relay_status(&mut self, listener: &TcpListener, connection: &ConnectionInfo) {
        let methods = ["admin.challenge", "admin.op"];
        self.relay(listener, connection, &methods, FrameType::Response)
            .await;
    }

    /// Carry the requests of one command to the vault, and expect these answers.
    async fn relay(
        &mut self,
        listener: &TcpListener,
        connection: &ConnectionInfo,
        methods: &[&str],
        answer: FrameType,
    ) {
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
        for method in methods {
            let request = read_frame_timeout(&mut client).await;
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["method"], *method);
            write_frame(&mut self.peer, &request).await.unwrap();
            let reply = read_frame_timeout(&mut self.peer).await;
            assert_eq!(reply.header.corr, request.header.corr);
            assert_eq!(reply.header.ty, answer, "{method}");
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

    async fn health(&mut self) -> serde_json::Value {
        let response = control_rpc(&mut self.peer, 2, json!({"op":"health.check"})).await;
        serde_json::from_slice(&response.body).unwrap()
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

#[tokio::test]
#[ignore = "release reader gate: requires CK_TEST_PREVIOUS_VAULT to point to a 0.10.0 ck-claustrum"]
async fn previous_vault_refuses_a_migrated_store_with_a_standing_hold_on_both_starts() {
    use credentials_core::store::{
        fleet_guard_state::{GuardBook, StandingHold},
        newest_migration_version,
    };
    use std::{path::Path, process::Stdio};

    let binary = PathBuf::from(
        std::env::var_os("CK_TEST_PREVIOUS_VAULT").expect("set CK_TEST_PREVIOUS_VAULT"),
    )
    .canonicalize()
    .unwrap();
    let root = tmp_root("old-reader-held-store");
    let data_dir = root.canonicalize().unwrap().join("vault");
    let key_path = root.join("master.key");
    let key = resolver::bootstrap(&ResolverConfig {
        data_dir: data_dir.clone(),
        source: KeySource::OperatorPath {
            path: key_path.clone(),
        },
    })
    .unwrap();
    let db = data_dir.join("store.db");
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db.to_str().unwrap().into(),
        },
    };
    let envs = [("CK_MASTER_KEY_PATH", key_path.as_os_str())];
    let start = |capture_stderr: bool| {
        let mut command = dev_command(ckdev_binary(&binary));
        command.current_dir(&*root);
        if capture_stderr {
            command.stderr(Stdio::piped());
        }
        RunningVault::start_program(&root, &descriptor, &envs, command)
    };

    // Let the older executable create and serve its own schema before migrating the
    // very same database. A launch, transport or key failure cannot pass either control.
    let mut previous = start(false).await;
    previous.opened().await;
    previous.stop().await;
    fn version(path: &Path) -> u32 {
        rusqlite::Connection::open(path)
            .unwrap()
            .query_row(
                "SELECT MAX(version) FROM cortexkit_schema_version",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }
    let old_schema = version(&db);
    let new_schema = newest_migration_version();
    assert!(
        old_schema < new_schema,
        "old schema {old_schema}, new schema {new_schema}"
    );

    let sqlite = open_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
    let store = EncryptedStore::open(sqlite, key).unwrap();
    let fleet = "a".repeat(32);
    store.fleet_name_current(&fleet).unwrap();
    store.start_fleet_guard().unwrap();
    let book = GuardBook::decode(
        &json!({"box_id":"fixture","fleet_id":fleet,"hold":"reader-gate","devices":[],"computers":[]}),
        "fixture",
    )
    .unwrap();
    store
        .submit_fleet_guard_book(&book, || store.retry_fleet_guard_mark())
        .unwrap();
    drop(store);

    for launch in 1..=2 {
        let previous = start(true).await;
        let output = timeout(SETUP_TIMEOUT, previous.child.wait_with_output())
            .await
            .expect("the older executable stayed up after receiving the held store")
            .unwrap();
        assert!(
            !output.status.success(),
            "old reader start {launch} succeeded"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        let expected =
            format!("the data is at schema {new_schema}, this program knows {old_schema}");
        assert!(
            stderr.contains(&expected),
            "old reader start {launch}: {stderr}"
        );
        assert_eq!(version(&db), new_schema);
        let conn = rusqlite::Connection::open(&db).unwrap();
        assert_eq!(
            StandingHold::read(&conn).unwrap(),
            Some(StandingHold {
                id: "reader-gate".into(),
                fleet: Some(fleet.clone())
            }),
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

fn database_files(dir: &std::path::Path) -> Vec<Option<Vec<u8>>> {
    ["store.db", "store.db-wal", "store.db-shm"]
        .into_iter()
        .map(|name| match fs::read(dir.join(name)) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("cannot read {name}: {error}"),
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_still_serves_a_key_when_the_open_moves_read_finds_damage() {
    let vault = Vault::new("damaged-open-moves", false, |_, _| {});
    let path = vault.config.data_dir.join("store.db");
    let conn = vault.connection();
    // An empty primary-key index could satisfy the open-moves query without
    // reading the table at all. Give it a move whose details it has to read.
    conn.execute(
        "INSERT INTO agent_moves (cut_id, side, step, refs, operations)
         VALUES ('housekeeping-fixture', 'source', 'prepared', '[]', '{}')",
        [],
    )
    .unwrap();
    let page: i64 = conn
        .query_row(
            "SELECT rootpage FROM sqlite_schema WHERE name = 'agent_moves'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let size: i64 = conn
        .pragma_query_value(None, "page_size", |row| row.get(0))
        .unwrap();
    assert!(
        page > 1,
        "the fixture must not damage the database schema page"
    );
    drop(conn);
    let mut bytes = fs::read(&path).unwrap();
    bytes[usize::try_from((page - 1) * size).unwrap()] = 0;
    fs::write(&path, bytes).unwrap();

    let store = vault.store();
    assert!(store.open_agent_moves().unwrap_err().is_damaged());
    drop(store);

    let mut daemon = vault.start().await;
    vault.assert_serves(&mut daemon).await;
    daemon.stop().await;
    vault.assert_logged_once(
        "could not read the open moves of GitHub Apps; trying again at the next start",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_with_non_database_stays_registered_and_does_not_change_its_files() {
    let vault = Vault::new("not-a-database", false, |_, _| {});
    let dir = &vault.config.data_dir;
    let path = dir.join("store.db");
    let good = fs::read(&path).unwrap();
    fs::write(&path, [b'x'; 4096]).unwrap();
    let before = database_files(dir);
    let mut daemon = vault.start().await;
    let health = daemon.health().await;
    assert_eq!(health["status"], "failing");
    assert_eq!(health["summary"], DAMAGED);
    assert_ne!(health["ready"], true);
    assert_eq!(database_files(dir), before);
    let lease = cortexkit_store::acquire_store_lease(&vault.descriptor).unwrap();
    assert_eq!(database_files(dir), before);
    drop(lease);

    let copies = [
        "secret",
        "copies-check",
        "--fingerprint",
        "00000000000000000000000000000001",
    ];
    let status = vault.cli_beside(&mut daemon, &["status", "--json"]).await;
    assert!(String::from_utf8_lossy(&status.stderr).starts_with(DAMAGED));
    let refused = vault.cli_beside(&mut daemon, &copies).await;
    assert_eq!(refused.status.code(), Some(4));
    assert_eq!(
        String::from_utf8_lossy(&refused.stderr),
        format!("error: {DAMAGED}\n")
    );
    assert_eq!(database_files(dir), before);

    // The operator puts back a sound file while the same process still refuses requests.
    fs::write(&path, good).unwrap();
    let status = vault.cli_beside(&mut daemon, &["status"]).await;
    assert!(status.status.success());
    assert!(String::from_utf8_lossy(&status.stderr).contains(CLOSED_WITH_KEY));
    let refused = vault.cli_beside(&mut daemon, &copies).await;
    assert!(String::from_utf8_lossy(&refused.stderr).contains(CLOSED_WITH_KEY));

    let KeySource::OperatorPath { path: key_path } = &vault.config.source else {
        unreachable!()
    };
    fs::remove_file(key_path).unwrap();
    let key_missing = format!(
        "The vault's key file `{}` can't be found or doesn't fit this vault.",
        key_path.display()
    );
    let status = vault.cli_beside(&mut daemon, &["status"]).await;
    assert!(status.status.success());
    assert!(String::from_utf8_lossy(&status.stderr).starts_with(&key_missing));
    let refused = vault.cli_beside(&mut daemon, &copies).await;
    assert_eq!(refused.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&refused.stderr).starts_with(&format!("error: {key_missing}")));
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_with_a_damaged_migration_page_stays_registered_and_rolls_back_the_step() {
    let root = tmp_root("damaged-migration");
    let dir = root.canonicalize().unwrap().join("vault");
    let path = dir.join("store.db");
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    };
    resolver::bootstrap(&ResolverConfig {
        data_dir: dir.clone(),
        source: KeySource::OperatorPath {
            path: root.canonicalize().unwrap().join("master.key"),
        },
    })
    .unwrap();
    let store = open_sqlite(&descriptor).unwrap();
    // Schema 56 adds columns before it reads auth_events to populate last_seen_ms.
    // The key lookup and all steps before that migration can read this store.
    credentials_core::store::migrate_through_for_test(&store, 55).unwrap();
    let (page, size) = store
        .with_conn(|conn| {
            let page: i64 = conn.query_row(
                "SELECT rootpage FROM sqlite_schema WHERE name = 'auth_events'",
                [],
                |row| row.get(0),
            )?;
            let size: i64 = conn.pragma_query_value(None, "page_size", |row| row.get(0))?;
            Ok((page, size))
        })
        .unwrap();
    assert!(page > 1);
    drop(store);
    let mut damage = fs::read(&path).unwrap();
    damage[usize::try_from((page - 1) * size).unwrap()] = 0;
    fs::write(&path, damage).unwrap();

    let schema = |conn: &rusqlite::Connection| -> (u32, u32) {
        conn.query_row("SELECT MAX(version), (SELECT COUNT(*) FROM pragma_table_info('auth_events')
                       WHERE name IN ('last_seen_ms', 'repeat_count')) FROM cortexkit_schema_version",
            [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap()
    };
    let probe = open_sqlite(&descriptor).expect("opening must not read the damaged page");
    assert_eq!(EncryptedStore::read_db_key_id(&probe).unwrap(), None);
    probe
        .with_conn(|conn| {
            assert_eq!(schema(conn), (55, 0));
            let error = conn
                .query_row("SELECT COUNT(*) FROM auth_events NOT INDEXED", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap_err();
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseCorrupt)
            );
            Ok(())
        })
        .unwrap();
    drop(probe);

    let mut daemon = RunningVault::start(root.path(), &descriptor, &[]).await;
    let health = daemon.health().await;
    assert_eq!(health["status"], "failing");
    assert_eq!(health["summary"], DAMAGED);
    let lease = cortexkit_store::acquire_store_lease(&descriptor).unwrap();
    let conn =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    assert_eq!(
        schema(&conn),
        (55, 0),
        "the version and ALTER TABLE steps must roll back"
    );
    drop(conn);
    drop(lease);
    daemon.stop().await;
}

async fn assert_start_ends(vault: &Vault) {
    let mut daemon = vault.start().await;
    let status = timeout(SETUP_TIMEOUT, daemon.child.wait())
        .await
        .expect("the vault stayed registered after a startup error that is not damage")
        .unwrap();
    assert!(!status.success());
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_with_a_newer_schema_still_exits() {
    let vault = Vault::new("newer-schema", false, |_, _| {});
    vault
        .connection()
        .execute(
            "UPDATE cortexkit_schema_version SET version = ?1 WHERE version = ?2",
            rusqlite::params![
                credentials_core::store::newest_migration_version() + 1,
                credentials_core::store::newest_migration_version()
            ],
        )
        .unwrap();
    assert_start_ends(&vault).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_with_an_unreadable_database_still_exits() {
    let vault = Vault::new("unreadable-database", false, |_, _| {});
    let path = vault.config.data_dir.join("store.db");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(
        fs::File::open(&path).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_start_ends(&vault).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_with_a_held_writer_lease_still_exits() {
    let vault = Vault::new("held-lease", false, |_, _| {});
    let lease = cortexkit_store::acquire_store_lease(&vault.descriptor).unwrap();
    assert_start_ends(&vault).await;
    drop(lease);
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

/// As after `ck upgrade --undo`: the store is from before a new recovery key, and the folder
/// has the new key's wrap.
#[tokio::test]
async fn daemon_names_an_earlier_recovery_key_until_a_new_one_is_made() {
    let vault = Vault::new("earlier-recovery", false, keep_recovery);
    let id = credentials_core::recovery::recovery_key_id(&RecoveryKey::new([0x52; 32]));
    let master = resolver::resolve(&vault.config, None).unwrap();
    let newer = RecoveryKey::new([0x54; 32]);
    let data_dir = &vault.config.data_dir;
    credentials_core::recovery::write_wrap_file(data_dir, &newer, &master).unwrap();
    let sentence = format!(
        "The recovery key with the ID {id} counts again, because an earlier state of the vault \
         was put back. If you made a newer one, it no longer opens this vault: make a new one \
         with ck auth recovery-key create --replace."
    );
    // It stays until a new key is made, and only the start that changed it logs it.
    for _ in 0..2 {
        vault.assert_serves_with_health(Some(&sentence)).await;
    }
    vault.assert_logged_once("an earlier recovery key counts again");
    let status = vault.cli().arg("status").output().unwrap();
    assert!(String::from_utf8_lossy(&status.stdout).contains(&sentence));

    let store = vault.store();
    store
        .stage_recovery_key(RecoveryChange::Replaced, &newer)
        .unwrap();
    store.publish_recovery_wrap(data_dir, &newer).unwrap();
    store
        .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
        .unwrap();
    drop(store);
    vault.assert_serves_with_health(None).await;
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

/// The key file of a running vault is gone. The vault stays, its commands say what to do,
/// and `ck auth recover` brings it back without anybody stopping or starting it.
#[tokio::test(flavor = "multi_thread")]
async fn recover_beside_a_closed_vault_opens_the_same_process() {
    let vault = Vault::new("closed-recover", false, keep_recovery);
    let KeySource::OperatorPath { path } = &vault.config.source else {
        unreachable!()
    };
    fs::remove_file(path).unwrap();
    let mut daemon = vault.start().await;
    let pid = daemon.child.id();
    let sentence = format!(
        "The vault's key file `{}` can't be found or doesn't fit this vault. Put it back, or \
         run `ck auth recover` with your recovery key.",
        path.display()
    );
    let health = daemon.health().await;
    assert_eq!(health["status"], "degraded");
    assert_eq!(health["metrics"], json!({"locked": "key_missing"}));
    assert_eq!(health["detail"], json!(sentence));
    // The path is left out of the shorter text if the two don't fit together.
    let without_path = sentence.replace(&format!(" `{}`", path.display()), "");
    let fits = sentence.chars().count() <= subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS;
    assert_eq!(
        health["summary"],
        json!(if fits { &sentence } else { &without_path })
    );

    // `status` needs no key: it reports the same as for a stopped vault, and why the vault
    // serves nothing.
    let stopped = vault.cli().args(["status", "--json"]).output().unwrap();
    let closed = vault.cli_beside(&mut daemon, &["status", "--json"]).await;
    let stderr = String::from_utf8(closed.stderr).unwrap();
    assert!(closed.status.success(), "{stderr}");
    assert!(stopped.status.success());
    assert_eq!(closed.stdout, stopped.stdout);
    let shown = vault.cli_beside(&mut daemon, &["status"]).await;
    let shown = String::from_utf8(shown.stdout).unwrap();
    assert!(shown.starts_with("vault: closed (0/"), "{shown}");
    assert_eq!(
        stderr,
        format!("{sentence}\n(reading plaintext metadata directly)\n")
    );
    // A change needs the vault, and says the same with the exit code of a missing key.
    let refused = vault
        .cli_beside(&mut daemon, &["invalidate", "--id", RECORD_ID])
        .await;
    assert_eq!(refused.status.code(), Some(4));
    assert_eq!(
        String::from_utf8(refused.stderr).unwrap(),
        format!("error: {sentence}\n")
    );

    let words = credentials_core::recovery::encode_words(&RecoveryKey::new([0x52; 32]));
    let answer = Secret::new(format!("{}\n", words.expose()));
    let mut recover = vault.cli();
    recover.arg("recover");
    let (exit, screen) = tokio::task::block_in_place(|| {
        terminal_cli::run(
            recover,
            &[(
                "Recovery words (hidden): ",
                answer.expose().as_bytes(),
                true,
            )],
        )
    });
    assert!(exit.success() && !screen.contains(words.expose()));
    assert!(screen.contains("recovered "));

    daemon.opened().await;
    assert_eq!(daemon.child.id(), pid);
    vault.assert_serves(&mut daemon).await;
    daemon.stop().await;
    vault.assert_logged_once("the vault is closed and waits for its key");
    vault.assert_logged_once("the vault is unlocked and starts");
}

const LOCK_ACCOUNT: &str = "01K00000000000000000000080";

fn assert_recovery_findings(health: &serde_json::Value, expected: &[&str]) {
    let codes = health["causes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|cause| cause["code"].as_str())
        .filter(|code| code.starts_with("recovery_"))
        .collect::<Vec<_>>();
    assert_eq!(codes, expected, "{health}");
}

#[tokio::test]
async fn recovery_lock_health_keeps_the_stored_reason_across_restarts() {
    let accepted = LockEntry::build(LOCK_ACCOUNT, &RecoveryKey::new([41; 32]), None, None).unwrap();
    let newer = LockEntry::build(LOCK_ACCOUNT, &RecoveryKey::new([42; 32]), None, None).unwrap();
    let vault = Vault::new("lock-findings-restart", false, |vault, store| {
        store
            .accept_recovery_lock(
                &vault.config.data_dir,
                &accepted.validate(LOCK_ACCOUNT).unwrap(),
                LockSetActor::Engram,
            )
            .unwrap();
    });
    let data_dir = &vault.config.data_dir;
    let sync = |entry: &LockEntry, peers: &[LockPeer<'_>]| {
        vault
            .store()
            .sync_recovery_lock(
                data_dir,
                LockSyncInput {
                    account_id: LOCK_ACCOUNT,
                    entries: std::slice::from_ref(entry),
                    copy_recovery_key_id: None,
                    can_add: false,
                },
                None,
                &LockPeerSnapshot {
                    paired_computers: Some(peers.len()),
                    complete: true,
                    peers,
                },
            )
            .unwrap()
            .state
    };

    assert_eq!(sync(&newer, &[]), LockSyncState::NeedsPerson);
    let mut daemon = vault.start().await;
    let health = daemon.health().await;
    assert_recovery_findings(&health, &["recovery_lock_needs_person"]);
    assert_eq!(
        health["detail"],
        "Your account's recovery key doesn't open this computer's backup yet. Should it?"
    );
    daemon.stop().await;

    let newer_verified = newer.validate(LOCK_ACCOUNT).unwrap();
    let other_halves = "00".repeat(32);
    let peer = |id| LockPeer {
        recovery_key_id: Some(id),
        halves_sha256: Some(&other_halves),
    };
    assert_eq!(
        sync(&newer, &[peer(newer_verified.recovery_key_id())]),
        LockSyncState::NeedsPerson
    );
    let mut daemon = vault.start().await;
    let health = daemon.health().await;
    assert_recovery_findings(&health, &["recovery_lock_needs_person"]);
    assert_eq!(health["detail"], "The entry in your cloud backup doesn't match your recovery key. Nothing changes on this computer.");
    daemon.stop().await;

    let accepted_verified = accepted.validate(LOCK_ACCOUNT).unwrap();
    assert_eq!(
        sync(&accepted, &[peer(accepted_verified.recovery_key_id())]),
        LockSyncState::WrongEntry
    );
    let mut daemon = vault.start().await;
    let health = daemon.health().await;
    assert_recovery_findings(
        &health,
        &["recovery_lock_wrong_entry", "recovery_key_absent"],
    );
    assert_eq!(health["detail"], format!(
        "The entry for your recovery key in the cloud backup isn't yours. Somebody may control one of your computers. \
         Check the computers in your backup, and remove any that you don't know.; {NO_RECOVERY}"
    ));
    daemon.stop().await;

    // The person's approval replaces the contradicted entry and clears the question.
    let digest = newer_verified.halves().halves_sha256();
    assert_eq!(
        sync(
            &newer,
            &[
                peer(accepted_verified.recovery_key_id()),
                LockPeer {
                    recovery_key_id: Some(newer_verified.recovery_key_id()),
                    halves_sha256: Some(&digest)
                },
            ]
        ),
        LockSyncState::NeedsPerson
    );
    let mut daemon = vault.start().await;
    assert_recovery_findings(
        &daemon.health().await,
        &["recovery_lock_needs_person", "recovery_key_absent"],
    );
    daemon.stop().await;
    vault
        .store()
        .accept_recovery_lock(
            data_dir,
            &newer_verified,
            LockSetActor::Person("recovery-test"),
        )
        .unwrap();
    let mut daemon = vault.start().await;
    let health = daemon.health().await;
    assert_recovery_findings(&health, &[]);
    assert!(health.get("detail").is_none(), "{health}");
    daemon.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn recovery_lock_health_offers_recovery_when_the_master_key_is_missing() {
    let vault = Vault::new("closed-with-only-lock", false, |vault, store| {
        let entry =
            LockEntry::build(LOCK_ACCOUNT, &RecoveryKey::new([43; 32]), None, None).unwrap();
        store
            .accept_recovery_lock(
                &vault.config.data_dir,
                &entry.validate(LOCK_ACCOUNT).unwrap(),
                LockSetActor::Engram,
            )
            .unwrap();
    });
    assert!(!vault.wrap.exists());
    assert!(vault.wrap.with_extension("locked").exists());

    // Model a missing system credential, not a missing operator-supplied key file.
    let KeySource::OperatorPath { path } = &vault.config.source else {
        unreachable!()
    };
    fs::remove_file(path).unwrap();
    fs::write(
        vault.config.data_dir.join("key-source"),
        "version:1\nsystem-credential\n",
    )
    .unwrap();
    let mut daemon = vault.start().await;
    let health = daemon.health().await;
    assert_eq!(health["metrics"]["locked"], "key_missing");
    assert_eq!(
        health["causes"][0]["code"], "key_missing_recoverable",
        "{health}"
    );
    assert!(
        health["summary"]
            .as_str()
            .unwrap()
            .contains("ck auth recover"),
        "{health}"
    );
    daemon.stop().await;
}

/// An empty vault whose key is gone can start again beside its running module. The command
/// moves the vault's folder away and puts a new vault in its place.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_unused_vault_without_its_key_is_replaced_beside_its_module() {
    let root = tmp_root("closed-unused");
    let path = root.canonicalize().unwrap();
    let data_dir = path.join("vault");
    // A stand-in for systemd, which encrypts the key of a vault on a server.
    let systemd = path.join("systemd-creds");
    let stand_in = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-core/tests/fixtures/systemd-creds-stand-in.sh"
    );
    std::os::unix::fs::symlink(stand_in, &systemd).unwrap();
    let bootstrap = |args: &[&str]| {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        let output = command
            .env(isolated_cli::SYSTEMD_CREDS, &systemd)
            .arg("bootstrap")
            .args(args)
            .arg("--data-dir")
            .arg(&data_dir)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    bootstrap(&[]);
    let descriptor = StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let bus = isolated_cli::unreachable_session_bus();
    let envs = [
        (isolated_cli::SYSTEMD_CREDS, systemd.as_os_str()),
        ("DBUS_SESSION_BUS_ADDRESS", bus.as_ref()),
    ];
    // Its first start seals the store under the key.
    let mut daemon = RunningVault::start(&path, &descriptor, &envs).await;
    assert!(daemon.health().await["metrics"].get("locked").is_none());
    daemon.stop().await;

    fs::remove_dir_all(path.join("vault-key")).unwrap();
    let mut daemon = RunningVault::start(&path, &descriptor, &envs).await;
    let pid = daemon.child.id();
    assert_eq!(
        daemon.health().await["summary"],
        "The vault's key can't be found on this computer. Nothing is saved in this vault yet: \
         run `ck auth bootstrap --replace-empty`."
    );
    bootstrap(&["--replace-empty"]);
    daemon.opened().await;
    assert_eq!(daemon.child.id(), pid);
    daemon.stop().await;
}
