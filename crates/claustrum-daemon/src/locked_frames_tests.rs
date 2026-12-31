//! A vault that waits for its password or its key, run as the whole module loop over a test
//! connection. The clock is stopped, so the looks for the key take no time.

use std::{
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::Duration,
};

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    resolver::{
        self, KeySource, MasterKeyStore, OperatorPathStore, PasswordStore, ResolverConfig,
        VaultPassword,
    },
    secret::Secret,
    test_support::{log_capture::CapturedLogs, TestTempDir},
    EncryptedStore, MasterKey,
};
use serde_json::{json, Value};
use subc_protocol::{
    session::ModuleControlRequest, BindIdentity, Flags, Frame, FrameType, Principal, Priority,
    RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{read_frame, write_frame};
use tokio::{io::DuplexStream, sync::mpsc, task::JoinHandle};

use crate::{
    account_finish::Place, federation::outbound::RegistrationClaims, startup_frames, Egress,
    ModuleConfig, ModuleError, ModuleHelloAckBody,
};

const PASSWORD: &str = "correct horse battery";
const SENTENCE: &str = "Locked. Enter the vault's password with `ck auth unlock`.";

struct LockedVault {
    _root: TestTempDir,
    dir: PathBuf,
    descriptor: StorageDescriptor,
    wire: DuplexStream,
    loop_task: JoinHandle<Result<(), ModuleError>>,
}

fn password() -> VaultPassword {
    VaultPassword::new(&Secret::new(PASSWORD.to_owned())).unwrap()
}

impl LockedVault {
    async fn start(tag: &str) -> Self {
        Self::start_with(tag, |_| None).await
    }

    /// `account_finish` gets the test's folder.
    async fn start_with(tag: &str, account_finish: impl FnOnce(&Path) -> Option<Place>) -> Self {
        let (root, dir) = folder(tag);
        let place = account_finish(&root);
        let store = PasswordStore::system();
        store.bootstrap(&dir, &password()).unwrap();
        store.restart_computer_for_test(&dir);
        Self::run(root, dir, place).await
    }

    async fn run(root: TestTempDir, dir: PathBuf, account_finish: Option<Place>) -> Self {
        let descriptor = descriptor(&dir);
        let (module, wire) = tokio::io::duplex(1 << 16);
        let (reader, writer) = tokio::io::split(module);
        let (control, control_rx) = mpsc::channel(crate::CONTROL_EGRESS_BUFFER);
        let (route, route_rx) = mpsc::channel(crate::EGRESS_BUFFER);
        tokio::spawn(crate::drain_writer(writer, control_rx, route_rx));
        let config = ModuleConfig {
            connection_file_path: root.join("no-daemon"),
            module_id: credentials_core::MODULE_ID.into(),
            registration: crate::Registration::Legacy,
            launch_nonce: None,
            launch_nonce_source: None,
            account_finish,
        };
        let config_path = root.join("claustrum.jsonc");
        let loop_task = tokio::spawn(async move {
            crate::module_loop_with_config_path(
                reader,
                Egress { control, route },
                &config,
                config_path,
                |_| Ok(()),
                |_| std::future::ready(None),
                |_, _| None,
            )
            .await
        });
        let ack: ModuleHelloAckBody = serde_json::from_value(json!({
            "negotiated_ver": PROTOCOL_VERSION,
            "subc_ops": [],
            "subc_capabilities": [],
            "storage": descriptor,
        }))
        .unwrap();
        let mut vault = Self {
            _root: root,
            dir,
            descriptor,
            wire,
            loop_task,
        };
        assert_eq!(vault.recv().await.header.ty, FrameType::Hello);
        vault
            .send(
                FrameType::HelloAck,
                0,
                0,
                1,
                &serde_json::to_value(ack).unwrap(),
            )
            .await;
        vault
    }

    async fn recv(&mut self) -> Frame {
        // A frame that never comes must fail the test, not hang it. The clock is paused, so
        // these ten minutes pass at once when nothing else is left to run.
        let frame = tokio::time::timeout(Duration::from_secs(600), read_frame(&mut self.wire));
        let frame = frame.await.expect("the vault sent no frame");
        frame.unwrap().unwrap()
    }

    async fn send(&mut self, ty: FrameType, channel: u16, epoch: u32, corr: u64, body: &Value) {
        let bytes = if matches!(ty, FrameType::Ping | FrameType::Goodbye | FrameType::Cancel) {
            Vec::new()
        } else {
            serde_json::to_vec(body).unwrap()
        };
        let flags = Flags::new(false, Priority::Interactive, false);
        let frame = Frame::build(ty, flags, channel, epoch, corr, bytes).unwrap();
        write_frame(&mut self.wire, &frame).await.unwrap();
    }

    async fn control(&mut self, corr: u64, body: Value) -> (FrameType, Value) {
        self.send(FrameType::Request, 0, 0, corr, &body).await;
        let reply = self.recv().await;
        assert_eq!((reply.header.channel, reply.header.corr), (0, corr));
        (reply.header.ty, decode(&reply))
    }

    async fn bind(&mut self, channel: u16, epoch: u32, target: RouteTarget) {
        let bind = ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch,
            target,
            identity: BindIdentity::new("terminal", "test"),
            principal: Some(Principal::Direct),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        };
        let (ty, body) = self.control(7, serde_json::to_value(bind).unwrap()).await;
        assert_eq!(
            (ty, body["op"].as_str()),
            (FrameType::Response, Some("route.bind"))
        );
    }

    async fn ask(
        &mut self,
        channel: u16,
        epoch: u32,
        corr: u64,
        body: Value,
    ) -> (FrameType, Value) {
        self.send(FrameType::Request, channel, epoch, corr, &body)
            .await;
        let reply = self.recv().await;
        assert_eq!(
            (reply.header.channel, reply.header.epoch, reply.header.corr),
            (channel, epoch, corr)
        );
        (reply.header.ty, decode(&reply))
    }

    async fn health(&mut self) -> Value {
        let (ty, health) = self.control(3, json!({"op": "health.check"})).await;
        assert_eq!(ty, FrameType::Response);
        health
    }

    async fn wait_for_health_status(&mut self, status: &str) -> Value {
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let health = self.health().await;
                if health["status"] == status {
                    return health;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the vault never reported {status} health"))
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(&self.dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            // The vault may write its log while it is locked.
            .filter(|name| name != "logs")
            .collect();
        names.sort();
        names
    }
}

fn folder(tag: &str) -> (TestTempDir, PathBuf) {
    let root = TestTempDir::new(format!("locked-vault-{tag}-{}", std::process::id()));
    let dir = root.canonicalize().unwrap().join("claustrum");
    std::fs::create_dir(&dir).unwrap();
    (root, dir)
}

fn descriptor(dir: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: credentials_core::MODULE_ID.into(),
        storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

/// A vault that was in use with a key file. The file is taken away.
struct KeyFile {
    dir: PathBuf,
    path: PathBuf,
    key: MasterKey,
}

impl KeyFile {
    fn new(dir: &Path) -> Self {
        let path = dir.with_file_name("master.key");
        let config = ResolverConfig {
            data_dir: dir.into(),
            source: KeySource::OperatorPath { path: path.clone() },
        };
        let key = resolver::bootstrap(&config).unwrap();
        let sqlite = credentials_core::test_support::open_ready_sqlite(&descriptor(dir)).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        drop(EncryptedStore::open(sqlite, copy(&key)).unwrap());
        std::fs::remove_file(&path).unwrap();
        Self {
            dir: dir.into(),
            path,
            key,
        }
    }

    fn put(&self, key: &MasterKey) {
        let store = OperatorPathStore {
            path: self.path.clone(),
        };
        store
            .store_slot(&self.dir, resolver::KeySlot::Current, key)
            .unwrap();
    }

    fn sentence(&self) -> String {
        format!(
            "The vault's key file `{}` can't be found or doesn't fit this vault. Put it back.",
            self.path.display()
        )
    }
}

fn copy(key: &MasterKey) -> MasterKey {
    MasterKey::from_bytes(*key.as_bytes())
}

/// The lines that the vault logs under its own name.
struct Log(CapturedLogs);

impl Log {
    fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = CapturedLogs::new();
        let guard = log.on_this_thread();
        (Self(log), guard)
    }

    fn lines(&self) -> Vec<String> {
        self.0
            .lines_where(|line| line.target == "claustrum")
            .iter()
            .map(|line| format!("{} {}", line.level, line.fields_text()))
            .collect()
    }
}

fn decode(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}

fn surface() -> RouteTarget {
    RouteTarget::ManagementSurface {
        module_id: credentials_core::MODULE_ID.into(),
    }
}

#[tokio::test]
async fn a_damaged_vault_answers_a_route_bound_and_used_during_startup() {
    let (connection, mut ingress) = mpsc::channel(1);
    let (control, mut control_replies) = mpsc::channel(1);
    let (route, mut route_replies) = mpsc::channel(1);
    let claims = RegistrationClaims::new(control.clone());
    let egress = Egress { control, route };
    let bind = ModuleControlRequest::RouteBind {
        route_channel: 5,
        epoch: 1,
        target: surface(),
        identity: BindIdentity::new("terminal", "test"),
        principal: Some(Principal::Direct),
        consumer_capabilities: None,
        role_versions: None,
        admission_facts: None,
        scope: None,
        call_mode: None,
    };
    let flags = Flags::new(false, Priority::Interactive, false);
    let deferred = [
        Frame::build(
            FrameType::Request,
            flags,
            0,
            0,
            7,
            serde_json::to_vec(&bind).unwrap(),
        ),
        Frame::build(
            FrameType::Request,
            flags,
            5,
            1,
            8,
            serde_json::to_vec(&json!({"method": "login.start", "params": {}})).unwrap(),
        ),
    ]
    .into_iter()
    .map(|frame| Ok(frame.unwrap()))
    .collect();
    drop(connection);

    startup_frames::serve_damaged(&mut ingress, &claims, &egress, deferred)
        .await
        .unwrap();

    let ack = control_replies
        .try_recv()
        .expect("the queued bind was not answered");
    assert_eq!((ack.header.ty, ack.header.corr), (FrameType::Response, 7));
    assert_eq!(decode(&ack)["op"], "route.bind");
    let refusal = route_replies
        .try_recv()
        .expect("the queued request was not answered");
    let header = refusal.header;
    assert_eq!(
        (header.ty, header.channel, header.epoch, header.corr),
        (FrameType::Response, 5, 1, 8)
    );
    assert_eq!(
        decode(&refusal)["result"]["error"],
        json!({
            "code": "vault_locked", "class": "transient",
            "message": credentials_core::store::STORE_DAMAGE_ADVICE,
        })
    );
}

#[tokio::test(start_paused = true)]
async fn a_locked_vault_answers_every_class_of_request_with_vault_locked() {
    let mut vault = LockedVault::start("classes").await;
    assert_closed_refusals(&mut vault, SENTENCE).await;
}

async fn assert_closed_refusals(vault: &mut LockedVault, sentence: &str) {
    vault.bind(5, 1, surface()).await;
    let response = |reply: Value| (FrameType::Response, json!({ "result": reply }));
    let error = json!({"error": {"code": "vault_locked", "class": "transient"}});
    let error_in_words = json!({"error": {
        "code": "vault_locked", "class": "transient", "message": sentence,
    }});
    let admin = (
        FrameType::Error,
        json!({"code": "admin_refused", "message": "vault_locked/transient"}),
    );
    let mut corr = 100;
    for (method, params, expected) in [
        // Reads and changes.
        (
            "credential.get",
            json!({"handle": "ckh_x"}),
            response(error.clone()),
        ),
        ("credential.get_scoped", json!({}), response(error.clone())),
        ("credential.list_scoped", json!({}), response(error.clone())),
        (
            "credential.own_record_state",
            json!({"credential_id": "opaque:broca-deployment:1"}),
            response(error.clone()),
        ),
        (
            "credential.copilot_usage",
            json!({"credential_id": "copilot:github"}),
            response(error.clone()),
        ),
        ("credential.status", json!({}), response(error.clone())),
        (
            "credential.deposit_cookie",
            json!({}),
            response(error.clone()),
        ),
        ("module_secret.put", json!({}), response(error.clone())),
        ("secret.use", json!({}), response(error.clone())),
        ("operator.request", json!({}), response(error.clone())),
        (
            "federation.remote_token",
            json!({}),
            response(error.clone()),
        ),
        ("no.such_method", json!({}), response(error.clone())),
        // Subscriptions.
        ("auth.watch_scoped", json!({}), response(error.clone())),
        ("connectors.watch", json!({}), response(error.clone())),
        ("bot_grants.watch", json!({}), response(error.clone())),
        // Refusals with a text of their own.
        ("operator.op", json!({}), response(error_in_words.clone())),
        ("login.start", json!({}), response(error_in_words.clone())),
        ("login.watch", json!({}), response(error_in_words.clone())),
        ("key.create", json!({}), response(error_in_words.clone())),
        // Changes from the terminal.
        ("admin.challenge", json!({}), admin.clone()),
        ("admin.op", json!({}), admin.clone()),
        // One answer for each item of a batch, and one for a batch over the limit.
        (
            "credential.get_many",
            json!({"items": [{"handle": "a"}, {"handle": "b"}]}),
            response(json!({"results": [error, error]})),
        ),
        (
            "credential.get_many",
            json!({"items": vec![json!({"handle": "a"}); crate::limiter::GET_MANY_MAX + 1]}),
            response(json!({"results": [error]})),
        ),
    ] {
        corr += 1;
        let reply = vault
            .ask(5, 1, corr, json!({"method": method, "params": params}))
            .await;
        assert_eq!(reply, expected, "{method}");
    }
    // A body that can't be read is refused the same way.
    assert_eq!(vault.ask(5, 1, 99, json!([])).await, response(error));

    vault
        .bind(
            6,
            1,
            RouteTarget::InternalService {
                module_id: credentials_core::MODULE_ID.into(),
                service_id: cortexkit_role_agent_data::SERVICE_ID.into(),
            },
        )
        .await;
    let (ty, body) = vault
        .ask(6, 1, 98, json!({"method": "x", "params": {}}))
        .await;
    assert_eq!(
        (ty, body["code"].as_str()),
        (FrameType::Error, Some("unavailable"))
    );
}

#[tokio::test(start_paused = true)]
async fn a_damaged_vault_keeps_refusing_after_a_good_copy_appears() {
    let (root, dir) = folder("damaged-no-retry");
    let key = resolver::bootstrap(&ResolverConfig {
        data_dir: dir.clone(),
        source: KeySource::OperatorPath {
            path: root.join("master.key"),
        },
    })
    .unwrap();
    let descriptor = descriptor(&dir);
    let sql = cortexkit_store::open_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate_with_key(&sql, &key).unwrap();
    drop(EncryptedStore::open(sql, key).unwrap());

    let path = dir.join("store.db");
    let good = std::fs::read(&path).unwrap();
    let mut damaged = good.clone();
    // The first page carries the database header and then the schema b-tree header.
    // Damage the latter while keeping SQLite's signature intact.
    damaged[100] = 0;
    std::fs::write(&path, damaged).unwrap();
    let mut vault = LockedVault::run(root, dir, None).await;
    let health = vault.health().await;
    let sentence = "The Credential Vault can't open its database, because the file is damaged. Run `ck doctor` before you change anything.";
    assert!(crate::health_summary::fits(sentence));
    assert_eq!(health["summary"], sentence);
    assert_eq!(health["status"], "failing");
    assert_eq!(health["metrics"], json!({"damaged": "store_damaged"}));
    assert_ne!(health["ready"], true);
    assert_closed_refusals(&mut vault, sentence).await;

    // A restore made outside the module doesn't make this process open the store.
    std::fs::write(&path, &good).unwrap();
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert_eq!(vault.health().await, health);
    assert_eq!(std::fs::read(path).unwrap(), good);
    assert_closed_refusals(&mut vault, sentence).await;
}

#[tokio::test(start_paused = true)]
async fn a_locked_vault_answers_the_health_probe_as_degraded_and_a_ping() {
    let mut vault = LockedVault::start("health").await;
    let (ty, health) = vault.control(3, json!({"op": "health.check"})).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(
        health,
        json!({
            "op": "health.check",
            "status": "degraded",
            "detail": SENTENCE,
            "summary": SENTENCE,
            "causes": [{"code": "password_needed", "group": "vault_locked"}],
            "metrics": {"locked": "password_needed"},
        })
    );
    vault.send(FrameType::Ping, 0, 0, 4, &Value::Null).await;
    let pong = vault.recv().await;
    assert_eq!((pong.header.ty, pong.header.corr), (FrameType::Pong, 4));
    let (ty, body) = vault.control(5, json!({"op": "unknown.op"})).await;
    assert_eq!(
        (ty, body["code"].as_str()),
        (FrameType::Error, Some("invalid_control_body"))
    );

    // Only the service ends a locked vault, and it ends without an error.
    vault.send(FrameType::Goodbye, 0, 0, 0, &Value::Null).await;
    (&mut vault.loop_task).await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_locked_vault_drops_frames_of_routes_it_does_not_hold() {
    let mut vault = LockedVault::start("epochs").await;
    vault.bind(5, 2, surface()).await;
    let request = json!({"method": "credential.get", "params": {}});
    vault.send(FrameType::Request, 5, 1, 10, &request).await;
    vault.send(FrameType::Request, 9, 1, 11, &request).await;
    vault.send(FrameType::Cancel, 5, 2, 12, &Value::Null).await;
    // The answer to the only valid request is the next frame.
    vault.ask(5, 2, 13, request.clone()).await;
    vault.send(FrameType::Goodbye, 5, 2, 0, &Value::Null).await;
    vault.send(FrameType::Request, 5, 2, 14, &request).await;
    vault.control(15, json!({"op": "health.check"})).await;
}

#[tokio::test(start_paused = true)]
async fn unlocking_closes_the_open_routes_and_the_same_process_starts_to_serve() {
    let mut vault = LockedVault::start("unlock").await;
    vault.bind(5, 1, surface()).await;
    vault.bind(6, 4, surface()).await;
    let wrong = VaultPassword::entered(&Secret::new("not the password".to_owned()));
    let store = PasswordStore::system();
    assert!(store.unlock(&vault.dir, &wrong, None).is_err());
    // Let the vault look for its key many times. It stays locked and opens nothing: there
    // is no store file yet, and another process can still take the store's lease.
    tokio::time::sleep(Duration::from_secs(60)).await;
    let (_, health) = vault.control(20, json!({"op": "health.check"})).await;
    assert_eq!(health["metrics"]["locked"], "password_needed");
    assert_eq!(vault.files(), ["key-source"]);
    drop(cortexkit_store::acquire_store_lease(&vault.descriptor).expect("the lease is free"));

    store.unlock(&vault.dir, &password(), None).unwrap();
    let mut closed = Vec::new();
    for _ in 0..2 {
        let frame = vault.recv().await;
        assert_eq!(frame.header.ty, FrameType::Goodbye);
        closed.push((frame.header.channel, frame.header.epoch));
    }
    closed.sort();
    assert_eq!(closed, [(5, 1), (6, 4)]);

    let (ty, health) = vault.control(21, json!({"op": "health.check"})).await;
    assert_eq!(ty, FrameType::Response);
    assert!(health["metrics"].get("locked").is_none(), "{health}");
    assert!(Path::new(&vault.dir.join("store.db")).exists());
    vault.bind(5, 2, surface()).await;
    let (ty, answer) = vault
        .ask(
            5,
            2,
            22,
            json!({"method": "credential.get", "params": {"handle": "ckh_x"}}),
        )
        .await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(answer["result"]["error"]["code"], "not_found");
}

#[tokio::test(start_paused = true)]
async fn a_locked_vault_does_not_finish_a_waiting_request_to_join_an_account() {
    let mut starts = None;
    let mut vault = LockedVault::start_with("account-finish", |root| {
        let request = root.join("enrollment.json");
        std::fs::write(&request, "").unwrap();
        // Only the attempt to start it counts here, so it needn't be a program.
        let program = root.join("stand-in");
        std::fs::write(&program, "").unwrap();
        let place = Place::new(request, program);
        starts = Some(place.starts());
        Some(place)
    })
    .await;
    let starts = || starts.as_ref().unwrap().load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(60 * 60)).await;
    let (_, health) = vault.control(20, json!({"op": "health.check"})).await;
    assert_eq!(health["metrics"]["locked"], "password_needed");
    assert_eq!(starts(), 0);

    PasswordStore::system()
        .unlock(&vault.dir, &password(), None)
        .unwrap();
    // The vault may answer this one still locked; the next answer comes after its start.
    let mut corr = 21;
    loop {
        let (_, health) = vault.control(corr, json!({"op": "health.check"})).await;
        if health["metrics"].get("locked").is_none() {
            break;
        }
        corr += 1;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(starts(), 1);
}

/// A backup never has the record of where the key is. The vault finds the file behind its
/// password, waits for the password, and writes the record when it starts.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn a_restored_vault_finds_its_key_and_records_where_it_is() {
    let (root, dir) = folder("restored");
    let store = PasswordStore::system();
    let key = store.bootstrap(&dir, &password()).unwrap();
    let key_id = key.key_id();
    let sqlite = credentials_core::test_support::open_ready_sqlite(&descriptor(&dir)).unwrap();
    EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
    drop(EncryptedStore::open(sqlite, key).unwrap());
    store.restart_computer_for_test(&dir);
    std::fs::remove_file(dir.join("key-source")).unwrap();

    let mut vault = LockedVault::run(root, dir, None).await;
    let health = vault.health().await;
    assert_eq!(health["metrics"]["locked"], "password_needed");
    assert_eq!(health["summary"], SENTENCE);
    assert!(!vault.dir.join("key-source").exists());

    store.unlock(&vault.dir, &password(), Some(key_id)).unwrap();
    // The vault may answer this one still locked; the next answer comes after its start.
    let mut corr = 21;
    loop {
        let (_, health) = vault.control(corr, json!({"op": "health.check"})).await;
        if health["metrics"].get("locked").is_none() {
            break;
        }
        corr += 1;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(
        resolver::read_key_source(&vault.dir).unwrap(),
        Some(KeySource::Password)
    );
}

/// The service drops a longer summary, and a person would read nothing.
#[tokio::test(start_paused = true)]
async fn a_long_path_leaves_room_for_what_to_do() {
    let (root, _) = folder("long-path");
    let deep = root.canonicalize().unwrap().join("d".repeat(200));
    let dir = deep.join("claustrum");
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = KeyFile::new(&dir);
    let sentence = key_file.sentence();
    let mut vault = LockedVault::run(root, dir, None).await;
    let health = vault.health().await;
    assert_eq!(health["detail"], *sentence);
    assert_eq!(
        health["causes"],
        json!([{"code": "key_file_missing", "group": "vault_locked"}])
    );
    assert_eq!(
        health["summary"],
        "The vault's key file can't be found or doesn't fit this vault. Put it back."
    );
}

#[tokio::test(start_paused = true)]
async fn a_vault_without_its_key_says_what_to_do_and_opens_when_the_key_is_back() {
    let (log, _guard) = Log::capture();
    let (root, dir) = folder("key-file");
    let key_file = KeyFile::new(&dir);
    let sentence = key_file.sentence();
    let mut vault = LockedVault::run(root, dir, None).await;
    let files = vault.files();
    let closed_health = json!({
        "op": "health.check",
        "status": "degraded",
        "detail": sentence,
        "summary": sentence,
        "causes": [{"code": "key_file_missing", "group": "vault_locked"}],
        "metrics": {"locked": "key_missing"},
    });
    assert_eq!(vault.health().await, closed_health);

    // The same refusals as while a vault waits for its password, with these words.
    vault.bind(5, 1, surface()).await;
    let error = json!({"code": "vault_locked", "class": "transient"});
    let mut in_words = error.clone();
    in_words["message"] = sentence.clone().into();
    for (method, expected) in [
        ("credential.get", error),
        ("operator.op", in_words.clone()),
        ("login.start", in_words),
    ] {
        let (ty, answer) = vault
            .ask(5, 1, 10, json!({"method": method, "params": {}}))
            .await;
        assert_eq!(ty, FrameType::Response);
        assert_eq!(answer, json!({"result": {"error": expected}}), "{method}");
    }
    let (_, refused) = vault
        .ask(5, 1, 11, json!({"method": "admin.challenge", "params": {}}))
        .await;
    assert_eq!(refused["message"], "vault_locked/transient");
    vault
        .bind(
            6,
            1,
            RouteTarget::InternalService {
                module_id: credentials_core::MODULE_ID.into(),
                service_id: cortexkit_role_agent_data::SERVICE_ID.into(),
            },
        )
        .await;
    let (_, refused) = vault
        .ask(6, 1, 12, json!({"method": "x", "params": {}}))
        .await;
    assert_eq!(refused["message"], *sentence);
    vault.send(FrameType::Goodbye, 6, 1, 0, &Value::Null).await;

    // Many looks change nothing: not the vault's files, not the log, and not the lease,
    // which a command such as `ck auth recover` needs.
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(vault.health().await, closed_health);
    assert_eq!(vault.files(), files);

    // A restore may leave the database unreadable while the vault already waits
    // for a key. The reason changes, but the same wait and routes stay open.
    let path = vault.dir.join("store.db");
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, [b'x'; 4096]).unwrap();
    let damaged = vault.wait_for_health_status("failing").await;
    let advice = credentials_core::store::STORE_DAMAGE_ADVICE;
    assert_eq!(damaged["status"], "failing");
    assert_eq!(damaged["summary"], advice);
    assert_eq!(damaged["metrics"], json!({"damaged": "store_damaged"}));
    let (_, refused) = vault
        .ask(5, 1, 13, json!({"method": "operator.op", "params": {}}))
        .await;
    assert_eq!(
        refused["result"]["error"],
        json!({
            "code": "vault_locked", "class": "transient", "message": advice,
        })
    );

    std::fs::write(&path, good).unwrap();
    assert_eq!(
        vault.wait_for_health_status("degraded").await,
        closed_health
    );
    let (_, refused) = vault
        .ask(5, 1, 14, json!({"method": "operator.op", "params": {}}))
        .await;
    assert_eq!(refused["result"]["error"]["message"], sentence);
    let lease = cortexkit_store::acquire_store_lease(&vault.descriptor).expect("a free lease");

    // Neither another vault's key nor half a key opens it.
    key_file.put(&MasterKey::from_bytes([9; 32]));
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(vault.health().await, closed_health);
    std::fs::write(&key_file.path, b"0909").unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(vault.health().await, closed_health);

    // The right key is there, but whoever put it back still works on the vault.
    std::fs::remove_file(&key_file.path).unwrap();
    key_file.put(&key_file.key);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(vault.health().await, closed_health);
    let lines = log.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("WARN ") && lines[0].contains("NoKeyVisible"),
        "{lines:?}"
    );

    drop(lease);
    let closed = vault.recv().await;
    assert_eq!(
        (closed.header.ty, closed.header.channel, closed.header.epoch),
        (FrameType::Goodbye, 5, 1)
    );
    let opened = vault.health().await;
    assert!(opened["metrics"].get("locked").is_none());
    assert!(opened["causes"].as_array().is_none_or(|causes| causes
        .iter()
        .all(|cause| cause["code"] != "key_file_missing")));
    vault.bind(5, 2, surface()).await;
    let request = json!({"method": "credential.get", "params": {"handle": "ckh_x"}});
    let (_, answer) = vault.ask(5, 2, 22, request).await;
    assert_eq!(answer["result"]["error"]["code"], "not_found");
    let lines = log.lines();
    let count = |level: &str, text: &str| {
        lines
            .iter()
            .filter(|line| line.starts_with(level) && line.contains(text))
            .count()
    };
    assert_eq!(count("WARN", "waits for its key"), 1, "{lines:?}");
    assert_eq!(count("INFO", "is unlocked and starts"), 1, "{lines:?}");
}

/// The key's place can change while the vault is closed: `ck auth recover` may put the key
/// into another store than the lost one.
#[tokio::test(start_paused = true)]
async fn a_closed_vault_follows_its_record_to_another_place_of_the_key() {
    let (root, dir) = folder("moved-key");
    let key_file = KeyFile::new(&dir);
    let mut vault = LockedVault::run(root, dir, None).await;
    assert_eq!(vault.health().await["summary"], *key_file.sentence());
    let moved = KeyFile {
        dir: key_file.dir.clone(),
        path: key_file.path.with_file_name("other.key"),
        key: copy(&key_file.key),
    };
    std::fs::write(
        vault.dir.join("key-source"),
        format!("version:1\nfile:{}\n", moved.path.display()),
    )
    .unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(vault.health().await["summary"], *moved.sentence());
    moved.put(&moved.key);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(vault.health().await["metrics"].get("locked").is_none());
}

#[tokio::test]
async fn a_vault_that_was_never_set_up_does_not_wait_for_a_key() {
    let (_root, dir) = folder("never-set-up");
    assert!(super::closed(&dir).await.is_none());
    let key_file = dir.with_file_name("absent.key");
    // A setup that stopped before it wrote the key. `password` stands for a sealed key file
    // that was never written either.
    for source in [format!("file:{}", key_file.display()), "password".into()] {
        std::fs::write(dir.join("key-source"), format!("version:1\n{source}\n")).unwrap();
        assert!(super::closed(&dir).await.is_none(), "{source}");
    }
}
