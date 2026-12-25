//! A vault that waits for its password, run as the whole module loop over a test
//! connection. The clock is stopped, so the checks for the password take no time.

use std::{
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    resolver::{PasswordStore, VaultPassword},
    secret::Secret,
    test_support::TestTempDir,
};
use serde_json::{json, Value};
use subc_protocol::{
    session::ModuleControlRequest, BindIdentity, Flags, Frame, FrameType, Principal, Priority,
    RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{read_frame, write_frame};
use tokio::{io::DuplexStream, sync::mpsc, task::JoinHandle};

use crate::{account_finish::Place, Egress, ModuleConfig, ModuleError, ModuleHelloAckBody};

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
        let root = TestTempDir::new(format!("locked-vault-{tag}-{}", std::process::id()));
        let dir = root.canonicalize().unwrap().join("claustrum");
        std::fs::create_dir(&dir).unwrap();
        let store = PasswordStore::system();
        store.bootstrap(&dir, &password()).unwrap();
        store.restart_computer_for_test(&dir);
        let descriptor = StorageDescriptor {
            module_id: credentials_core::MODULE_ID.into(),
            storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        };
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
            account_finish: account_finish(&root),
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
        let frame = tokio::time::timeout(
            std::time::Duration::from_secs(600),
            read_frame(&mut self.wire),
        );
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

fn decode(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}

fn surface() -> RouteTarget {
    RouteTarget::ManagementSurface {
        module_id: credentials_core::MODULE_ID.into(),
    }
}

#[tokio::test(start_paused = true)]
async fn a_locked_vault_answers_every_class_of_request_with_vault_locked() {
    let mut vault = LockedVault::start("classes").await;
    vault.bind(5, 1, surface()).await;
    let response = |reply: Value| (FrameType::Response, json!({ "result": reply }));
    let error = json!({"error": {"code": "vault_locked", "class": "transient"}});
    let error_in_words = json!({"error": {
        "code": "vault_locked", "class": "transient", "message": SENTENCE,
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
        ("manifest.watch", json!({}), response(error.clone())),
        ("policy.watch", json!({}), response(error.clone())),
        (
            "federation.manifest_watch",
            json!({}),
            (
                FrameType::Error,
                json!({"code": "vault_locked", "message": "vault locked",
                    "detail": {"class": "transient"}}),
            ),
        ),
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
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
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
    tokio::time::sleep(std::time::Duration::from_secs(60 * 60)).await;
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
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(starts(), 1);
}

#[test]
fn only_the_password_store_waits_for_a_missing_key() {
    let root = TestTempDir::new(format!("locked-sources-{}", std::process::id()));
    let key_file = root.canonicalize().unwrap().join("absent.key");
    for source in [
        "keychain".to_owned(),
        "credential-manager".to_owned(),
        "secret-service".to_owned(),
        format!("file:{}", key_file.display()),
        // Here the sealed file itself is missing, and no password brings it back.
        "password".to_owned(),
    ] {
        std::fs::write(root.join("key-source"), format!("version:1\n{source}\n")).unwrap();
        assert!(super::locked(&root).is_none(), "{source}");
    }
    std::fs::remove_file(root.join("key-source")).unwrap();
    assert!(super::locked(&root).is_none());
}
