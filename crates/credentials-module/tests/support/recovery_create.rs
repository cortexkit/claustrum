use std::{
    net::Ipv4Addr,
    path::PathBuf,
    process::Stdio,
    time::{SystemTime, UNIX_EPOCH},
};

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{self, RecoveryKey},
    resolver::{self, KeySource, ResolverConfig},
    secret::Secret,
    store::EncryptedStore,
    test_support::TestTempDir,
};
use serde_json::{json, Value};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    session::{ModuleControlRequest, ModuleControlResponse},
    BindIdentity, Flags, Frame, FrameType, Principal, Priority, RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{authenticate_server, connection_file, write_frame, ConnectionInfo, Endpoint};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{sleep, timeout, Duration},
};

use crate::common::{control_rpc, read_frame_timeout, tmp_root, Route, SETUP_TIMEOUT};

pub const PREPARE: &str = "recovery.key_create_prepare";
pub const CONFIRM: &str = "recovery.key_create_confirm";

pub struct Vault {
    pub root: TestTempDir,
    pub config: ResolverConfig,
}

impl Vault {
    pub fn new(label: &str) -> Self {
        let root = tmp_root(label);
        let path = root.canonicalize().unwrap();
        let config = ResolverConfig {
            data_dir: path.join("vault"),
            source: KeySource::OperatorPath {
                path: path.join("master.key"),
            },
        };
        Self { root, config }
    }

    pub fn bootstrapped(label: &str) -> Self {
        let vault = Self::new(label);
        let master = resolver::bootstrap(&vault.config).unwrap();
        let sqlite =
            credentials_core::test_support::open_ready_sqlite(&vault.descriptor()).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        drop(EncryptedStore::open(sqlite, master).unwrap());
        vault
    }

    pub fn db_path(&self) -> PathBuf {
        self.config.data_dir.join("store.db")
    }

    pub fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.db_path().to_str().unwrap().into(),
            },
        }
    }
}

pub struct Daemon {
    child: Child,
    peer: TcpStream,
    next_corr: u64,
}

impl Daemon {
    pub async fn start(vault: &Vault) -> Self {
        Self::launch(vault, false).await
    }

    #[allow(dead_code)]
    pub async fn start_quiet(vault: &Vault) -> Self {
        Self::launch(vault, true).await
    }

    async fn launch(vault: &Vault, quiet: bool) -> Self {
        // Stand in for the supervisor; the subprocess runs the real route handlers.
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
        let path = vault.root.join("connection.json");
        connection_file::write_atomic(&path, &connection).unwrap();
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-claustrum")));
        command
            .env_clear()
            .env("HOME", vault.root.canonicalize().unwrap())
            .arg("--subc")
            .arg(path);
        if quiet {
            command.stdout(Stdio::null()).stderr(Stdio::null());
        }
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
            "subc_ops": ["operator.confirm"],
            "subc_capabilities": [],
            "storage": vault.descriptor(),
        });
        write_frame(
            &mut peer,
            &control_frame(FrameType::HelloAck, hello.header.corr, &ack),
        )
        .await
        .unwrap();
        // The vault opens its store only after this answer. A command that starts before then
        // finds the store free, takes it for its own work, and the vault gives up.
        timeout(SETUP_TIMEOUT, async {
            while !resolver::store_in_use(&vault.config.data_dir) {
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("module exited before it opened its store: {status:?}");
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("module did not open its store");
        Self {
            child,
            peer,
            next_corr: 100,
        }
    }

    pub async fn bind(&mut self, channel: u16, stamped: bool) -> Route {
        let route = Route { channel, epoch: 1 };
        let mut bind = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch: route.epoch,
            target: RouteTarget::ManagementSurface {
                module_id: MODULE_ID.into(),
            },
            identity: BindIdentity::new("recovery-create", "test"),
            principal: Some(Principal::Direct),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        })
        .unwrap();
        if stamped {
            let peer = RouteBindPeer::new()
                .with_operator_app(Some(OperatorApp::new("alfonso-desktop", 1)));
            let peer = serde_json::to_value(peer).unwrap();
            bind.as_object_mut()
                .unwrap()
                .extend(peer.as_object().unwrap().clone());
        }
        let reply = control_rpc(&mut self.peer, u64::from(channel), bind).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert!(matches!(
            serde_json::from_slice::<ModuleControlResponse>(&reply.body).unwrap(),
            ModuleControlResponse::RouteBindAck {}
        ));
        route
    }

    pub async fn send(&mut self, route: Route, body: &[u8]) -> u64 {
        let corr = self.next_corr;
        self.next_corr += 1;
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            route.channel,
            route.epoch,
            corr,
            body.to_vec(),
        )
        .unwrap();
        write_frame(&mut self.peer, &frame).await.unwrap();
        corr
    }

    pub async fn reply(&mut self, route: Route, corr: u64) -> Frame {
        let frame = read_frame_timeout(&mut self.peer).await;
        assert_eq!(
            (frame.header.channel, frame.header.epoch, frame.header.corr),
            (route.channel, route.epoch, corr)
        );
        frame
    }

    pub async fn call(&mut self, route: Route, body: &[u8]) -> Frame {
        let corr = self.send(route, body).await;
        self.reply(route, corr).await
    }

    pub async fn read_prompt(&mut self, route: Route, replace: bool) -> u64 {
        let summary = if replace {
            "Replace the recovery key"
        } else {
            "Create a recovery key"
        };
        self.read_prompt_with_summary(route, summary).await
    }

    pub async fn read_prompt_with_summary(&mut self, route: Route, summary: &str) -> u64 {
        let frame = read_frame_timeout(&mut self.peer).await;
        assert_eq!(frame.header.ty, FrameType::Request);
        assert_eq!((frame.header.channel, frame.header.epoch), (0, 0));
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert!(
            body == json!({
                "op": "operator.confirm", "summary": summary,
                "route_channel": route.channel, "route_epoch": route.epoch,
            }),
            "unexpected operator confirmation request"
        );
        frame.header.corr
    }

    pub async fn approve(&mut self, corr: u64) {
        let body = json!({"op":"operator.confirm", "outcome":"confirmed"});
        self.answer_prompt(corr, FrameType::Response, &body).await;
    }

    pub async fn answer_prompt(&mut self, corr: u64, kind: FrameType, body: &Value) {
        write_frame(&mut self.peer, &control_frame(kind, corr, body))
            .await
            .unwrap();
    }

    pub async fn prepare(&mut self, route: Route, replace: bool, body: &[u8]) -> Prepared {
        let before = wall_ms();
        let corr = self.send(route, body).await;
        let prompt = self.read_prompt(route, replace).await;
        self.approve(prompt).await;
        let frame = self.reply(route, corr).await;
        Prepared::check(frame, before, wall_ms())
    }

    pub async fn finish(mut self) {
        let goodbye = Frame::build(
            FrameType::Goodbye,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            99,
            Vec::new(),
        )
        .unwrap();
        write_frame(&mut self.peer, &goodbye).await.unwrap();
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

fn control_frame(kind: FrameType, corr: u64, body: &Value) -> Frame {
    Frame::build(
        kind,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        encode(body),
    )
    .unwrap()
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

pub fn encode(body: &Value) -> Vec<u8> {
    serde_json::to_vec(body).unwrap()
}

pub fn request(method: &str, params: Value) -> Vec<u8> {
    encode(&json!({"method": method, "params": params}))
}

pub fn check_reply(frame: &Frame, kind: FrameType, body: &Value, case: &str) {
    assert_eq!(frame.header.ty, kind, "{case}");
    let actual: Value = serde_json::from_slice(&frame.body).unwrap();
    assert!(actual == *body, "unexpected reply body for {case}");
}

pub fn decode_words(words: &str) -> RecoveryKey {
    recovery::read_words(|line| {
        line.push_str(words);
        Ok(line.len())
    })
    .expect("prepare words must decode")
}

pub struct Prepared {
    pub words: Secret<String>,
    pub redacted_reply: Value,
}

impl Prepared {
    fn check(mut frame: Frame, before: u64, after: u64) -> Self {
        assert_eq!(frame.header.ty, FrameType::Response);
        let bytes = Secret::new(std::mem::take(&mut frame.body));
        let mut reply: Value = serde_json::from_slice(bytes.expose()).unwrap();
        let encoded = Secret::new(encode(&reply));
        assert!(
            encoded.expose() == bytes.expose(),
            "prepare JSON encoding changed"
        );
        assert_eq!(reply.as_object().unwrap().len(), 1);
        let result = &mut reply["result"];
        assert_eq!(result.as_object().unwrap().len(), 4);
        let Value::String(words) = result["words"].take() else {
            panic!("prepare must return a string for words");
        };
        let words = Secret::new(words);
        let tokens: Vec<_> = words.expose().split(' ').collect();
        assert_eq!(tokens.len(), 24);
        assert!(tokens
            .iter()
            .all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase())));
        checked_id(&result["request_id"]);
        let key_id = checked_id(&result["recovery_key_id"]);
        assert_eq!(
            recovery::recovery_key_id(&decode_words(words.expose())),
            key_id
        );
        let expires_at = result["expires_at_ms"].as_u64().unwrap();
        assert!((before + 600_000..=after + 600_000).contains(&expires_at));
        Self {
            words,
            redacted_reply: reply,
        }
    }

    pub fn confirm_request(&self) -> Vec<u8> {
        request(
            CONFIRM,
            json!({"request_id": self.redacted_reply["result"]["request_id"], "recovery_key_id": self.key_id()}),
        )
    }

    pub fn key_id(&self) -> &str {
        self.redacted_reply["result"]["recovery_key_id"]
            .as_str()
            .unwrap()
    }
}

fn checked_id(value: &Value) -> &str {
    let id = value.as_str().unwrap();
    assert!(
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    id
}
