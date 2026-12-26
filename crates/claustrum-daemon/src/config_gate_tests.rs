use super::*;
use crate::{Egress, ModuleConfig, StorageDescriptor, PROTOCOL_VERSION};
use cortexkit_store::{Isolation, StorageBackend};
use credentials_core::test_support::TestTempDir;
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use subc_protocol::{ModuleHelloAckBody, ModuleHelloBody};
use subc_transport::{read_frame, write_frame};
use tokio::{io::DuplexStream, task::JoinHandle};

use crate::tests::federation_fixture_support as transport_support;

struct Rig {
    root: TestTempDir,
    wire: DuplexStream,
    task: JoinHandle<Result<(), ModuleError>>,
    writer: JoinHandle<Result<(), ModuleError>>,
    db: rusqlite::Connection,
    path: std::path::PathBuf,
    key: credentials_core::key::MasterKey,
}

impl Rig {
    async fn new(gated: bool, persisted: Option<bool>, disk: &str) -> Self {
        Self::new_with_hub(gated, persisted, disk, |_| std::future::ready(None)).await
    }

    async fn new_with_hub<H>(
        gated: bool,
        persisted: Option<bool>,
        disk: &str,
        hub: impl FnOnce(Arc<crate::hub_nats::HubHealth>) -> H + Send + 'static,
    ) -> Self
    where
        H: std::future::Future<Output = Option<Arc<dyn crate::federation::hub::Hub>>>
            + Send
            + 'static,
    {
        Self::new_seeded(gated, persisted, None, disk, hub).await
    }

    async fn new_seeded<H>(
        gated: bool,
        persisted: Option<bool>,
        safety: Option<SafetySettings>,
        disk: &str,
        hub: impl FnOnce(Arc<crate::hub_nats::HubHealth>) -> H + Send + 'static,
    ) -> Self
    where
        H: std::future::Future<Output = Option<Arc<dyn crate::federation::hub::Hub>>>
            + Send
            + 'static,
    {
        Self::new_on(gated, persisted, safety, disk, hub, true, None).await
    }

    /// `channel` selects the registration channel or the legacy endpoint with a nonce.
    /// `consumer` is the daemon endpoint for the vault's own calls; it also gives this
    /// computer a machine id, which turns the fleet carrier on.
    async fn new_on<H>(
        gated: bool,
        persisted: Option<bool>,
        safety: Option<SafetySettings>,
        disk: &str,
        hub: impl FnOnce(Arc<crate::hub_nats::HubHealth>) -> H + Send + 'static,
        channel: bool,
        consumer: Option<&subc_transport::ConnectionInfo>,
    ) -> Self
    where
        H: std::future::Future<Output = Option<Arc<dyn crate::federation::hub::Hub>>>
            + Send
            + 'static,
    {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = TestTempDir::new(format!(
            "config-gate-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let data_dir = root.join("vault");
        let key =
            credentials_core::resolver::bootstrap(&credentials_core::resolver::ResolverConfig {
                data_dir: data_dir.clone(),
                source: credentials_core::resolver::KeySource::OperatorPath {
                    path: root.join("master.key"),
                },
            })
            .unwrap();
        let descriptor = StorageDescriptor {
            module_id: credentials_core::MODULE_ID.into(),
            storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: data_dir.join("store.db").to_string_lossy().into_owned(),
            },
        };
        drop(credentials_core::test_support::open_ready_sqlite(&descriptor).unwrap());
        let ack: ModuleHelloAckBody = serde_json::from_value(json!({
            "negotiated_ver": PROTOCOL_VERSION, "subc_ops": ["operator.confirm"],
            "subc_capabilities": if gated { vec![CONFIG_GATE_CAPABILITY] } else { vec![] },
            "storage": descriptor,
            "machine_id": consumer.map(|_| "0000000000000000000000000000000a"),
        }))
        .unwrap();
        let path = root.join("claustrum.jsonc");
        // With the gate, building the store must not apply even the missing-file default.
        let (surface, admin, poll, _) = crate::build_surface(&ack, path.clone()).await.unwrap();
        if let Some(value) = persisted {
            surface
                .store()
                .set_login_sharing_audited(value, "test:seed")
                .unwrap();
        }
        if let Some(safety) = safety {
            let lowerings = surface.store().record_safety_raises(safety).unwrap();
            surface.store().record_safety_lowerings(lowerings).unwrap();
        }
        drop((surface, admin, poll));
        std::fs::write(&path, disk).unwrap();
        let db = rusqlite::Connection::open(data_dir.join("store.db")).unwrap();
        let (module, wire) = tokio::io::duplex(65536);
        let (reader, write) = tokio::io::split(module);
        let (control, control_rx) = mpsc::channel(crate::CONTROL_EGRESS_BUFFER);
        let (route, route_rx) = mpsc::channel(crate::EGRESS_BUFFER);
        let writer = tokio::spawn(crate::drain_writer(write, control_rx, route_rx));
        let connection_file_path = root.join("no-outbound-daemon");
        if let Some(consumer) = consumer {
            subc_transport::connection_file::write_atomic(&connection_file_path, consumer).unwrap();
        }
        let config = ModuleConfig {
            connection_file_path,
            module_id: credentials_core::MODULE_ID.into(),
            registration: if channel {
                crate::Registration::Channel(Default::default())
            } else {
                crate::Registration::Legacy
            },
            launch_nonce: (!channel).then(|| "test-nonce".into()),
            launch_nonce_source: None,
            account_finish: None,
        };
        let config_path = path.clone();
        let task = tokio::spawn(async move {
            crate::module_loop_with_config_path(
                reader,
                Egress { control, route },
                &config,
                config_path,
                |_| Ok(()),
                hub,
                |_, _| None,
            )
            .await
        });
        let mut rig = Self {
            root,
            wire,
            task,
            writer,
            db,
            path,
            key,
        };
        let hello = rig.recv().await;
        assert_eq!(hello.header.ty, FrameType::Hello);
        let hello: ModuleHelloBody = serde_json::from_slice(&hello.body).unwrap();
        assert_eq!(hello.manifest.registration_channel, Some(true));
        assert_eq!(hello.launch_nonce.is_none(), channel);
        assert_eq!(
            hello.control_ops.unwrap(),
            vec!["health.check", "config.review"]
        );
        rig.send(FrameType::HelloAck, 1, serde_json::to_value(ack).unwrap())
            .await;
        rig
    }

    async fn recv(&mut self) -> Frame {
        transport_support::wait_for_signal(read_frame(&mut self.wire))
            .await
            .unwrap()
            .unwrap()
    }
    async fn send(&mut self, ty: FrameType, corr: u64, value: Value) {
        let body = if matches!(ty, FrameType::Ping | FrameType::Goodbye) {
            vec![]
        } else {
            serde_json::to_vec(&value).unwrap()
        };
        write_frame(
            &mut self.wire,
            &Frame::build(ty, crate::control_flags(), 0, 0, corr, body).unwrap(),
        )
        .await
        .unwrap();
    }
    async fn request(&mut self, op: &str) -> Frame {
        let frame = self.recv().await;
        assert_eq!(frame.header.ty, FrameType::Request);
        assert_eq!(body(&frame)["op"], op);
        frame
    }
    async fn ok(&mut self, frame: Frame, value: impl serde::Serialize) {
        self.send(
            FrameType::Response,
            frame.header.corr,
            serde_json::to_value(value).unwrap(),
        )
        .await;
    }
    async fn refuse(&mut self, frame: Frame, code: &str) {
        self.send(
            FrameType::Error,
            frame.header.corr,
            serde_json::to_value(subc_protocol::ErrorBody::new(code, "test refusal")).unwrap(),
        )
        .await;
    }
    async fn declared(&mut self) {
        let declaration = self.request(CONFIG_DECLARE_OP).await;
        let declaration: ConfigDeclareRequest = serde_json::from_slice(&declaration.body).unwrap();
        assert_eq!(declaration.schema, settings::schema());
        assert!(std::path::Path::new(&declaration.user_file).is_absolute());
        assert_eq!(declaration.user_file, self.path.to_str().unwrap());
        assert!(declaration.project_dirs.is_empty());
        // The first module-originated call follows HELLO's correlation id.
        self.send(
            FrameType::Response,
            2,
            serde_json::to_value(ConfigDeclareReply::new()).unwrap(),
        )
        .await;
    }
    async fn get(&mut self, active: Option<ConfigView>, pending: Option<ConfigView>) {
        let get = self.request(CONFIG_GET_OP).await;
        assert_eq!(
            body(&get),
            serde_json::to_value(ConfigGetRequest::new()).unwrap()
        );
        self.ok(get, ConfigGetReply::new(active, pending)).await;
    }
    async fn hint(&mut self, generation: u64) {
        self.send(
            FrameType::Push,
            0,
            serde_json::to_value(ConfigChanged::new(
                generation,
                vec!["/login_sharing".into()],
            ))
            .unwrap(),
        )
        .await;
    }
    fn value(&self) -> Option<bool> {
        self.db
            .query_row(
                "SELECT value FROM settings WHERE name='federation.login_sharing'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .unwrap()
            .map(|s| s == "true")
    }
    fn safety(&self) -> SafetySettings {
        SafetySettings::read(&self.db).unwrap()
    }
    async fn pending(&mut self, generation: u64, bytes: &[u8]) -> Frame {
        self.get(
            None,
            Some(view(
                &self.path,
                generation,
                ConfigStatus::Pending,
                Some(bytes),
            )),
        )
        .await;
        self.request(CONFIG_APPLIED_OP).await
    }
    async fn applied(&self, wanted: bool) {
        transport_support::wait_until(|| self.value() == Some(wanted)).await;
    }
    async fn ping(&mut self) {
        self.send(FrameType::Ping, 900, Value::Null).await;
        let pong = self.recv().await;
        // Any unexpected applied or declare frame fails this barrier too.
        assert_eq!((pong.header.ty, pong.header.corr), (FrameType::Pong, 900));
    }

    async fn assert_widening_grant_still_asks(&mut self) {
        use credentials_core::admin_auth::{AdminMacKey, TranscriptParts};
        use subc_protocol::session::ModuleControlRequest;
        let channel = 51;
        let epoch = 1;
        let bind = ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch,
            target: subc_protocol::RouteTarget::ManagementSurface {
                module_id: credentials_core::MODULE_ID.into(),
            },
            identity: subc_protocol::BindIdentity::new("terminal", "test"),
            principal: Some(subc_protocol::Principal::Direct),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        };
        self.send(FrameType::Request, 51, serde_json::to_value(bind).unwrap())
            .await;
        assert_eq!(self.recv().await.header.ty, FrameType::Response);
        let route = |corr, body: Value| {
            Frame::build(
                FrameType::Request,
                subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
                channel,
                epoch,
                corr,
                serde_json::to_vec(&body).unwrap(),
            )
            .unwrap()
        };
        write_frame(
            &mut self.wire,
            &route(52, json!({"method":"admin.challenge","params":{}})),
        )
        .await
        .unwrap();
        let challenge = self.recv().await;
        assert_eq!(challenge.header.ty, FrameType::Response);
        let challenge = body(&challenge);
        let decode = |key: &str| {
            let hex = challenge["result"][key].as_str().unwrap();
            std::array::from_fn::<_, 32, _>(|i| {
                u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()
            })
        };
        let op = credentials_core::AdminOpBody::GrantCreateV2 {
            v: credentials_core::ADMIN_OP_SCHEMA_V2,
            principal_kind: "reserved".into(),
            principal_id: "model-runner".into(),
            selector_kind: credentials_core::SelectorKind::Category,
            selector: "llm-provider".into(),
            operation: credentials_core::store::GrantOperation::Read,
        };
        let op_body = serde_json::to_string(&op).unwrap();
        let tag = AdminMacKey::derive(&self.key).sign(&TranscriptParts {
            vault_id: &decode("vault_id_hex"),
            key_id: self.key.key_id(),
            nonce: &decode("nonce_hex"),
            op_body: op_body.as_bytes(),
        });
        let tag = tag.iter().map(|b| format!("{b:02x}")).collect::<String>();
        write_frame(
            &mut self.wire,
            &route(
                53,
                json!({"method":"admin.op","params":{"op_body":op_body,"tag_hex":tag}}),
            ),
        )
        .await
        .unwrap();
        let confirm = self.request("operator.confirm").await;
        let params = body(&confirm);
        assert!(params["summary"].as_str().unwrap().contains("llm-provider"));
        assert!(params.get("kind").is_none());
        self.ok(
            confirm,
            json!({"op":"operator.confirm","outcome":"confirmed"}),
        )
        .await;
        let reply = self.recv().await;
        assert_eq!(
            (reply.header.ty, reply.header.corr),
            (FrameType::Response, 53)
        );
        assert_eq!(body(&reply)["result"]["grant_created"], true);
    }
    async fn finish(mut self) {
        self.send(FrameType::Goodbye, 0, Value::Null).await;
        self.task.await.unwrap().unwrap();
        self.writer.await.unwrap().unwrap();
        drop(self.root);
    }
}

#[tokio::test(start_paused = true)]
async fn daemon_serves_when_hub_is_unavailable_and_retries_in_the_background() {
    use cortexkit_bus_client::{Error, HubUnavailableReason};
    let (attempts, mut observed) = mpsc::unbounded_channel();
    let mut first = true;
    let hub = move |health| {
        crate::hub_nats::connect_with_retry(health, move || {
            let first = std::mem::take(&mut first);
            let attempts = attempts.clone();
            async move {
                attempts.send(()).unwrap();
                if first {
                    Err(Error::HubUnavailable(HubUnavailableReason::Unreachable))
                } else {
                    std::future::pending().await
                }
            }
        })
    };
    let mut rig = Rig::new_with_hub(false, None, "{}", hub).await;
    transport_support::wait_for_signal(observed.recv())
        .await
        .unwrap();
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    transport_support::wait_for_signal(observed.recv())
        .await
        .unwrap();
    rig.ping().await;
    rig.finish().await;
    assert!(transport_support::wait_for_signal(observed.recv())
        .await
        .is_none());
}

#[tokio::test(start_paused = true)]
async fn daemon_serves_when_hub_is_not_granted_and_does_not_retry() {
    use cortexkit_bus_client::Error;
    let (attempts, mut observed) = mpsc::unbounded_channel();
    let hub = move |health| {
        crate::hub_nats::connect_with_retry(health, move || {
            attempts.send(()).unwrap();
            std::future::ready(Err(Error::HubNotGranted))
        })
    };
    let mut rig = Rig::new_with_hub(false, None, "{}", hub).await;
    transport_support::wait_for_signal(observed.recv())
        .await
        .unwrap();
    rig.ping().await;
    // The connector must be dropped after the refusal, with the module still up.
    assert!(transport_support::wait_for_signal(observed.recv())
        .await
        .is_none());
    rig.finish().await;
}

/// The daemon's endpoint for the vault's own calls. It completes the handshake but sends
/// no reply until `answering` turns true. Then it serves Callosum's two key book reads
/// and refuses everything else.
async fn serve_consumer(
    listener: tokio::net::TcpListener,
    conn: subc_transport::ConnectionInfo,
    mut answering: tokio::sync::watch::Receiver<bool>,
    devices: Value,
) {
    let mut stream = listener.accept().await.unwrap().0;
    subc_transport::authenticate_server(
        &mut stream,
        &conn.key,
        &conn.daemon_id,
        "test",
        std::time::Duration::from_secs(2),
    )
    .await
    .unwrap();
    answering.wait_for(|answering| *answering).await.unwrap();
    let mut routes = 0;
    while let Ok(Some(frame)) = read_frame(&mut stream).await {
        if frame.header.ty != FrameType::Request {
            continue;
        }
        let request = body(&frame);
        let answer = if frame.header.channel == 0 {
            match request["op"].as_str() {
                Some("claim.present") => {
                    Some(serde_json::to_value(subc_control::ClaimPresentReply::new()).unwrap())
                }
                Some("route.open") => {
                    routes += 1;
                    Some(json!({"route_channel": routes, "route_epoch": 1}))
                }
                _ => None,
            }
        } else {
            match request["method"].as_str() {
                Some("callosum.paired_devices_read") => Some(json!({ "result": devices })),
                Some("callosum.peer_keys_read") => Some(json!({"result": {"peers": []}})),
                _ => None,
            }
        };
        let (ty, answer) = match answer {
            Some(answer) => (FrameType::Response, answer),
            None => (
                FrameType::Error,
                json!({"code": "test_refusal", "message": "test refusal"}),
            ),
        };
        let reply = Frame::build(
            ty,
            frame.header.flags,
            frame.header.channel,
            frame.header.epoch,
            frame.header.corr,
            serde_json::to_vec(&answer).unwrap(),
        )
        .unwrap();
        if write_frame(&mut stream, &reply).await.is_err() {
            break;
        }
    }
}

/// The clock is stopped, so no deadline can end a wait: a start that waited for the claim
/// or for the key book would never answer the requests below.
#[tokio::test(start_paused = true)]
async fn requests_are_answered_before_the_daemon_replies_to_the_vaults_own_calls() {
    use p256::ecdsa::SigningKey;
    for channel in [true, false] {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let conn = subc_transport::ConnectionInfo {
            schema: subc_transport::connection_file::SCHEMA_VERSION,
            wire_version: None,
            endpoints: vec![subc_transport::Endpoint {
                host: std::net::Ipv4Addr::LOCALHOST.to_string(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: vec![7; 32],
            daemon_id: [11; 16],
            pid: std::process::id(),
            daemon_ver: "test".into(),
        };
        let key = SigningKey::from_bytes((&[5; 32]).into())
            .unwrap()
            .verifying_key()
            .to_encoded_point(false);
        let fingerprint: String = ring::digest::digest(&ring::digest::SHA256, key.as_bytes())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let devices = json!({"devices": [{
            "fingerprint": "1".repeat(32), "pairing_id": "pairing", "class": "phone",
            "approval_key_source": "self", "approval_key_fingerprint": fingerprint,
            "approval_public_key_b64url": base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD, key.as_bytes()),
            "approval_key_form": "p256_sec1", "fleet_records": true, "fleet_since_ms": 1,
        }]});
        let (answer, answering) = tokio::sync::watch::channel(false);
        let _consumer = crate::AbortOnDrop(tokio::spawn(serve_consumer(
            listener,
            conn.clone(),
            answering,
            devices,
        )));
        let mut rig = Rig::new_on(
            false,
            None,
            None,
            "{}",
            |_| std::future::ready(None),
            channel,
            Some(&conn),
        )
        .await;
        let mint = if channel {
            Some(rig.request("claim.mint").await)
        } else {
            None
        };

        rig.send(FrameType::Request, 700, json!({"op": "health.check"}))
            .await;
        let health = rig.recv().await;
        assert_eq!(
            (health.header.ty, health.header.corr),
            (FrameType::Response, 700)
        );
        let bind = subc_protocol::session::ModuleControlRequest::RouteBind {
            route_channel: 51,
            epoch: 1,
            target: crate::federation::management_surface(credentials_core::MODULE_ID),
            identity: subc_protocol::BindIdentity::new("terminal", "test"),
            principal: Some(subc_protocol::Principal::Direct),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        };
        rig.send(FrameType::Request, 701, serde_json::to_value(bind).unwrap())
            .await;
        assert_eq!(rig.recv().await.header.ty, FrameType::Response);
        let status = Frame::build(
            FrameType::Request,
            subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
            51,
            1,
            702,
            serde_json::to_vec(&json!({"method": "credential.status", "params": {}})).unwrap(),
        )
        .unwrap();
        write_frame(&mut rig.wire, &status).await.unwrap();
        let status = rig.recv().await;
        assert_eq!(
            (status.header.ty, status.header.channel, status.header.corr),
            (FrameType::Response, 51, 702)
        );

        // Only now does the daemon answer. The vault holds no fleet record, and only the
        // carrier's own key book read stores the approval key a paired phone counts with.
        let counted = |db: &rusqlite::Connection| -> i64 {
            db.query_row(
                "SELECT count(*) FROM fleet_counted_device_keys WHERE state = 'counting'",
                [],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert_eq!(counted(&rig.db), 0);
        answer.send_replace(true);
        if let Some(mint) = mint {
            let claim = subc_control::Claim::new("test-claim".to_string());
            rig.ok(mint, subc_control::ClaimMintReply::new(claim, 123))
                .await;
        }
        transport_support::wait_until(|| counted(&rig.db) == 1).await;
        rig.finish().await;
    }
}

fn body(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}
fn view(
    path: &std::path::Path,
    generation: u64,
    status: ConfigStatus,
    bytes: Option<&[u8]>,
) -> ConfigView {
    let mut view = ConfigView::new(
        generation,
        json!({"login_sharing":false}),
        Default::default(),
        vec![ConfigLayerSnapshot::file(
            credentials_core::MODULE_ID,
            ConfigLayer::User,
            path.to_string_lossy(),
            bytes.map(<[u8]>::to_vec),
        )],
        status,
    );
    view.attempt = (generation != 0).then_some(generation + 100);
    view
}

fn fleet_snapshot(bytes: &[u8]) -> ConfigLayerSnapshot {
    let mut snapshot = ConfigLayerSnapshot::file(
        credentials_core::MODULE_ID,
        ConfigLayer::Fleet,
        "",
        Some(bytes.to_vec()),
    );
    snapshot.path = None;
    snapshot
}

const MEDIA_SCHEMA: &str = concat!(
    r#"{"default":"automatic","description":"Choose whether a new provider key joins the voice-and-media "#,
    r#"group at once or asks first; keys you already have keep their groups. If you set this for all "#,
    r#"your computers, this computer's own value counts only when it is stricter.","enum":["automatic","ask"],"#,
    r#""title":"Voice and media keys","type":"string","x-ck-apply":"live","x-ck-bound":"raise_only","#,
    r#""x-ck-fleet":true,"x-ck-layers":["user"],"x-ck-ordering":["automatic","ask"],"x-ck-safety":{"#,
    r#""balanced":{"line":"New provider keys can pay for voice and media","value":"automatic"},"#,
    r#""careful":{"line":"New provider keys can pay for voice and media","value":"automatic"},"#,
    r#""locked":{"line":"Each new provider key asks before it pays for voice and media","value":"ask"},"#,
    r#""open":{"line":"New provider keys can pay for voice and media","value":"automatic"}}}"#,
);
const SECRETS_SYNC_SCHEMA: &str = concat!(
    r#"{"default":true,"description":"Turn off to stop sending and receiving updates to saved keys and "#,
    r#"secrets without turning off login sharing.","title":"Sync saved keys and secrets between your computers","#,
    r#""type":"boolean","x-ck-apply":"live","x-ck-bound":"lower_only","x-ck-fleet":true,"#,
    r#""x-ck-layers":["user"],"x-ck-ordering":[false,true]}"#,
);
const TERMINAL_SCHEMA: &str = concat!(
    r#"{"default":"allowed","description":"Choose whether ck auth changes that give something new access "#,
    r#"apply at once or wait until you verify it's you. If you set this for all your computers, this "#,
    r#"computer's own value counts only when it is stricter.","enum":["allowed","approve"],"#,
    r#""title":"Approval for ck auth changes that widen access","type":"string","x-ck-apply":"live","#,
    r#""x-ck-bound":"raise_only","x-ck-fleet":true,"x-ck-layers":["user"],"x-ck-ordering":["allowed","approve"],"x-ck-safety":{"#,
    r#""balanced":{"line":"Access changes from ck auth apply at once","value":"allowed"},"#,
    r#""careful":{"line":"Access changes from ck auth wait until you verify it's you","value":"approve"},"#,
    r#""locked":{"line":"Access changes from ck auth are refused; only the Alfonso app can make them","value":"approve"},"#,
    r#""open":{"line":"Access changes from ck auth apply at once","value":"allowed"}}}"#,
);

#[test]
fn gate_safety_schema_members_are_byte_pinned() {
    let schema = settings::schema();
    for (name, literal) in [
        ("media_keys_for_new_keys", MEDIA_SCHEMA),
        ("terminal_widening", TERMINAL_SCHEMA),
    ] {
        assert_eq!(
            serde_json::to_string(&schema["properties"][name]).unwrap(),
            literal
        );
    }
}

#[test]
fn gate_schema_marks_sync_and_safety_settings_as_fleet_wide_but_not_login_sharing() {
    let schema = settings::schema();
    let properties = &schema["properties"];
    for member in [
        "media_keys_for_new_keys",
        "secrets_sync",
        "terminal_widening",
    ] {
        assert_eq!(properties[member]["x-ck-fleet"], true, "{member}");
        assert!(
            properties[member]["x-ck-layers"]
                .as_array()
                .is_some_and(|layers| layers.iter().any(|layer| layer == "user")),
            "{member} must allow the user layer"
        );
    }
    assert!(properties["login_sharing"].get("x-ck-fleet").is_none());
    assert_eq!(
        serde_json::to_string(&properties["secrets_sync"]).unwrap(),
        SECRETS_SYNC_SCHEMA
    );
    subc_config::Schema::new(schema).expect("the daemon must admit the fleet settings schema");
}

/// Without a direction, an approval card can't say that a change loosens a protection.
#[test]
fn gate_every_setting_has_a_direction() {
    for (name, setting) in settings::schema()["properties"].as_object().unwrap() {
        assert!(setting["x-ck-bound"].is_string(), "{name}");
        assert!(setting["x-ck-ordering"].is_array(), "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn gate_declares_the_vault_settings_schema_before_get() {
    let mut rig = Rig::new(true, None, "{}").await;
    let frame = rig.request(CONFIG_DECLARE_OP).await;
    assert_eq!((frame.header.channel, frame.header.corr), (0, 2));
    let user_file = serde_json::to_string(&rig.path).unwrap();
    let expected = format!(
        concat!(
            r#"{{"op":"config.declare","schema":{{"#,
            r#""$schema":"https://json-schema.org/draft/2020-12/schema","#,
            r#""properties":{{"login_sharing":{{"default":true,"description":"#,
            "\"Turn off to stop sharing this computer's logins and remove the logins it ",
            "received from your other computers. This also stops the sync of saved keys and ",
            "secrets.\",",
            r#""title":"Share logins with paired computers","#,
            r#""type":"boolean","x-ck-apply":"live","x-ck-bound":"lower_only","x-ck-layers":["user"],"#,
            r#""x-ck-level":"simple","x-ck-ordering":[false,true],"#,
            r#""x-ck-requires":["connected-devices/v1"]}},"media_keys_for_new_keys":{},"secrets_sync":{},"terminal_widening":{}}},"#,
            r#""title":"Credential Vault","#,
            r#""type":"object","unevaluatedProperties":false}},"user_file":{},"project_dirs":[]}}"#,
        ),
        MEDIA_SCHEMA, SECRETS_SYNC_SCHEMA, TERMINAL_SCHEMA, user_file,
    );
    assert_eq!(std::str::from_utf8(&frame.body).unwrap(), expected);
    let request: ConfigDeclareRequest = serde_json::from_slice(&frame.body).unwrap();
    subc_config::Schema::new(request.schema).expect("the daemon must admit the declared schema");

    rig.ok(frame, ConfigDeclareReply::new()).await;
    let get = rig.request(CONFIG_GET_OP).await;
    rig.refuse(get, "config_gated").await;
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_present_uses_only_view_bytes_and_changed_gets_without_redeclare() {
    let mut rig = Rig::new(true, None, r#"{"login_sharing":true}"#).await;
    assert_eq!(
        rig.value(),
        None,
        "gate startup must not read the local file"
    );
    rig.declared().await;
    let mut delivered = view(
        &rig.path,
        0,
        ConfigStatus::Unstamped,
        Some(br#"{"login_sharing":false}"#),
    );
    delivered.layers.insert(
        0,
        fleet_snapshot(br#"{"media_keys_for_new_keys":"ask","terminal_widening":"approve"}"#),
    );
    rig.get(Some(delivered), None).await;
    rig.applied(false).await;
    rig.ping().await;
    std::fs::write(&rig.path, r#"{"login_sharing":true,"media_keys_for_new_keys":"automatic","terminal_widening":"allowed"}"#).unwrap();
    tokio::time::advance(std::time::Duration::from_secs(4)).await;
    rig.ping().await;
    assert_eq!(rig.value(), Some(false), "no legacy poll under the gate");
    assert_eq!(rig.safety(), SafetySettings::STRICT);
    rig.hint(0).await;
    // Missing bytes mean absent file; the contradictory effective field is not a byte source.
    rig.get(
        Some(view(&rig.path, 0, ConfigStatus::Unstamped, None)),
        None,
    )
    .await;
    rig.applied(true).await;
    rig.ping().await;
    rig.hint(1).await;
    let get = rig.request(CONFIG_GET_OP).await;
    rig.refuse(get, "config_gated").await;
    rig.ping().await;
    assert_eq!(
        rig.value(),
        Some(true),
        "a refusal also retains an in-run apply"
    );
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_applies_a_fleet_only_view() {
    let mut rig = Rig::new(true, Some(false), r#"{"terminal_widening":"allowed"}"#).await;
    rig.declared().await;
    let mut pending = view(&rig.path, 1, ConfigStatus::Pending, None);
    pending.layers = vec![fleet_snapshot(
        br#"{"media_keys_for_new_keys":"ask","terminal_widening":"approve"}"#,
    )];
    rig.get(None, Some(pending)).await;
    let report = rig.request(CONFIG_APPLIED_OP).await;
    assert_eq!(body(&report)["result"], "ack");
    assert_eq!(rig.safety(), SafetySettings::STRICT);
    assert_eq!(
        rig.value(),
        Some(true),
        "login sharing uses its local default"
    );
    rig.ok(report, ConfigAppliedReply::new()).await;
    rig.ping().await;
    rig.finish().await;
}

/// The settings library lets this computer's own value win. For the safety settings that would
/// let the most relaxed computer decide for all, so the stricter value counts.
#[tokio::test(start_paused = true)]
async fn gate_applies_the_stricter_of_the_fleet_and_user_safety_settings() {
    const RELAXED: &[u8] =
        br#"{"media_keys_for_new_keys":"automatic","terminal_widening":"allowed"}"#;
    const STRICT: &[u8] = br#"{"media_keys_for_new_keys":"ask","terminal_widening":"approve"}"#;
    let mut rig = Rig::new(true, None, "{}").await;
    rig.declared().await;
    for (generation, fleet, user, expected) in [
        (1, STRICT, RELAXED, SafetySettings::STRICT),
        (2, RELAXED, RELAXED, SafetySettings::default()),
        (3, RELAXED, STRICT, SafetySettings::STRICT),
    ] {
        let mut pending = view(&rig.path, generation, ConfigStatus::Pending, Some(user));
        pending.layers.insert(0, fleet_snapshot(fleet));
        if generation > 1 {
            rig.hint(generation).await;
        }
        rig.get(None, Some(pending)).await;
        let report = rig.request(CONFIG_APPLIED_OP).await;
        assert_eq!(body(&report)["result"], "ack", "{}", body(&report));
        assert_eq!(rig.safety(), expected, "{generation}");
        rig.ok(report, ConfigAppliedReply::new()).await;
    }
    rig.ping().await;
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_applies_secrets_sync_from_fleet_and_user_layers() {
    use subc_protocol::session::{ModuleControlRequest, ModuleControlResponse};

    let mut rig = Rig::new(
        true,
        None,
        r#"{"login_sharing":false,"secrets_sync":false}"#,
    )
    .await;
    assert!(EncryptedStore::secrets_sync_read_only(&rig.db).unwrap());
    rig.declared().await;
    for (generation, fleet, user, expected) in [
        (1, Some(false), None, false),
        (2, Some(false), Some(true), true),
        (3, Some(true), Some(false), false),
        (4, None, None, true),
    ] {
        let user = user.map(|value| serde_json::to_vec(&json!({"secrets_sync":value})).unwrap());
        let mut pending = view(
            &rig.path,
            generation,
            ConfigStatus::Pending,
            user.as_deref(),
        );
        pending.effective["secrets_sync"] = json!(!expected);
        if let Some(value) = fleet {
            pending.layers.insert(
                0,
                fleet_snapshot(&serde_json::to_vec(&json!({"secrets_sync":value})).unwrap()),
            );
        }
        if generation > 1 {
            rig.hint(generation).await;
        }
        rig.get(None, Some(pending)).await;
        let report = rig.request(CONFIG_APPLIED_OP).await;
        assert_eq!(body(&report)["result"], "ack", "{}", body(&report));
        assert_eq!(
            EncryptedStore::secrets_sync_read_only(&rig.db).unwrap(),
            expected
        );
        assert_eq!(rig.value(), Some(true));
        rig.ok(report, ConfigAppliedReply::new()).await;

        // The report shows the setting after the next refresh of the health snapshot.
        tokio::time::advance(crate::HEALTH_REFRESH_INTERVAL).await;
        let status = transport_support::wait_for_signal(async {
            loop {
                rig.send(
                    FrameType::Request,
                    902,
                    serde_json::to_value(ModuleControlRequest::HealthCheck {}).unwrap(),
                )
                .await;
                let frame = rig.recv().await;
                assert_eq!(
                    (frame.header.ty, frame.header.corr),
                    (FrameType::Response, 902)
                );
                let ModuleControlResponse::HealthCheck { status, detail, .. } =
                    serde_json::from_slice(&frame.body).unwrap()
                else {
                    panic!("expected a health report");
                };
                let off = detail
                    .as_deref()
                    .unwrap_or_default()
                    .split("; ")
                    .filter(|line| *line == "saved keys and secrets sync is off")
                    .count();
                if off == usize::from(!expected) {
                    break status;
                }
            }
        })
        .await;
        assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    }
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_lowers_fleet_settings_only_after_local_apply_succeeds() {
    let mut rig = Rig::new_seeded(
        true,
        Some(false),
        Some(SafetySettings::STRICT),
        "{}",
        |_| std::future::ready(None),
    )
    .await;
    rig.declared().await;
    // At the local apply step, both values must still be strict.
    rig.db
        .execute_batch(
            "CREATE TRIGGER forbid_early_lowering BEFORE INSERT ON settings
             WHEN NEW.name = 'federation.login_sharing' AND (
                 (SELECT value FROM settings WHERE name = 'media_keys_for_new_keys') IS NOT 'ask'
                 OR (SELECT value FROM settings WHERE name = 'terminal_widening') IS NOT 'approve'
             )
             BEGIN SELECT RAISE(FAIL, 'test early lowering'); END;",
        )
        .unwrap();
    let mut pending = view(&rig.path, 1, ConfigStatus::Pending, None);
    pending.layers = vec![fleet_snapshot(
        br#"{"media_keys_for_new_keys":"automatic","terminal_widening":"allowed"}"#,
    )];
    assert_eq!(rig.safety(), SafetySettings::STRICT);
    rig.get(None, Some(pending)).await;
    let report = rig.request(CONFIG_APPLIED_OP).await;
    assert_eq!(body(&report)["result"], "ack", "{}", body(&report));
    assert_eq!(rig.value(), Some(true));
    assert_eq!(rig.safety(), SafetySettings::default());
    rig.ok(report, ConfigAppliedReply::new()).await;
    rig.ping().await;
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_secrets_sync_write_failure_rolls_back_safety_lowerings() {
    let mut rig = Rig::new_seeded(
        true,
        Some(false),
        Some(SafetySettings::STRICT),
        "{}",
        |_| std::future::ready(None),
    )
    .await;
    rig.declared().await;
    rig.db
        .execute_batch(
            "CREATE TRIGGER refuse_secrets_sync BEFORE INSERT ON settings
             WHEN NEW.name = 'secrets_sync'
             BEGIN SELECT RAISE(FAIL, 'test sync setting failure'); END;",
        )
        .unwrap();
    let report = rig.pending(1, br#"{"secrets_sync":false}"#).await;
    assert_eq!(body(&report)["result"], "nack");
    assert_eq!(
        body(&report)["reasons"],
        json!(["config store write failed"])
    );
    assert_eq!(rig.safety(), SafetySettings::STRICT);
    assert!(EncryptedStore::secrets_sync_read_only(&rig.db).unwrap());
    rig.ok(report, ConfigAppliedReply::new()).await;
    rig.assert_widening_grant_still_asks().await;
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_refuses_forbidden_or_invalid_fleet_members() {
    let mut rig = Rig::new(true, Some(false), "{}").await;
    rig.declared().await;
    for (generation, (bytes, path)) in [
        (br#"{"login_sharing":true}"#.as_slice(), "/login_sharing"),
        (
            br#"{"terminal_widening":"invalid"}"#.as_slice(),
            "/terminal_widening",
        ),
        (br#"{"unknown/key":true}"#.as_slice(), "/unknown~1key"),
    ]
    .into_iter()
    .enumerate()
    {
        let generation = generation as u64 + 1;
        let mut pending = view(
            &rig.path,
            generation,
            ConfigStatus::Pending,
            Some(br#"{"terminal_widening":"approve"}"#),
        );
        pending.layers.insert(0, fleet_snapshot(bytes));
        if generation > 1 {
            rig.hint(generation).await;
        }
        rig.get(None, Some(pending)).await;
        let report = rig.request(CONFIG_APPLIED_OP).await;
        assert_eq!(body(&report)["result"], "nack", "{path}");
        assert_eq!(
            body(&report)["reasons"],
            json!([format!("invalid value at {path}")])
        );
        assert_eq!(rig.safety(), SafetySettings::default());
        assert_eq!(rig.value(), Some(false));
        rig.ok(report, ConfigAppliedReply::new()).await;
        rig.ping().await;
    }
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_invalid_member_nacks_before_any_setting_applies() {
    let mut rig = Rig::new(true, Some(false), "{}").await;
    rig.declared().await;
    let report = rig.pending(1, br#"{"login_sharing":true,"media_keys_for_new_keys":"ask","terminal_widening":"invalid"}"#).await;
    assert_eq!(body(&report)["result"], "nack");
    assert_eq!(
        body(&report)["reasons"],
        json!(["invalid value at /terminal_widening"])
    );
    assert_eq!(rig.value(), Some(false));
    assert_eq!(rig.safety(), SafetySettings::default());
    rig.ok(report, ConfigAppliedReply::new()).await;
    rig.ping().await;
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_raise_write_failure_rolls_back_both_settings_before_sharing() {
    let mut rig = Rig::new(true, Some(false), "{}").await;
    rig.declared().await;
    rig.db
        .execute_batch(
            "CREATE TRIGGER refuse_terminal BEFORE INSERT ON settings
         WHEN NEW.name = 'terminal_widening'
         BEGIN SELECT RAISE(FAIL, 'test write failure'); END;",
        )
        .unwrap();
    let report = rig.pending(1, br#"{"login_sharing":true,"media_keys_for_new_keys":"ask","terminal_widening":"approve"}"#).await;
    assert_eq!(body(&report)["result"], "nack");
    assert_eq!(
        body(&report)["reasons"],
        json!(["config store write failed"])
    );
    assert_eq!(rig.value(), Some(false));
    assert_eq!(rig.safety(), SafetySettings::default());
    rig.ok(report, ConfigAppliedReply::new()).await;
    rig.ping().await;
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_sharing_apply_failure_keeps_committed_raise_and_never_lowers() {
    use settings::{MediaKeysForNewKeys, TerminalWidening};
    let mut rig = Rig::new_seeded(
        true,
        Some(false),
        Some(SafetySettings {
            media_keys_for_new_keys: MediaKeysForNewKeys::Automatic,
            terminal_widening: TerminalWidening::Approve,
        }),
        "{}",
        |_| std::future::ready(None),
    )
    .await;
    rig.declared().await;
    rig.db
        .execute_batch(
            "CREATE TRIGGER refuse_sharing BEFORE INSERT ON settings
         WHEN NEW.name = 'federation.login_sharing'
         BEGIN SELECT RAISE(FAIL, 'test apply failure'); END;",
        )
        .unwrap();
    let report = rig.pending(1, br#"{"login_sharing":true,"media_keys_for_new_keys":"ask","terminal_widening":"allowed"}"#).await;
    assert_eq!(body(&report)["result"], "nack");
    assert_eq!(body(&report)["reasons"], json!(["config apply failed"]));
    assert_eq!(rig.value(), Some(false));
    assert_eq!(rig.safety(), SafetySettings::STRICT);
    rig.ok(report, ConfigAppliedReply::new()).await;
    rig.ping().await;
    rig.assert_widening_grant_still_asks().await;
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_lowering_write_failure_keeps_both_values_but_not_prior_sharing() {
    let mut rig = Rig::new_seeded(
        true,
        Some(false),
        Some(SafetySettings::STRICT),
        "{}",
        |_| std::future::ready(None),
    )
    .await;
    rig.declared().await;
    rig.db
        .execute_batch(
            "CREATE TRIGGER refuse_lowering BEFORE UPDATE ON settings
         WHEN NEW.name = 'terminal_widening' AND NEW.value = 'allowed'
         BEGIN SELECT RAISE(FAIL, 'test lowering failure'); END;",
        )
        .unwrap();
    let report = rig.pending(1, br#"{"login_sharing":true}"#).await;
    assert_eq!(body(&report)["result"], "nack");
    assert_eq!(
        body(&report)["reasons"],
        json!(["config store write failed"])
    );
    assert_eq!(rig.value(), Some(true));
    assert_eq!(rig.safety(), SafetySettings::STRICT);
    rig.ok(report, ConfigAppliedReply::new()).await;
    rig.ping().await;
    rig.assert_widening_grant_still_asks().await;

    rig.db
        .execute_batch("DROP TRIGGER refuse_lowering")
        .unwrap();
    rig.hint(2).await;
    let report = rig.pending(2, br#"{"login_sharing":true}"#).await;
    assert_eq!(body(&report)["result"], "ack");
    assert_eq!(
        rig.safety(),
        SafetySettings::default(),
        "both lowerings commit before Ack"
    );
    rig.refuse(report, "invalid_reply").await;
    rig.ping().await;
    assert_eq!(
        rig.safety(),
        SafetySettings::default(),
        "a lost Ack does not undo the applied view"
    );
    rig.finish().await;
}

#[test]
fn gate_warns_once_per_fixed_code_and_never_logs_unknown_codes() {
    let logs = credentials_core::test_support::log_capture::CapturedLogs::new();
    logs.during(|| {
        let mut warned = HashSet::new();
        for code in [
            "config_gated",
            "config_gated",
            "not_delivery_target",
            "config_gated",
            "approve",
            "unrecognized-config-diagnostic",
        ] {
            warn_once(&mut warned, code);
        }
    });
    // `daemon_refused` stands for the codes that the vault doesn't know.
    logs.assert_never_logged(
        "daemon_refused",
        ["approve", "unrecognized-config-diagnostic"],
    );
    let lines = logs.lines();
    assert!(lines.iter().all(|line| line.level == tracing::Level::WARN));
    let lines: Vec<_> = lines.iter().map(|line| line.fields_text()).collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].contains("config_gated"));
    assert!(lines[1].contains("not_delivery_target"));
    assert!(lines[2].contains("daemon_refused"));
}

#[tokio::test(start_paused = true)]
async fn gate_pending_reports_after_apply_and_replays_anchor_pending_before_get() {
    let mut rig = Rig::new(true, Some(false), r#"{"login_sharing":false}"#).await;
    rig.declared().await;
    rig.get(
        None,
        Some(view(
            &rig.path,
            1,
            ConfigStatus::Pending,
            Some(br#"{"login_sharing":true}"#),
        )),
    )
    .await;
    let report = rig.request(CONFIG_APPLIED_OP).await;
    assert_eq!(rig.value(), Some(true), "apply must precede report");
    assert_eq!(
        body(&report),
        serde_json::to_value(ConfigAppliedRequest::new(
            1,
            101,
            ConfigApplyResult::Ack,
            vec![]
        ))
        .unwrap()
    );
    let retained = body(&report);
    rig.refuse(report, "anchor_pending").await;
    rig.ping().await;
    rig.hint(1).await;
    let replay = rig.request(CONFIG_APPLIED_OP).await;
    assert_eq!(body(&replay), retained);
    rig.ok(replay, ConfigAppliedReply::new()).await;
    rig.get(
        Some(view(
            &rig.path,
            1,
            ConfigStatus::Active,
            Some(br#"{"login_sharing":true}"#),
        )),
        None,
    )
    .await;
    rig.ping().await;
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_acknowledges_active_catch_up_while_declaration_is_pending() {
    let mut rig = Rig::new(true, Some(true), r#"{"login_sharing":true}"#).await;
    rig.declared().await;
    let get = rig.request(CONFIG_GET_OP).await;
    let active = view(
        &rig.path,
        3,
        ConfigStatus::Active,
        Some(br#"{"login_sharing":false}"#),
    );
    // An empty marker means the declaration is awaiting a plan. The delivery
    // attempt still belongs to the approved active view, not the declaration.
    let mut reply = ConfigGetReply::new(Some(active), None);
    reply.declaration_pending = Some(ConfigDeclarationPending::default());
    rig.ok(get, reply).await;
    let report = rig.request(CONFIG_APPLIED_OP).await;
    assert_eq!(rig.value(), Some(false), "apply must precede report");
    assert_eq!(
        std::str::from_utf8(&report.body).unwrap(),
        r#"{"op":"config.applied","generation":3,"attempt":103,"result":"ack","reasons":[]}"#
    );
    rig.ok(report, ConfigAppliedReply::new()).await;
    rig.ping().await;
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_refusals_retain_persisted_startup_value_without_file_fallback() {
    for persisted in [None, Some(false), Some(true)] {
        let disk = if persisted == Some(false) {
            r#"{"login_sharing":true}"#
        } else {
            r#"{"login_sharing":false}"#
        };
        let mut rig = Rig::new(true, persisted, disk).await;
        rig.declared().await;
        let get = rig.request(CONFIG_GET_OP).await;
        rig.refuse(get, "config_gated").await;
        rig.ping().await;
        assert_eq!(rig.value(), persisted);
        for code in ["config_gated", "not_delivery_target", "config_gated"] {
            rig.hint(1).await;
            let get = rig.request(CONFIG_GET_OP).await;
            rig.refuse(get, code).await;
            rig.ping().await;
            tokio::time::advance(std::time::Duration::from_secs(2)).await;
            assert_eq!(
                rig.value(),
                persisted,
                "refusal cannot enable a file fallback"
            );
        }
        rig.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn gate_declare_refusal_consumes_declaration_and_changed_gets() {
    let mut rig = Rig::new(true, Some(false), r#"{"login_sharing":true}"#).await;
    let declare = rig.request(CONFIG_DECLARE_OP).await;
    rig.refuse(declare, "config_gated").await;
    rig.ping().await;
    assert_eq!(rig.value(), Some(false));
    rig.hint(1).await;
    rig.get(
        Some(view(
            &rig.path,
            0,
            ConfigStatus::Unstamped,
            Some(br#"{"login_sharing":true}"#),
        )),
        None,
    )
    .await;
    rig.applied(true).await;
    rig.ping().await;
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_invalid_startup_is_off_and_invalid_edit_retains_applied_value() {
    let mut rig = Rig::new_seeded(
        true,
        Some(true),
        Some(SafetySettings::STRICT),
        r#"{"login_sharing":true}"#,
        |_| std::future::ready(None),
    )
    .await;
    rig.declared().await;
    let mut invalid = view(&rig.path, 0, ConfigStatus::Unstamped, Some(b"invalid"));
    invalid.layers.insert(
        0,
        fleet_snapshot(br#"{"media_keys_for_new_keys":"automatic","terminal_widening":"allowed"}"#),
    );
    rig.get(Some(invalid), None).await;
    rig.applied(false).await;
    rig.ping().await;
    assert_eq!(rig.safety(), SafetySettings::STRICT);
    rig.hint(1).await;
    rig.get(
        None,
        Some(view(
            &rig.path,
            1,
            ConfigStatus::Pending,
            Some(br#"{"login_sharing":true}"#),
        )),
    )
    .await;
    let report = rig.request(CONFIG_APPLIED_OP).await;
    rig.ok(report, ConfigAppliedReply::new()).await;
    rig.hint(2).await;
    rig.get(
        None,
        Some(view(&rig.path, 2, ConfigStatus::Pending, Some(b"invalid"))),
    )
    .await;
    let report = rig.request(CONFIG_APPLIED_OP).await;
    assert_eq!(body(&report)["result"], "nack");
    assert_eq!(rig.value(), Some(true));
    rig.ok(report, ConfigAppliedReply::new()).await;
    rig.ping().await;
    rig.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gate_first_pending_failure_keeps_the_active_recovery_bytes() {
    let mut rig = Rig::new_seeded(
        true,
        Some(false),
        Some(SafetySettings::STRICT),
        r#"{"login_sharing":false}"#,
        |_| std::future::ready(None),
    )
    .await;
    rig.declared().await;
    rig.get(
        Some(view(
            &rig.path,
            1,
            ConfigStatus::Active,
            Some(br#"{"login_sharing":true}"#),
        )),
        Some(view(&rig.path, 2, ConfigStatus::Pending, Some(b"invalid"))),
    )
    .await;
    let report = rig.request(CONFIG_APPLIED_OP).await;
    assert_eq!(body(&report)["result"], "nack");
    assert_eq!(
        rig.value(),
        Some(true),
        "active recovery must precede pending apply"
    );
    assert_eq!(
        rig.safety(),
        SafetySettings::default(),
        "an approved active view can lower the recorded values"
    );
    rig.ok(report, ConfigAppliedReply::new()).await;
    rig.ping().await;
    rig.finish().await;
}

/// A service under load can take longer than the vault waits. The vault then runs with what it
/// recorded before, and asks again by itself: no change is announced that would remind it.
#[tokio::test(start_paused = true)]
async fn gate_asks_again_when_the_service_did_not_answer_in_time() {
    for declared in [true, false] {
        let mut rig = Rig::new(true, Some(true), "{}").await;
        if declared {
            rig.declared().await;
            rig.request(CONFIG_GET_OP).await;
        } else {
            rig.request(CONFIG_DECLARE_OP).await;
        }
        // No answer. The vault waits a while, and then asks a second time by itself. Like the
        // first question at a start, that one turns sharing off if nobody can read the
        // person's choice.
        tokio::time::advance(ADMIN_OP_BUDGET).await;
        rig.ping().await;
        tokio::time::advance(ASK_AGAIN).await;
        rig.get(
            Some(view(
                &rig.path,
                0,
                ConfigStatus::Unstamped,
                Some(br#"{"login_sharing":"unreadable"}"#),
            )),
            None,
        )
        .await;
        rig.applied(false).await;
        // An answer ends the asking.
        tokio::time::advance(ASK_AGAIN * 2).await;
        rig.ping().await;
        rig.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn gate_absent_keeps_direct_startup_and_virtual_clock_poll() {
    for seed in [None, Some(SafetySettings::STRICT)] {
        let mut rig = Rig::new_seeded(false, None, seed, r#"{"login_sharing":false,"media_keys_for_new_keys":"ask","terminal_widening":"approve"}"#, |_| std::future::ready(None)).await;
        rig.applied(false).await;
        rig.ping().await;
        assert_eq!(rig.safety(), seed.unwrap_or_default());
        std::fs::write(&rig.path, r#"{"login_sharing":true,"media_keys_for_new_keys":"automatic","terminal_widening":"allowed"}"#).unwrap();
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        rig.applied(true).await;
        rig.ping().await;
        assert_eq!(rig.safety(), seed.unwrap_or_default());
        rig.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn gate_without_a_view_keeps_recorded_values_and_fresh_defaults() {
    for seed in [None, Some(SafetySettings::STRICT)] {
        let mut rig = Rig::new_seeded(
            true,
            Some(true),
            seed,
            r#"{"media_keys_for_new_keys":"ask","terminal_widening":"approve"}"#,
            |_| std::future::ready(None),
        )
        .await;
        rig.declared().await;
        let get = rig.request(CONFIG_GET_OP).await;
        rig.refuse(get, "config_gated").await;
        rig.ping().await;
        assert_eq!(rig.safety(), seed.unwrap_or_default());
        rig.hint(1).await;
        rig.get(None, None).await;
        rig.ping().await;
        assert_eq!(rig.safety(), seed.unwrap_or_default());

        rig.hint(2).await;
        rig.get(
            Some(view(
                &rig.path,
                0,
                ConfigStatus::Unstamped,
                Some(b"invalid"),
            )),
            None,
        )
        .await;
        // The next get proves the late bad view finished without turning sharing off.
        rig.hint(3).await;
        let get = rig.request(CONFIG_GET_OP).await;
        assert_eq!(rig.value(), Some(true));
        assert_eq!(rig.safety(), seed.unwrap_or_default());
        rig.refuse(get, "config_gated").await;
        rig.finish().await;
    }
}

#[test]
fn gate_refuses_unknown_duplicate_and_misplaced_fleet_layers() {
    let fleet = fleet_snapshot(br#"{"terminal_widening":"approve"}"#);
    let mut unknown = fleet.clone();
    unknown.layer = ConfigLayer::Unknown("unrecognized".into());
    let mut path = fleet.clone();
    path.path = Some("not-a-fleet-location".into());
    let mut proposal = fleet.clone();
    proposal.proposal_id = Some("not-a-fleet-proposal".into());

    let mut other_module = fleet.clone();
    other_module.module_id = "plexus".into();
    let mut project = fleet.clone();
    project.project_id = Some("a-project".into());
    let mut workspace = fleet.clone();
    workspace.workspace_id = Some("a-workspace".into());

    let mut missing = fleet.clone();
    missing.bytes = None;
    missing.digest = None;
    let user = ConfigLayerSnapshot::file(
        credentials_core::MODULE_ID,
        ConfigLayer::User,
        "claustrum.jsonc",
        None,
    );
    for (case, layers) in [
        ("unknown", vec![unknown]),
        ("duplicate fleet", vec![missing, fleet.clone()]),
        ("fleet with path", vec![path]),
        ("fleet with proposal", vec![proposal]),
        ("fleet of another module", vec![other_module]),
        ("fleet of a project", vec![project]),
        ("fleet of a workspace", vec![workspace]),
        ("fleet after user", vec![user, fleet]),
    ] {
        assert!(settings_input(&layers).is_err(), "accepted {case}");
    }
}

/// A review tells what the settings files say, layer by layer, as the settings service
/// resolves them. What the vault makes of both safety values shows when it applies them.
#[test]
fn gate_review_user_value_overrides_the_same_fleet_member() {
    let reply = review(ConfigReviewRequest::new(
        1,
        vec![
            fleet_snapshot(br#"{"media_keys_for_new_keys":"ask","terminal_widening":"approve"}"#),
            ConfigLayerSnapshot::file(
                credentials_core::MODULE_ID,
                ConfigLayer::User,
                "claustrum.jsonc",
                Some(br#"{"terminal_widening":"allowed"}"#.to_vec()),
            ),
        ],
        None,
    ));
    assert!(reply.refusals.is_empty());
    let field = reply
        .fields
        .iter()
        .find(|f| f.path == "/terminal_widening")
        .unwrap();
    assert_eq!(field.new, RecordedValue::new(json!("allowed")));
    assert_eq!(field.new_source, Layer::User);
    let field = reply
        .fields
        .iter()
        .find(|f| f.path == "/media_keys_for_new_keys")
        .unwrap();
    assert_eq!(field.new, RecordedValue::new(json!("ask")));
}

#[test]
fn gate_review_reports_fleet_as_the_source() {
    let reply = review(ConfigReviewRequest::new(
        1,
        vec![fleet_snapshot(br#"{"terminal_widening":"approve"}"#)],
        None,
    ));
    assert!(reply.refusals.is_empty());
    let field = reply
        .fields
        .iter()
        .find(|f| f.path == "/terminal_widening")
        .unwrap();
    assert_eq!(field.new, RecordedValue::new(json!("approve")));
    assert_eq!(field.new_source, Layer::Fleet);
}

#[tokio::test(start_paused = true)]
async fn gate_review_reply_uses_supplied_bytes_and_base_not_disk() {
    let mut rig = Rig::new(true, Some(false), "invalid local file").await;
    rig.declared().await;
    // Review must still be answered while config.get is awaiting its response.
    let get = rig.request(CONFIG_GET_OP).await;
    // The recorded old value is false despite these old bytes containing true.
    // Review must use the supplied effective record, not resolve the old bytes again.
    let mut base = view(
        &rig.path,
        1,
        ConfigStatus::Active,
        Some(br#"{"login_sharing":true}"#),
    );
    base.effective = json!({"login_sharing": false, "secrets_sync": false, "media_keys_for_new_keys": "automatic", "terminal_widening": "allowed"});
    for member in settings::MEMBERS {
        base.sources.insert(format!("/{member}"), Layer::User);
    }
    for (bytes, invalid_path) in [
        (br#"{"login_sharing":true,"secrets_sync":true,"media_keys_for_new_keys":"ask","terminal_widening":"approve"}"#.as_slice(), None),
        (br#"{"login_sharing":"private-marker"}"#.as_slice(), Some("/login_sharing")),
        (br#"{"secrets_sync":"private-marker"}"#.as_slice(), Some("/secrets_sync")),
        (br#"{"media_keys_for_new_keys":"private-marker"}"#.as_slice(), Some("/media_keys_for_new_keys")),
        (br#"{"terminal_widening":"private-marker"}"#.as_slice(), Some("/terminal_widening")),
        (br#"{"unknown/key":"private-marker"}"#.as_slice(), Some("/unknown~1key")),
    ] {
        let request = ConfigReviewRequest::new(
            1,
            vec![ConfigLayerSnapshot::file(
                credentials_core::MODULE_ID,
                ConfigLayer::User,
                rig.path.to_string_lossy(),
                Some(bytes.to_vec()),
            )],
            Some(base.clone()),
        );
        rig.send(
            FrameType::Request,
            901,
            serde_json::to_value(request).unwrap(),
        )
        .await;
        let frame = rig.recv().await;
        assert_eq!(
            (frame.header.ty, frame.header.corr),
            (FrameType::Response, 901)
        );
        let reply: ConfigReviewReply = serde_json::from_slice(&frame.body).unwrap();
        if let Some(path) = invalid_path {
            assert!(reply.fields.is_empty());
            assert_eq!(reply.refusals[0].code, "value_invalid");
            assert_eq!(reply.refusals[0].paths, vec![path]);
            assert!(!String::from_utf8(frame.body)
                .unwrap()
                .contains("private-marker"));
        } else {
            assert!(reply.refusals.is_empty());
            assert_eq!(reply.fields.len(), 4);
            for (field, (path, old, new)) in reply.fields.iter().zip([
                ("/login_sharing", json!(false), json!(true)),
                ("/secrets_sync", json!(false), json!(true)),
                ("/media_keys_for_new_keys", json!("automatic"), json!("ask")),
                ("/terminal_widening", json!("allowed"), json!("approve")),
            ]) {
                assert_eq!(field.path, path);
                assert_eq!(field.module_id, credentials_core::MODULE_ID);
                assert_eq!(field.old, RecordedValue::new(old));
                assert_eq!(field.new, RecordedValue::new(new));
                assert_eq!((field.old_source, field.new_source), (Layer::User, Layer::User));
                assert_eq!(field.apply, ApplyKind::Live);
            }
        }
        assert_eq!(rig.value(), Some(false), "review has no apply side effects");
    }
    rig.refuse(get, "config_gated").await;
    rig.ping().await;
    rig.finish().await;
}
