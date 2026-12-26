use std::path::{Path, PathBuf};
use std::sync::Arc;

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::test_support::{log_capture::CapturedLogs, TestTempDir};
use serde_json::{json, Value};
use subc_protocol::peer::{OperatorApp, RouteBindPeer};
use subc_protocol::session::ModuleControlRequest;
use subc_protocol::{Flags, Frame, FrameType, ModuleHelloAckBody, Principal, Priority};
use subc_transport::{read_frame, write_frame};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::federation::hub::{stand_in::StandIn, Hub, SHARED_LOGINS};
use crate::tests::federation_fixture_support::{
    wait_for_signal, wait_until, Held, Reply, SharedCallosumStandIn, TARGET_MODULE,
};
use crate::{Egress, ModuleConfig, ModuleError, PROTOCOL_VERSION};

const SWITCHES: [&str; 6] = [
    "federation.member_mapping",
    "secret.phone_mapping",
    "secret.desktop_confirm",
    "secret.multi_host",
    "secret.local_programs",
    "secret.basic_auth",
];
const OWN_BOX: &str = "0000000000000000000000000000000a";
const PEER_BOX: &str = "0000000000000000000000000000000b";
const DESKTOP: u16 = 51;
const PHONE: u16 = 52;
const READ: &str = "callosum.paired_devices_read";

/// A home on which this vault has never run: a master key, and no store yet.
fn fresh_home(name: &str) -> (TestTempDir, PathBuf, ModuleHelloAckBody) {
    let root = TestTempDir::new(format!("access-switches-{name}-{}", std::process::id()));
    let data_dir = root.join("vault");
    credentials_core::resolver::bootstrap(&credentials_core::resolver::ResolverConfig {
        data_dir: data_dir.clone(),
        source: credentials_core::resolver::KeySource::OperatorPath {
            path: root.join("master.key"),
        },
    })
    .unwrap();
    let db = data_dir.join("store.db");
    let descriptor = StorageDescriptor {
        module_id: credentials_core::MODULE_ID.into(),
        storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db.to_string_lossy().into_owned(),
        },
    };
    let ack = serde_json::from_value(json!({
        "negotiated_ver": PROTOCOL_VERSION, "subc_ops": ["operator.confirm"],
        "subc_capabilities": [], "storage": descriptor, "machine_id": OWN_BOX,
    }))
    .unwrap();
    (root, db, ack)
}

fn switches(db: &Path) -> Vec<Option<String>> {
    let conn = rusqlite::Connection::open(db).unwrap();
    SWITCHES
        .iter()
        .map(|name| {
            rusqlite::OptionalExtension::optional(conn.query_row(
                "SELECT value FROM settings WHERE name = ?1",
                [name],
                |row| row.get(0),
            ))
            .unwrap()
        })
        .collect()
}

fn all(value: &str) -> Vec<Option<String>> {
    vec![Some(value.to_owned()); SWITCHES.len()]
}

/// The vault's own switch rows in the audit log.
fn vault_audits(db: &Path) -> i64 {
    rusqlite::Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM audit_log WHERE actor = 'vault' AND op IN (
               'federation_gate_set', 'secret_phone_gate_set', 'secret_desktop_confirm_set',
               'secret_multi_host_set', 'secret_local_programs_set', 'secret_basic_auth_set')",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// One start of the daemon up to the point where it could serve its first route. Returns
/// the gates admission reads from memory.
async fn start(ack: &ModuleHelloAckBody, root: &TestTempDir) -> Option<(bool, Option<bool>)> {
    let started = crate::build_surface(ack, root.join("claustrum.jsonc"))
        .await
        .expect("the vault starts");
    started.0.store().cached_mapping_gates()
}

#[tokio::test]
async fn the_switches_are_on_before_any_route_can_be_served_and_stay_as_they_are() {
    let (root, db, ack) = fresh_home("start");
    assert!(!db.exists());
    assert_eq!(start(&ack, &root).await, Some((true, Some(true))));
    assert_eq!((switches(&db), vault_audits(&db)), (all("true"), 6));
    assert_eq!(start(&ack, &root).await, Some((true, Some(true))));
    assert_eq!((switches(&db), vault_audits(&db)), (all("true"), 6));

    // A person's "off" survives every later start.
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE settings SET value = 'false' WHERE name LIKE 'secret.%' OR name = ?1",
            [SWITCHES[0]],
        )
        .unwrap();
    assert_eq!(start(&ack, &root).await, Some((false, Some(false))));
    assert_eq!((switches(&db), vault_audits(&db)), (all("false"), 6));
}

/// The vault's folder came to another computer. The first one's sudo password must be out of
/// use before the vault serves its first route there.
#[tokio::test]
async fn a_start_on_another_computer_takes_the_first_ones_sudo_password_out_of_use() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial, SecretPut};
    let (root, _db, mut ack) = fresh_home("moved");
    let config = root.join("claustrum.jsonc");
    let first = crate::build_surface(&ack, config.clone()).await.unwrap();
    let material = SecretMaterial::LocalProgram(credentials_core::secret::Secret::new("pw".into()));
    let put = SecretPut {
        port: None,
        name: "sudo".into(),
        kind: "local_program".into(),
        host: None,
        path_prefix: None,
        location: None,
        origin: None,
        rules: None,
        origins: None,
        program: Some("sudo".into()),
        r#use: Some("sudo_password".into()),
        targets: Some(json!([{"user": "root"}])),
        material_b64url: URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose()),
    };
    let store = first.0.store();
    store.secret_put_audited(&put, "operator").unwrap();
    let list = store.secret_desktop_list(|| 0).unwrap();
    assert_eq!(list["secrets"][0]["name"], "sudo");
    assert!(list.get("programs_elsewhere").is_none(), "{list}");
    drop(first);

    ack.machine_id = Some(PEER_BOX.into());
    let second = crate::build_surface(&ack, config).await.unwrap();
    let list = second.0.store().secret_desktop_list(|| 0).unwrap();
    assert_eq!(list["secrets"], json!([]));
    let elsewhere = &list["programs_elsewhere"][0];
    assert_eq!(elsewhere["computer"], format!("fed-computer:{OWN_BOX}"));
    assert_eq!(elsewhere["secrets"][0]["name"], "sudo");
}

#[tokio::test]
async fn a_failed_write_is_one_warning_and_the_next_start_tries_again() {
    let (root, db, ack) = fresh_home("refused");
    let logs = CapturedLogs::new();
    let _capture = logs.on_this_thread();
    // The level and the fields of this step's own new log lines.
    let take = || -> Vec<_> {
        logs.take_lines()
            .iter()
            .filter(|line| line.module.ends_with("::access_switches"))
            .map(|line| (line.level, line.fields_text()))
            .collect()
    };

    start(&ack, &root).await;
    let logged = take();
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert_eq!(logged[0].0, tracing::Level::INFO);
    assert!(logged[0].1.contains("count=6;"), "{logged:?}");

    // Bring back the state of an older installation, on a store that refuses the write.
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(
            "DELETE FROM settings WHERE name LIKE 'secret.%' OR name = 'federation.member_mapping';
             CREATE TRIGGER refuse_switch BEFORE INSERT ON settings
             WHEN NEW.name = 'secret.basic_auth'
             BEGIN SELECT RAISE(ABORT, 'refused by the test'); END;",
        )
        .unwrap();
    assert_eq!(start(&ack, &root).await, Some((false, Some(false))));
    assert_eq!((switches(&db), vault_audits(&db)), (vec![None; 6], 6));
    let logged = take();
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert_eq!(logged[0].0, tracing::Level::WARN);
    assert!(logged[0].1.contains("refused by the test"), "{logged:?}");

    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("DROP TRIGGER refuse_switch")
        .unwrap();
    assert_eq!(start(&ack, &root).await, Some((true, Some(true))));
    assert_eq!((switches(&db), vault_audits(&db)), (all("true"), 12));
    assert_eq!(take()[0].0, tracing::Level::INFO);
    // Nothing left to turn on, so nothing to say.
    start(&ack, &root).await;
    assert!(take().is_empty());
}

fn fixture(file: &str, name: &str) -> Value {
    let file: Value = serde_json::from_str(file).unwrap();
    file["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()["reply"]
        .clone()
}

type Wire = Arc<tokio::sync::Mutex<tokio::io::WriteHalf<tokio::io::DuplexStream>>>;

/// The running daemon, with the test on the other end of its registration connection.
struct Daemon {
    wire: Wire,
    replies: mpsc::UnboundedReceiver<Frame>,
    corr: u64,
    task: JoinHandle<Result<(), ModuleError>>,
    _reader: crate::AbortOnDrop,
    _writer: crate::AbortOnDrop,
}

impl Daemon {
    async fn start(
        root: &TestTempDir,
        ack: &ModuleHelloAckBody,
        callosum: &SharedCallosumStandIn,
        hub: Arc<dyn Hub>,
    ) -> Self {
        let (module, wire) = tokio::io::duplex(65536);
        let (reader, writer) = tokio::io::split(module);
        let (control, control_rx) = mpsc::channel(crate::CONTROL_EGRESS_BUFFER);
        let (route, route_rx) = mpsc::channel(crate::EGRESS_BUFFER);
        let writer = crate::AbortOnDrop(tokio::spawn(async move {
            let _ = crate::drain_writer(writer, control_rx, route_rx).await;
        }));
        let config = ModuleConfig {
            connection_file_path: callosum.connection_file().to_path_buf(),
            module_id: credentials_core::MODULE_ID.into(),
            registration: crate::Registration::Channel(Default::default()),
            launch_nonce: None,
            launch_nonce_source: None,
            account_finish: None,
        };
        let config_path = root.join("claustrum.jsonc");
        let task = tokio::spawn(async move {
            crate::module_loop_with_config_path(
                reader,
                Egress { control, route },
                &config,
                config_path,
                |_| Ok(()),
                move |_| std::future::ready(Some(hub)),
                |_, _| None,
            )
            .await
        });
        let (mut read, wire) = tokio::io::split(wire);
        let wire: Wire = Arc::new(tokio::sync::Mutex::new(wire));
        let (reply, mut replies) = mpsc::unbounded_channel();
        let answers = Arc::clone(&wire);
        // The daemon asks for a claim before each connection it opens for its own calls.
        // Those requests arrive between the answers to the test's requests.
        let reader = crate::AbortOnDrop(tokio::spawn(async move {
            while let Ok(Some(frame)) = read_frame(&mut read).await {
                if frame.header.ty != FrameType::Request {
                    if reply.send(frame).is_err() {
                        break;
                    }
                    continue;
                }
                let body: Value = serde_json::from_slice(&frame.body).unwrap();
                assert_eq!(body["op"], "claim.mint");
                let claim = subc_control::Claim::new("test-claim".to_string());
                let grant = subc_control::ClaimMintReply::new(claim, 123);
                let grant = Frame::build(
                    FrameType::Response,
                    crate::control_flags(),
                    0,
                    0,
                    frame.header.corr,
                    serde_json::to_vec(&grant).unwrap(),
                )
                .unwrap();
                write_frame(&mut *answers.lock().await, &grant)
                    .await
                    .unwrap();
            }
        }));
        let hello = replies.recv().await.unwrap();
        assert_eq!(hello.header.ty, FrameType::Hello);
        let mut daemon = Self {
            wire,
            replies,
            corr: 700,
            task,
            _reader: reader,
            _writer: writer,
        };
        daemon
            .send(
                FrameType::HelloAck,
                0,
                1,
                &serde_json::to_value(ack).unwrap(),
            )
            .await;
        daemon
    }

    async fn send(&mut self, ty: FrameType, channel: u16, corr: u64, body: &Value) {
        let body = match ty {
            FrameType::Goodbye => Vec::new(),
            _ => serde_json::to_vec(body).unwrap(),
        };
        let flags = if channel == 0 {
            crate::control_flags()
        } else {
            Flags::new(false, Priority::Interactive, false)
        };
        let frame = Frame::build(ty, flags, channel, u32::from(channel != 0), corr, body).unwrap();
        write_frame(&mut *self.wire.lock().await, &frame)
            .await
            .unwrap();
    }

    async fn call(&mut self, channel: u16, body: &Value) -> (FrameType, Value) {
        self.corr += 1;
        self.send(FrameType::Request, channel, self.corr, body)
            .await;
        // The first answer waits for the whole first start, which creates and migrates the
        // store. If the daemon stops instead, the channel closes and this fails.
        let reply = self.replies.recv().await.expect("the daemon answers");
        assert_eq!(
            (reply.header.channel, reply.header.corr),
            (channel, self.corr)
        );
        (
            reply.header.ty,
            serde_json::from_slice(&reply.body).unwrap(),
        )
    }

    async fn bind(&mut self, channel: u16, principal: Principal, harness: &str, app: Option<&str>) {
        let mut bind = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch: 1,
            target: crate::federation::management_surface(credentials_core::MODULE_ID),
            identity: subc_protocol::BindIdentity::new(harness, "session"),
            principal: Some(principal),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        })
        .unwrap();
        let peer = serde_json::to_value(
            RouteBindPeer::new().with_operator_app(app.map(|app| OperatorApp::new(app, 1))),
        )
        .unwrap();
        bind.as_object_mut()
            .unwrap()
            .extend(peer.as_object().unwrap().clone());
        assert_eq!(self.call(0, &bind).await.0, FrameType::Response);
    }

    async fn stop(mut self) {
        self.send(FrameType::Goodbye, 0, 0, &Value::Null).await;
        wait_for_signal(&mut self.task).await.unwrap().unwrap();
    }
}

/// A fresh installation, driven only by the devices themselves: nobody runs a command.
#[tokio::test]
async fn a_new_vault_serves_the_desktop_a_phone_and_a_paired_computer_without_a_command() {
    const PEER: &str = "648aa5c579fb30f38af744d97d6ec840";
    const PHONE_FP: &str = "72cd6e8422c407fb6d098690f1130b7d";
    let (root, db, ack) = fresh_home("devices");
    let paired = fixture(
        include_str!("../../credentials-module/tests/fixtures/callosum/paired-devices/cases.json"),
        "all_classes",
    );
    let callosum = SharedCallosumStandIn::start(root.path()).await;
    // Callosum's first answer names this computer, so holding it back keeps the vault in
    // the state of a computer that has not learned its own identity yet.
    let first_read = Held::new();
    callosum.answer(TARGET_MODULE, READ, Reply::Hold(first_read.clone()));
    callosum.answer(
        TARGET_MODULE,
        "callosum.paired_devices_watch",
        Reply::Watch(paired.clone()),
    );
    callosum.answer(
        TARGET_MODULE,
        "callosum.peer_keys_watch",
        Reply::Watch(json!({"peers": [{
            "class": "computer",
            "fingerprint": PEER,
            "machine_id": PEER_BOX,
            "pairing_id": paired["devices"][0]["pairing_id"],
            "key_record": {"keys": {
                "vault_transfer_x25519": {"pub": "22".repeat(32), "version": "1"},
            }},
        }]})),
    );
    let hub = StandIn::new();
    let mut daemon = Daemon::start(&root, &ack, &callosum, Arc::new(hub.client(OWN_BOX))).await;
    daemon
        .bind(
            DESKTOP,
            Principal::Direct,
            "desktop",
            Some("alfonso-desktop"),
        )
        .await;
    daemon
        .bind(
            PHONE,
            Principal::Reserved {
                module_id: "callosum".into(),
            },
            &format!("fed-phone:{PHONE_FP}"),
            None,
        )
        .await;
    let home = json!({"method": "secret.home", "params": {}});

    // The desktop switch is on, but an approval names the computer that gives it, so the
    // vault offers none until it knows its own identity.
    let (ty, reply) = daemon.call(DESKTOP, &home).await;
    assert_eq!(ty, FrameType::Response, "{reply}");
    assert_eq!(
        reply["result"]["desktop_approval"],
        json!({"mode": "off", "device_fingerprint": null})
    );

    first_read.arrived().await;
    callosum.answer(TARGET_MODULE, READ, Reply::Ok(paired.clone()));
    first_read.release(Reply::Ok(paired));
    let sql = rusqlite::Connection::open(&db).unwrap();
    let count = |query: &str| -> i64 { sql.query_row(query, [], |row| row.get(0)).unwrap() };
    // The sharing switch writes a computer's grants in one transaction.
    wait_until(|| count("SELECT count(*) FROM member_grants") > 0).await;
    let mut statement = sql
        .prepare("SELECT operation || ' ' || selector FROM member_grants ORDER BY 1")
        .unwrap();
    let member_grants: Vec<String> = statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        member_grants,
        [
            "remote_read connector",
            "remote_read llm-provider",
            "secret_use ",
            "transfer_deliver ",
        ]
    );

    let own: String = sql
        .query_row(
            "SELECT value FROM settings WHERE name = 'federation.self_member'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let (ty, reply) = daemon.call(DESKTOP, &home).await;
    assert_eq!(ty, FrameType::Response, "{reply}");
    assert_eq!(
        reply["result"]["desktop_approval"],
        json!({
            "mode": "confirm",
            "device_fingerprint": own.strip_prefix("fed-computer:").unwrap(),
        })
    );

    let (ty, reply) = daemon.call(PHONE, &home).await;
    assert_eq!(ty, FrameType::Response, "{reply}");
    assert!(reply["result"]["home"].is_boolean(), "{reply}");

    // The shared-login list for the paired computer reaches the hub.
    let key = format!("{OWN_BOX}.{PEER_BOX}");
    wait_until(|| hub.entry(SHARED_LOGINS, &key).unwrap().is_some()).await;

    assert_eq!(switches(&db), all("true"));
    assert_eq!(
        count("SELECT count(*) FROM audit_log WHERE actor IN ('offline-cli', 'route-admin')"),
        0
    );
    daemon.stop().await;
}
