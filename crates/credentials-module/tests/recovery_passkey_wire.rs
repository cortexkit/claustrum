#![cfg(unix)]

mod common;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use common::{control_rpc, read_frame_timeout, tmp_root, Route, SETUP_TIMEOUT};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{
        status_lines, PasskeyFile, PrfOutput, RecoveryChange, RecoveryChangeActor, RecoveryKey,
    },
    resolver::{self, KeySource, ResolverConfig},
    store::EncryptedStore,
    test_support::TestTempDir,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    net::Ipv4Addr,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    session::{ModuleControlRequest, ModuleControlResponse},
    BindIdentity, Flags, Frame, FrameType, Principal, Priority, RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{authenticate_server, connection_file, write_frame, ConnectionInfo, Endpoint};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::timeout,
};

const PREPARE: &str = "recovery.passkey_prepare";
const SEAL: &str = "recovery.passkey_seal";
const SAMPLE_ID: &str = "00000000000000000000000000000001";
const SAMPLE_EXPIRY_MS: u64 = 1_800_000_600_000;

struct Vault {
    root: TestTempDir,
    config: ResolverConfig,
    descriptor: StorageDescriptor,
}

impl Vault {
    fn new() -> Self {
        let root = tmp_root("passkey-wire-samples");
        let path = root.canonicalize().unwrap();
        let data_dir = path.join("vault");
        let config = ResolverConfig {
            data_dir: data_dir.clone(),
            source: KeySource::OperatorPath {
                path: path.join("master.key"),
            },
        };
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: data_dir.join("store.db").to_str().unwrap().into(),
            },
        };
        let master = resolver::bootstrap(&config).unwrap();
        let sqlite = credentials_core::test_support::open_ready_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        drop(EncryptedStore::open(sqlite, master).unwrap());
        Self {
            root,
            config,
            descriptor,
        }
    }

    fn keep(&self, change: RecoveryChange, key: &RecoveryKey) {
        let master = resolver::resolve(&self.config, None).unwrap();
        let store =
            EncryptedStore::open_for_recovery(open_sqlite(&self.descriptor).unwrap(), master)
                .unwrap();
        store.stage_recovery_key(change, key).unwrap();
        store
            .publish_recovery_wrap(&self.config.data_dir, key)
            .unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.config.data_dir.join("store.db")).unwrap()
    }

    async fn start(&self) -> Daemon {
        // Stand in for the supervisor; the binary performs production startup, bind and dispatch.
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
        let path = self.root.join("connection.json");
        connection_file::write_atomic(&path, &connection).unwrap();
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-claustrum")));
        command
            .env_clear()
            .env("HOME", self.root.canonicalize().unwrap())
            .arg("--subc")
            .arg(path);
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
            "negotiated_ver": PROTOCOL_VERSION, "subc_ops": ["operator.confirm"],
            "subc_capabilities": [], "storage": self.descriptor,
        });
        write_frame(
            &mut peer,
            &control_frame(FrameType::HelloAck, hello.header.corr, &ack),
        )
        .await
        .unwrap();
        Daemon { child, peer }
    }
}

struct Daemon {
    child: Child,
    peer: TcpStream,
}

#[derive(Clone, Copy)]
enum Confirmation {
    Confirmed,
    Declined,
    Unavailable,
}

impl Confirmation {
    fn reply(self) -> (FrameType, Value) {
        let (code, reason) = match self {
            Self::Confirmed => {
                return (
                    FrameType::Response,
                    json!({"op":"operator.confirm","outcome":"confirmed"}),
                )
            }
            Self::Declined => ("operator_declined", "person"),
            Self::Unavailable => ("operator_presence_unavailable", "no_presence"),
        };
        (
            FrameType::Error,
            json!({"code":code,"message":"test confirmation refusal","detail":{"reason":reason}}),
        )
    }
}

impl Daemon {
    async fn bind(&mut self, channel: u16, stamped: bool) -> Route {
        let route = Route { channel, epoch: 1 };
        let mut bind = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch: route.epoch,
            target: RouteTarget::ManagementSurface {
                module_id: MODULE_ID.into(),
            },
            identity: BindIdentity::new("passkey-wire", "test"),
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

    async fn call(
        &mut self,
        route: Route,
        request: &[u8],
        confirmation: Option<Confirmation>,
    ) -> Frame {
        let corr = 99;
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            route.channel,
            route.epoch,
            corr,
            request.to_vec(),
        )
        .unwrap();
        write_frame(&mut self.peer, &frame).await.unwrap();
        if let Some(confirmation) = confirmation {
            let prompt = read_frame_timeout(&mut self.peer).await;
            assert_eq!(prompt.header.ty, FrameType::Request);
            assert_eq!((prompt.header.channel, prompt.header.epoch), (0, 0));
            assert_eq!(
                serde_json::from_slice::<Value>(&prompt.body).unwrap(),
                json!({
                    "op":"operator.confirm",
                    "summary":"Make a recovery file that your passkey opens",
                    "route_channel":route.channel,
                    "route_epoch":route.epoch,
                })
            );
            let (kind, body) = confirmation.reply();
            write_frame(
                &mut self.peer,
                &control_frame(kind, prompt.header.corr, &body),
            )
            .await
            .unwrap();
        }
        let reply = read_frame_timeout(&mut self.peer).await;
        assert_eq!(
            (reply.header.channel, reply.header.epoch, reply.header.corr),
            (route.channel, route.epoch, corr)
        );
        reply
    }

    async fn finish(mut self) {
        let goodbye = Frame::build(
            FrameType::Goodbye,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            100,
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

fn encode(body: &Value) -> Vec<u8> {
    serde_json::to_vec(body).unwrap()
}

fn request(method: &str, params: Value) -> Value {
    json!({"method":method,"params":params})
}

fn decode_hex(value: &Value) -> Vec<u8> {
    let hex = value.as_str().unwrap();
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn decode_b64url(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    let bytes = URL_SAFE_NO_PAD.decode(text).unwrap();
    assert_eq!(URL_SAFE_NO_PAD.encode(&bytes), text);
    bytes
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

fn stand_in_prf(credential_id: &[u8], input: &[u8; 32]) -> PrfOutput {
    let mut sha = Sha256::new();
    sha.update(credential_id);
    sha.update(input);
    PrfOutput::new(sha.finalize().into())
}

struct Prepared {
    body: Value,
    input: [u8; 32],
}

impl Prepared {
    async fn call(daemon: &mut Daemon, route: Route, prepare: &[u8], id: &str) -> Self {
        let before = wall_ms();
        let reply = daemon.call(route, prepare, None).await;
        let after = wall_ms();
        let body = response(reply);
        let result = &body["result"];
        assert_eq!(result.as_object().unwrap().len(), 5);
        assert_eq!(result["rp_id"], "recovery.cortexkit.io");
        assert_eq!(result["recovery_key_id"], id);
        let request_id = result["request_id"].as_str().unwrap();
        assert_eq!(request_id.len(), 32);
        assert!(request_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let expires_at = result["expires_at_ms"].as_u64().unwrap();
        assert!((before + 600_000..=after + 600_000).contains(&expires_at));
        let input = decode_b64url(&result["prf_input_b64url"])
            .try_into()
            .unwrap();
        Self { body, input }
    }

    fn seal_request(&self, credential_id: &[u8]) -> Value {
        request(
            SEAL,
            json!({
                "request_id": self.body["result"]["request_id"],
                "credential_id_b64url": URL_SAFE_NO_PAD.encode(credential_id),
                "prf_output_b64url": URL_SAFE_NO_PAD.encode(stand_in_prf(credential_id, &self.input).expose()),
            }),
        )
    }
}

fn response(reply: Frame) -> Value {
    assert_eq!(reply.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body.as_object().unwrap().len(), 1);
    assert_eq!(
        encode(&body),
        reply.body,
        "JSON encoding changed before normalization"
    );
    body
}

fn check_file(bytes: Vec<u8>, credential: &[u8], input: &[u8; 32], id: &str) -> PasskeyFile {
    let tag = b"ck-recovery-passkey/v1\n";
    assert!(bytes.starts_with(tag));
    assert_eq!(bytes.len(), 145 + credential.len());
    assert_eq!(
        &bytes[tag.len()..tag.len() + 2],
        &u16::try_from(credential.len()).unwrap().to_be_bytes(),
    );
    let file = PasskeyFile::from_bytes(bytes).expect("sealed file follows the v1 format");
    assert_eq!(file.credential_id(), credential);
    assert_eq!(file.prf_input(), input);
    assert_eq!(file.header_id(), id);
    file
}

async fn seal_success(
    daemon: &mut Daemon,
    route: Route,
    prepared: &Prepared,
    credential: &[u8],
    id: &str,
    key: &RecoveryKey,
) -> (Value, Value) {
    let seal = prepared.seal_request(credential);
    let reply = response(
        daemon
            .call(route, &encode(&seal), Some(Confirmation::Confirmed))
            .await,
    );
    let result = &reply["result"];
    assert_eq!(result.as_object().unwrap().len(), 3);
    assert_eq!(result["recovery_key_id"], id);
    let hash = format!("{:x}", Sha256::digest(credential));
    assert_eq!(
        result["file_name"],
        format!("cortexkit-recovery-{}-{}.ckrec", &id[..8], &hash[..8])
    );
    let file = check_file(
        decode_b64url(&result["file_b64url"]),
        credential,
        &prepared.input,
        id,
    );
    let prf = stand_in_prf(file.credential_id(), file.prf_input());
    let opened = file
        .open(&prf)
        .expect("the live file opens with the stand-in PRF output");
    assert!(
        opened.expose() == key.expose(),
        "the live file must contain the vector recovery key"
    );
    (seal, reply)
}

fn refusal(code: &str, class: &str) -> Value {
    json!({"result":{"error":{"code":code,"class":class}}})
}

#[derive(Default)]
struct Samples(BTreeMap<String, Vec<u8>>);

impl Samples {
    fn record(&mut self, name: &str, body: Vec<u8>) {
        assert!(self.0.insert(format!("{name}.json"), body).is_none());
    }

    fn record_reply(&mut self, name: &str, frame: Frame, kind: FrameType, body: Value) {
        assert_eq!(frame.header.ty, kind, "{name}");
        assert_eq!(
            serde_json::from_slice::<Value>(&frame.body).unwrap(),
            body,
            "{name}"
        );
        self.record(name, frame.body);
    }

    fn compare_or_emit(self) {
        let dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/recovery-passkey-v1");
        let emit = std::env::var("CK_EMIT_RECOVERY_PASSKEY_FIXTURES").as_deref() == Ok("1");
        let compare_or_emit = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            if emit {
                fs::write(&path, bytes).unwrap();
            } else {
                let pinned = fs::read(&path).unwrap_or_else(|err| panic!("read {name}: {err}"));
                assert!(pinned == bytes, "fixture bytes changed: {name}");
            }
        };
        let mut checksums = String::new();
        for (name, bytes) in self.0 {
            writeln!(checksums, "{:x}  {name}", Sha256::digest(&bytes)).unwrap();
            compare_or_emit(&name, &bytes);
        }
        compare_or_emit("SHA256SUMS", checksums.as_bytes());
    }
}

async fn capture_refusals(
    samples: &mut Samples,
    vault: &Vault,
    daemon: &mut Daemon,
    desktop: Route,
    unstamped: Route,
    credential: &[u8],
    id: &str,
) {
    let response_kind = FrameType::Response;
    let prepare = encode(&request(PREPARE, json!({})));
    let pending = Prepared::call(daemon, desktop, &prepare, id).await;
    let seal = pending.seal_request(credential);

    for (name, method, body) in [
        ("prepare", PREPARE, &prepare),
        ("seal", SEAL, &encode(&seal)),
    ] {
        samples.record_reply(
            &format!("{name}.operator_carrier_required"),
            daemon.call(unstamped, body, None).await,
            FrameType::Error,
            json!({"code":"operator_carrier_required", "message":"This operation needs the Alfonso desktop app on a route the daemon trusts."}),
        );
        let token = encode(&request(method, json!({"enrollment_token":null})));
        samples.record_reply(
            &format!("{name}.not_found"),
            daemon.call(desktop, &token, None).await,
            response_kind,
            refusal("not_found", "permanent"),
        );
        let invalid = encode(&request(method, json!({"unexpected":true})));
        samples.record_reply(
            &format!("{name}.invalid_params"),
            daemon.call(desktop, &invalid, None).await,
            response_kind,
            refusal("invalid_params", "permanent"),
        );
    }

    let seal = encode(&seal);
    let mut declined = refusal("approval_declined", "permanent");
    declined["result"]["error"]["reason"] = json!("person");
    declined["result"]["error"]["detail"] = json!({"causes":[
        {"code":"approval_declined","group":"permission","started":"no"}
    ]});
    samples.record_reply(
        "seal.approval_declined",
        daemon
            .call(desktop, &seal, Some(Confirmation::Declined))
            .await,
        response_kind,
        declined,
    );
    samples.record_reply(
        "seal.request_unknown",
        daemon.call(desktop, &seal, None).await,
        response_kind,
        refusal("request_unknown", "permanent"),
    );

    let db = vault.db();
    let mut unavailable = refusal("approval_unavailable", "transient");
    unavailable["result"]["error"]["reason"] = json!("no_presence");
    unavailable["result"]["error"]["detail"] = json!({"causes":[
        {"code":"approval_unavailable","group":"wait","started":"no"}
    ]});
    for (code, expected, confirmation) in [
        (
            "approval_unavailable",
            unavailable,
            Confirmation::Unavailable,
        ),
        (
            "store_error",
            refusal("store_error", "transient"),
            Confirmation::Confirmed,
        ),
    ] {
        let pending = Prepared::call(daemon, desktop, &prepare, id).await;
        if code == "store_error" {
            db.execute_batch(
                "CREATE TRIGGER reject_passkey_audit BEFORE INSERT ON audit_log
                 WHEN NEW.op = 'recovery_key_passkey_exported'
                 BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
            )
            .unwrap();
        }
        samples.record_reply(
            &format!("seal.{code}"),
            daemon
                .call(
                    desktop,
                    &encode(&pending.seal_request(credential)),
                    Some(confirmation),
                )
                .await,
            response_kind,
            expected,
        );
    }
    db.execute_batch("DROP TRIGGER reject_passkey_audit;")
        .unwrap();

    // Change the isolated test database after prepare so seal sees the same faults
    // without depending on an offline CLI command bypassing the running vault's lease.
    for (code, class, change, restore) in [
        ("no_recovery_key", "permanent",
         "CREATE TEMP TABLE saved_recovery AS SELECT name, key_id, envelope FROM vault_secrets WHERE name = 'recovery_key';
          DELETE FROM vault_secrets WHERE name = 'recovery_key';",
         "INSERT INTO vault_secrets (name, key_id, envelope) SELECT name, key_id, envelope FROM saved_recovery;"),
        ("recovery_change_unfinished", "transient",
         "INSERT INTO vault_secrets (name, key_id, envelope) SELECT 'recovery_key_pending', key_id, X'00' FROM saved_recovery;",
         "DELETE FROM vault_secrets WHERE name = 'recovery_key_pending';"),
        ("recovery_key_unreadable", "permanent",
         "UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key';",
         "UPDATE vault_secrets SET envelope = (SELECT envelope FROM saved_recovery) WHERE name = 'recovery_key';"),
    ] {
        let pending = Prepared::call(daemon, desktop, &prepare, id).await;
        db.execute_batch(change).unwrap();
        samples.record_reply(
            &format!("prepare.{code}"),
            daemon.call(desktop, &prepare, None).await,
            response_kind,
            refusal(code, class),
        );
        samples.record_reply(
            &format!("seal.{code}"),
            daemon.call(desktop, &encode(&pending.seal_request(credential)), None).await,
            response_kind,
            refusal(code, class),
        );
        db.execute_batch(restore).unwrap();
    }
    db.execute_batch("ALTER TABLE vault_secrets RENAME COLUMN envelope TO unavailable_envelope;")
        .unwrap();
    samples.record_reply(
        "prepare.store_error",
        daemon.call(desktop, &prepare, None).await,
        response_kind,
        refusal("store_error", "transient"),
    );
    db.execute_batch("ALTER TABLE vault_secrets RENAME COLUMN unavailable_envelope TO envelope;")
        .unwrap();
}

#[tokio::test]
async fn passkey_wire_samples_match_the_live_daemon() {
    let recovery: Value = serde_json::from_str(include_str!(
        "../../credentials-core/tests/vectors/recovery-key-v1/vectors.json"
    ))
    .unwrap();
    let passkey: Value = serde_json::from_str(include_str!(
        "../../credentials-core/tests/vectors/recovery-passkey-v1/vectors.json"
    ))
    .unwrap();
    assert_eq!(
        recovery["inputs"]["recovery_key_hex"],
        passkey["inputs"]["recovery_key_hex"]
    );
    let key = RecoveryKey::new(
        decode_hex(&recovery["inputs"]["recovery_key_hex"])
            .try_into()
            .unwrap(),
    );
    let id = recovery["outputs"]["recovery_key_id"].as_str().unwrap();
    let credential = decode_hex(&passkey["inputs"]["credential_id_hex"]);

    let vault = Vault::new();
    // Save a valid envelope under the same master key before the daemon takes
    // the lease, then install the vector key for the live captures.
    vault.keep(RecoveryChange::Created, &RecoveryKey::new([42; 32]));
    let other_envelope: Vec<u8> = vault
        .db()
        .query_row(
            "SELECT envelope FROM vault_secrets WHERE name = 'recovery_key'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    vault.keep(RecoveryChange::Replaced, &key);
    let mut daemon = vault.start().await;
    let desktop = daemon.bind(7, true).await;
    let unstamped = daemon.bind(8, false).await;
    assert_eq!(
        status_lines(&vault.config.data_dir).unwrap(),
        [format!("recovery key id {id}")]
    );

    let prepare = encode(&request(PREPARE, json!({})));
    let first = Prepared::call(&mut daemon, desktop, &prepare, id).await;
    let second = Prepared::call(&mut daemon, desktop, &prepare, id).await;
    seal_success(&mut daemon, desktop, &second, &credential, id, &key).await;
    let (mut seal, mut sealed) =
        seal_success(&mut daemon, desktop, &first, &credential, id, &key).await;

    // Normalize only run-varying fields. Use a matching vector input, output and
    // file so the recorded prepare and seal bodies still describe an openable file.
    let fixed_input = decode_hex(&passkey["inputs"]["prf_input_hex"])
        .try_into()
        .unwrap();
    let fixed_output = PrfOutput::new(
        decode_hex(&passkey["inputs"]["prf_output_hex"])
            .try_into()
            .unwrap(),
    );
    let fixed_file = decode_hex(&passkey["outputs"]["file_hex"]);
    let vector_file = check_file(fixed_file.clone(), &credential, &fixed_input, id);
    let opened = vector_file
        .open(&fixed_output)
        .expect("the sample file opens with the sample PRF output");
    assert!(
        opened.expose() == key.expose(),
        "the sample file must contain the vector recovery key"
    );

    let mut prepared = first.body;
    prepared["result"]["request_id"] = json!(SAMPLE_ID);
    prepared["result"]["expires_at_ms"] = json!(SAMPLE_EXPIRY_MS);
    prepared["result"]["prf_input_b64url"] = json!(URL_SAFE_NO_PAD.encode(fixed_input));
    seal["params"]["request_id"] = json!(SAMPLE_ID);
    seal["params"]["prf_output_b64url"] = json!(URL_SAFE_NO_PAD.encode(fixed_output.expose()));
    sealed["result"]["file_b64url"] = json!(URL_SAFE_NO_PAD.encode(fixed_file));

    let mut samples = Samples::default();
    samples.record("prepare.request", prepare.clone());
    samples.record("prepare.success", encode(&prepared));
    samples.record("seal.request", encode(&seal));
    samples.record("seal.success", encode(&sealed));
    capture_refusals(
        &mut samples,
        &vault,
        &mut daemon,
        desktop,
        unstamped,
        &credential,
        id,
    )
    .await;

    let pending = Prepared::call(&mut daemon, desktop, &prepare, id).await;
    assert_eq!(
        vault
            .db()
            .execute(
                "UPDATE vault_secrets SET envelope = ?1 WHERE name = 'recovery_key'",
                [other_envelope],
            )
            .unwrap(),
        1
    );
    samples.record_reply(
        "seal.recovery_key_changed",
        daemon
            .call(desktop, &encode(&pending.seal_request(&credential)), None)
            .await,
        FrameType::Response,
        refusal("recovery_key_changed", "permanent"),
    );
    daemon.finish().await;
    samples.compare_or_emit();
}
