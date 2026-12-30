//! Run the real CLI against a signed daemon admin surface, with a stand-in service
//! to supply terminal confirmation answers.

use super::{resolve, KeySource, ResolverConfig, Vault};
use claustrum_daemon::test_access::{
    admin_surface::{AdminOutcome, AdminSurface},
    operator_confirmation::{confirmed, refused, StandIn},
};
use credentials_core::{
    admin_auth::AdminMacKey, http::ReqwestTransport, store::EncryptedStore, RefreshEngine,
};
use serde_json::{json, Value};
use std::{path::PathBuf, process::Output, sync::Arc, time::Duration};
use subc_protocol::{Flags, Frame, FrameType, Principal, Priority};
use subc_transport::{
    authenticate_server, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
};
use tokio::net::TcpListener;

const CHANNEL: u16 = 7;
const EPOCH: u32 = 3;
const GUARD: Duration = Duration::from_secs(60);

struct Peer {
    listener: TcpListener,
    connection: PathBuf,
    info: ConnectionInfo,
    admin: AdminSurface,
    store: Arc<EncryptedStore>,
}

impl Peer {
    async fn start(vault: &Vault) -> Self {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let info = ConnectionInfo {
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
        let connection = vault.data.join("set-aside-connection.json");
        connection_file::write_atomic(&connection, &info).unwrap();
        let key = resolve(
            &ResolverConfig {
                data_dir: vault.data.clone(),
                source: KeySource::OperatorPath {
                    path: vault.key.clone(),
                },
            },
            None,
        )
        .unwrap();
        let store = Arc::new(vault.store().store);
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            vec![],
            Arc::new(ReqwestTransport::new().unwrap()),
        ));
        let admin = AdminSurface::new(
            engine,
            AdminMacKey::derive(&key),
            credentials_core::vault_id_for(&vault.data).unwrap(),
            key.key_id(),
        );
        Self {
            listener,
            connection,
            info,
            admin,
            store,
        }
    }

    async fn run(&self, vault: &Vault, args: &[&str]) -> Output {
        let mut command = tokio::process::Command::from(vault.command());
        command
            .args(args)
            .arg("--subc")
            .arg(&self.connection)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        tokio::time::timeout(GUARD, async {
            tokio::select! {
                output = command.output() => output.unwrap(),
                () = async {
                    loop {
                        self.serve().await;
                    }
                } => unreachable!("a command can open another connection"),
            }
        })
        .await
        .expect("CLI did not finish talking to the vault")
    }

    async fn serve(&self) {
        let (mut stream, _) = self.listener.accept().await.unwrap();
        authenticate_server(
            &mut stream,
            &self.info.key,
            &self.info.daemon_id,
            &self.info.daemon_ver,
            GUARD,
        )
        .await
        .unwrap();
        while let Some(request) = read_frame(&mut stream).await.unwrap() {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let result = match (body["op"].as_str(), body["method"].as_str()) {
                (Some("catalog.list"), _) => {
                    json!({"modules":[{"module_id":credentials_core::MODULE_ID}]})
                }
                (Some("route.open"), _) => {
                    self.admin
                        .record_bind_at(CHANNEL, EPOCH, Principal::Direct, "");
                    json!({"route_channel":CHANNEL, "route_epoch":EPOCH})
                }
                (_, Some("admin.challenge")) => {
                    let AdminOutcome::Challenge {
                        nonce_hex,
                        vault_id_hex,
                        key_id_hex,
                    } = self
                        .admin
                        .challenge_as(CHANNEL, EPOCH, Some(&Principal::Direct))
                    else {
                        panic!("expected a challenge on the direct route");
                    };
                    json!({"result":{"nonce_hex":nonce_hex,"vault_id_hex":vault_id_hex,"key_id_hex":key_id_hex}})
                }
                (_, Some("admin.op")) => {
                    let params = &body["params"];
                    let raw = params["op_body"].as_str().unwrap();
                    let tag = params["tag_hex"].as_str().unwrap();
                    match self
                        .admin
                        .execute_as(
                            CHANNEL,
                            EPOCH,
                            Some(&Principal::Direct),
                            raw.as_bytes(),
                            tag,
                        )
                        .await
                    {
                        AdminOutcome::Ok(v) => json!({"result":v}),
                        AdminOutcome::Refused(message) => {
                            json!({"code":"admin_refused","message":message})
                        }
                        AdminOutcome::Challenge { .. } => panic!("expected an admin result"),
                    }
                }
                _ => panic!("unexpected CLI route method"),
            };
            let ty = if result.get("code").is_some() {
                FrameType::Error
            } else {
                FrameType::Response
            };
            let reply = Frame::build(
                ty,
                Flags::new(false, Priority::Passive, false),
                request.header.channel,
                request.header.epoch,
                request.header.corr,
                serde_json::to_vec(&result).unwrap(),
            )
            .unwrap();
            write_frame(&mut stream, &reply).await.unwrap();
        }
    }
}

#[tokio::test]
async fn module_secret_set_aside_cli_recordings_match() {
    let vault = Vault::new();
    vault.bootstrap();
    vault.seed("callosum", "identity", true);
    let peer = Peer::start(&vault).await;
    let stand = StandIn::attach(&peer.admin, Ok(confirmed()), None);
    let mut cases = Vec::new();
    for (case, item, version, reply, code, class) in [
        (
            "version-conflict",
            "identity",
            "2",
            Ok(confirmed()),
            "module_secret_version_conflict",
            "permanent",
        ),
        (
            "declined",
            "identity",
            "1",
            Ok(refused("operator_declined", json!({"reason":"person"}))),
            "approval_declined",
            "permanent",
        ),
        (
            "approval-unavailable",
            "identity",
            "1",
            Err("unsupported_platform"),
            "approval_unavailable",
            "transient",
        ),
        (
            "unknown-item",
            "other",
            "1",
            Ok(confirmed()),
            "module_secret_protected",
            "permanent",
        ),
        ("done", "identity", "1", Ok(confirmed()), "", ""),
    ] {
        stand.set_reply(reply);
        let args = [
            "module-secret",
            "set-aside",
            "--module",
            "callosum",
            "--name",
            item,
            "--expected-version",
            version,
        ];
        let before = peer.store.audit_tip().unwrap();
        let human = peer.run(&vault, &args).await;
        if case == "done" {
            assert!(
                human.status.success(),
                "{}",
                String::from_utf8_lossy(&human.stderr)
            );
            let put_back = peer
                .run(
                    &vault,
                    &[
                        "module-secret",
                        "put-back",
                        "--module",
                        "callosum",
                        "--name",
                        "identity.before-1",
                    ],
                )
                .await;
            assert!(
                put_back.status.success(),
                "{}",
                String::from_utf8_lossy(&put_back.stderr)
            );
        } else {
            assert!(!human.status.success());
            assert!(human.stdout.is_empty());
        }
        let machine = peer
            .run(&vault, &[args.as_slice(), &["--json"]].concat())
            .await;
        assert_eq!(machine.status.success(), case == "done");
        assert!(machine.stderr.is_empty());
        let expected = if case == "done" {
            "{\"set_aside\":\"identity.before-1\"}\n".to_owned()
        } else {
            assert_eq!(peer.store.audit_tip().unwrap(), before);
            format!("{{\"error\":{{\"code\":\"{code}\",\"class\":\"{class}\"}}}}\n")
        };
        assert_eq!(String::from_utf8_lossy(&machine.stdout), expected, "{case}");
        cases
            .push(json!({"case":case, "args":args, "human":record(human), "json":record(machine)}));
    }
    assert_eq!(stand.requests.lock().unwrap().len(), 6);
    pin_recording(&json!({"cases":cases}));
}

fn record(output: Output) -> Value {
    json!({
        "exit":output.status.code().unwrap(),
        "stdout":String::from_utf8(output.stdout).unwrap(),
        "stderr":String::from_utf8(output.stderr).unwrap(),
    })
}

fn pin_recording(value: &Value) {
    use sha2::{Digest, Sha256};
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/module-secret-set-aside-cli-v1");
    let cases = format!("{}\n", serde_json::to_string_pretty(value).unwrap());
    let sums = format!("{:x}  cases.json\n", Sha256::digest(cases.as_bytes()));
    for (file, content) in [("cases.json", cases), ("SHA256SUMS", sums)] {
        let path = fixture.join(file);
        if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
            std::fs::write(path, content).unwrap();
        } else {
            assert_eq!(std::fs::read(path).unwrap(), content.as_bytes(), "{file}");
        }
    }
}
