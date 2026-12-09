#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    admin_auth::{generate_admin_nonce, AdminMacKey, TranscriptParts},
    resolver::{self, KeySource, ResolverConfig},
    test_support::TestTempDir,
    vault_id_for, MasterKey, MODULE_ID,
};
use serde_json::{json, Value};
use std::{
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{self, Output},
    time::Duration,
};
use subc_protocol::{Frame, FrameType};
use subc_transport::{
    authenticate_server, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    process::Command,
};

const VERB: &[&str] = &["recovery-key", "passkey-file"];
const APPROVAL: &str = "Approve on your phone: Make a recovery passkey file for this computer\n";
const FALLBACK: &str = "Make a password file instead: stop the vault, then run ck auth recovery-key export --to <file>";
const MADE: &str = "Your phone made the passkey file (recovery key example-recovery-key). Check that it is saved in Files on your phone.\n";
const VAULT_NOT_RUNNING: &str = "refused: vault_not_running: the vault module must be running; start it and run the command again\n";
const LOST: &str = "Lost the vault while waiting; the phone may still save the file\n";
const REQUEST_ID: &str = "abcd0123abcd0123abcd0123abcd0123";
const CONNECTION_KEY: [u8; 32] = [9; 32];
const DAEMON_ID: [u8; 16] = [4; 16];
const TEST_DEADLINE: Duration = Duration::from_secs(25);

fn cli(home: Option<&Path>) -> process::Command {
    let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
    isolated_cli::isolate(&mut command);
    if let Some(home) = home {
        isolated_cli::isolate_in(&mut command, home);
    }
    command
}

#[test]
fn phone_cli_test_commands_use_the_isolated_home() {
    isolated_cli::assert_isolated(&cli(None));
}

struct Rig {
    home: TestTempDir,
    data: PathBuf,
    key_path: PathBuf,
}

impl Rig {
    fn new(label: &str) -> Self {
        let home = TestTempDir::new(format!("phone-cli-{label}-{}", process::id()));
        let path = home.canonicalize().unwrap();
        Self {
            data: path.join("share/cortexkit/claustrum"),
            key_path: path.join("master.key"),
            home,
        }
    }

    fn provision_key(&self) -> MasterKey {
        resolver::bootstrap(&ResolverConfig {
            data_dir: self.data.clone(),
            source: KeySource::OperatorPath {
                path: self.key_path.clone(),
            },
        })
        .unwrap()
    }

    fn routed(&self) -> Command {
        let mut command = cli(Some(&self.home));
        command
            .args(VERB)
            .arg("--phone")
            .arg("--subc")
            .arg(self.home.join("connection.json"));
        let mut command = Command::from(command);
        command.kill_on_drop(true);
        command
    }

    async fn daemon(&self) -> TcpListener {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        connection_file::write_atomic(
            self.home.join("connection.json"),
            &ConnectionInfo {
                schema: connection_file::SCHEMA_VERSION,
                wire_version: None,
                endpoints: vec![Endpoint {
                    host: Ipv4Addr::LOCALHOST.to_string(),
                    port: listener.local_addr().unwrap().port(),
                }],
                key: CONNECTION_KEY.to_vec(),
                daemon_id: DAEMON_ID,
                pid: process::id(),
                daemon_ver: "test".into(),
            },
        )
        .unwrap();
        listener
    }
}

fn assert_output(output: Output, exit: i32, stdout: &str, stderr: &str) {
    let actual_stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(exit), "stderr: {actual_stderr}");
    assert_eq!(actual_stderr, stderr);
    assert_eq!(String::from_utf8(output.stdout).unwrap(), stdout);
}

async fn recv(stream: &mut TcpStream) -> Frame {
    read_frame(stream)
        .await
        .unwrap()
        .expect("CLI closed the route before sending the expected frame")
}

async fn reply(stream: &mut TcpStream, to: &Frame, ty: FrameType, body: Value) {
    let frame = Frame::build(
        ty,
        to.header.flags,
        to.header.channel,
        to.header.epoch,
        to.header.corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
}

fn body(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Challenged {
    stream: TcpStream,
    vault_id: [u8; 32],
    nonce: [u8; 32],
}

impl Challenged {
    async fn accept(listener: &TcpListener, data: &Path, key: &MasterKey) -> Self {
        let (mut stream, _) = listener.accept().await.unwrap();
        authenticate_server(
            &mut stream,
            &CONNECTION_KEY,
            &DAEMON_ID,
            "test",
            TEST_DEADLINE,
        )
        .await
        .unwrap();
        let catalog = recv(&mut stream).await;
        assert_eq!(body(&catalog), json!({"op":"catalog.list"}));
        reply(
            &mut stream,
            &catalog,
            FrameType::Response,
            json!({"modules":[{"module_id":MODULE_ID,"state":"running"}]}),
        )
        .await;
        let open = recv(&mut stream).await;
        assert_eq!(body(&open)["op"], "route.open");
        reply(
            &mut stream,
            &open,
            FrameType::Response,
            json!({"route_channel":7,"route_epoch":3}),
        )
        .await;
        let challenge = recv(&mut stream).await;
        assert_eq!(body(&challenge), json!({"method":"admin.challenge"}));
        let vault_id = vault_id_for(data).unwrap();
        let nonce = generate_admin_nonce().unwrap();
        reply(&mut stream, &challenge, FrameType::Response, json!({"result":{
            "vault_id_hex": hex(&vault_id), "key_id_hex": key.key_id().to_hex(), "nonce_hex":hex(&nonce)
        }})).await;
        Self {
            stream,
            vault_id,
            nonce,
        }
    }

    async fn op(&mut self, key: &MasterKey, expected: Value) -> Frame {
        let frame = recv(&mut self.stream).await;
        let request = body(&frame);
        assert_eq!(request["method"], "admin.op");
        let raw = request["params"]["op_body"].as_str().unwrap().as_bytes();
        assert_eq!(serde_json::from_slice::<Value>(raw).unwrap(), expected);
        let tag = AdminMacKey::derive(key).sign(&TranscriptParts {
            vault_id: &self.vault_id,
            key_id: key.key_id(),
            nonce: &self.nonce,
            op_body: raw,
        });
        assert!(request["params"]["tag_hex"] == hex(&tag), "wrong admin MAC");
        frame
    }

    async fn eof(&mut self) {
        assert_eq!(
            self.stream.read(&mut [0]).await.unwrap(),
            0,
            "unexpected follow-up on the route"
        );
    }
}

fn request_op() -> Value {
    json!({"op":"recovery.passkey_phone_request","v":2})
}

fn status_op() -> Value {
    json!({"op":"recovery.passkey_phone_status","v":2,"request_id":REQUEST_ID})
}

fn filed() -> Value {
    json!({"request_id":REQUEST_ID,"recovery_key_id":"example-recovery-key","expires_at_ms":600_000})
}

async fn file_card(listener: &TcpListener, data: &Path, key: &MasterKey) {
    let mut route = Challenged::accept(listener, data, key).await;
    let op = route.op(key, request_op()).await;
    reply(
        &mut route.stream,
        &op,
        FrameType::Response,
        json!({"result":filed()}),
    )
    .await;
}

#[test]
fn passkey_file_requires_phone_and_has_online_help() {
    let rig = Rig::new("args");
    for extra in [&[][..], &["--phone", "--bad"], &["-b"]] {
        let output = cli(Some(&rig.home))
            .args(VERB)
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("--phone"), "{stderr}");
        assert!(stderr.contains("desktop app"), "{stderr}");
    }
    for flag in ["--help", "-h"] {
        let output = cli(Some(&rig.home)).args(VERB).arg(flag).output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains("ck auth recovery-key passkey-file --phone"));
        assert!(help.contains("The vault module must be running"));
        assert!(help.contains("check that it is saved in Files on your phone"));
        assert!(
            help.lines().all(|line| line.chars().count() <= 80),
            "{help}"
        );
    }
    let output = cli(Some(&rig.home))
        .args(["recovery-key", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("passkey-file"));
    assert!(!rig.data.exists());
}

#[tokio::test]
async fn no_live_vault_never_resolves_a_key_or_creates_a_store() {
    let rig = Rig::new("offline");
    fs::create_dir_all(&rig.data).unwrap();
    drop(rig.daemon().await);
    for connection in [None, Some("absent.json"), Some("connection.json")] {
        let mut command = cli(Some(&rig.home));
        command.args(VERB).args(["--phone", "--key-path", ""]);
        // Even an invalid override must not be consulted without a challenge.
        if let Some(path) = connection {
            command.env("SUBC_CONNECTION_FILE", rig.home.join(path));
        }
        assert_output(command.output().unwrap(), 1, "", VAULT_NOT_RUNNING);
        assert_eq!(fs::read_dir(&rig.data).unwrap().count(), 0);
        assert!(!rig.key_path.exists());
    }
    fs::remove_dir(&rig.data).unwrap();
    assert_output(
        rig.routed().output().await.unwrap(),
        1,
        "",
        VAULT_NOT_RUNNING,
    );
    assert!(!rig.data.exists());
}

#[tokio::test]
async fn request_local_failure_does_not_inspect_the_store() {
    let rig = Rig::new("local-failure");
    fs::create_dir_all(&rig.data).unwrap();
    let invalid_sqlite = rig.data.join("store.db");
    fs::write(&invalid_sqlite, b"not SQLite").unwrap();
    let key = MasterKey::generate().unwrap();
    let listener = rig.daemon().await;
    let peer = async {
        Challenged::accept(&listener, &rig.data, &key)
            .await
            .eof()
            .await
    };
    let (output, ()) = tokio::time::timeout(TEST_DEADLINE, async {
        tokio::join!(rig.routed().output(), peer)
    })
    .await
    .unwrap();
    let output = output.unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("error: could not prepare the op on this side (nothing was sent): cannot resolve the master key to authorize this op:"), "{stderr}");
    assert!(stderr.contains("no key source is recorded"), "{stderr}");
    assert_eq!(fs::read(&invalid_sqlite).unwrap(), b"not SQLite");
    assert_eq!(fs::read_dir(&rig.data).unwrap().count(), 1);
}

#[tokio::test]
async fn request_refusal_and_indeterminate_have_distinct_messages_and_exit_codes() {
    for (label, refusal, exit, stderr) in [
        ("refused", Some("phone_unavailable/transient"), 1, "refused: phone_unavailable\n"),
        ("indeterminate", None, 5, "The request may have reached the vault; check your phone before running the command again\n"),
    ] {
        let rig = Rig::new(label);
        let key = rig.provision_key();
        let listener = rig.daemon().await;
        let peer = async {
            let mut route = Challenged::accept(&listener, &rig.data, &key).await;
            let op = route.op(&key, request_op()).await;
            if let Some(reason) = refusal {
                reply(&mut route.stream, &op, FrameType::Error, json!({"code":"admin_refused","message":reason})).await;
            }
        };
        let (output, ()) = tokio::time::timeout(TEST_DEADLINE, async { tokio::join!(rig.routed().output(), peer) }).await.unwrap();
        assert_output(output.unwrap(), exit, "", stderr);
        assert!(!rig.data.join("store.db").exists());
    }
}

enum PollReply {
    Outcome(Value),
    Refusal(&'static str),
    NoLiveModule,
    LocalFailure,
    Indeterminate,
}

#[tokio::test]
async fn terminal_poll_replies_have_the_documented_messages_and_exit_codes() {
    use PollReply::*;

    for (name, response, exit, stdout, stderr) in [
        (
            "sealed",
            Outcome(json!({"outcome":"sealed"})),
            0,
            format!("{APPROVAL}{MADE}"),
            String::new(),
        ),
        (
            "declined",
            Outcome(json!({"outcome":"declined"})),
            40,
            APPROVAL.into(),
            format!("Declined on the phone\n{FALLBACK}\n"),
        ),
        (
            "expired",
            Outcome(json!({"outcome":"expired"})),
            40,
            APPROVAL.into(),
            format!("Expired\n{FALLBACK}\n"),
        ),
        (
            "failed",
            Outcome(json!({"outcome":"failed","code":"recovery_key_changed"})),
            1,
            APPROVAL.into(),
            "The phone request failed: recovery_key_changed\n".into(),
        ),
        (
            "unknown",
            Refusal("request_unknown/permanent"),
            1,
            APPROVAL.into(),
            "The request ended on the vault (restarted or replaced)\n".into(),
        ),
        (
            "poll-refused",
            Refusal("store_error/transient"),
            1,
            APPROVAL.into(),
            LOST.into(),
        ),
        (
            "poll-not-live",
            NoLiveModule,
            1,
            APPROVAL.into(),
            LOST.into(),
        ),
        ("poll-local", LocalFailure, 1, APPROVAL.into(), LOST.into()),
        (
            "poll-unknown-result",
            Indeterminate,
            1,
            APPROVAL.into(),
            LOST.into(),
        ),
    ] {
        let rig = Rig::new(name);
        let key = rig.provision_key();
        let listener = rig.daemon().await;
        let peer = async {
            file_card(&listener, &rig.data, &key).await;
            match response {
                NoLiveModule => {
                    drop(listener.accept().await.unwrap());
                }
                LocalFailure => {
                    let different_key = MasterKey::generate().unwrap();
                    Challenged::accept(&listener, &rig.data, &different_key)
                        .await
                        .eof()
                        .await;
                }
                response => {
                    let mut route = Challenged::accept(&listener, &rig.data, &key).await;
                    let op = route.op(&key, status_op()).await;
                    match response {
                        Outcome(result) => {
                            reply(
                                &mut route.stream,
                                &op,
                                FrameType::Response,
                                json!({"result":result}),
                            )
                            .await
                        }
                        Refusal(reason) => {
                            reply(
                                &mut route.stream,
                                &op,
                                FrameType::Error,
                                json!({"code":"admin_refused","message":reason}),
                            )
                            .await
                        }
                        Indeterminate => (),
                        _ => unreachable!(),
                    }
                }
            }
        };
        let (output, ()) = tokio::time::timeout(TEST_DEADLINE, async {
            tokio::join!(rig.routed().output(), peer)
        })
        .await
        .unwrap();
        assert_output(output.unwrap(), exit, &stdout, &stderr);
        assert!(!rig.data.join("store.db").exists());
    }
}

#[tokio::test]
async fn polls_reuse_the_master_key_resolved_for_the_request() {
    let rig = Rig::new("reuse-key");
    let key = rig.provision_key();
    let listener = rig.daemon().await;
    let peer = async {
        let mut route = Challenged::accept(&listener, &rig.data, &key).await;
        let op = route.op(&key, request_op()).await;
        // Any subsequent key resolution for the same challenge would now fail.
        fs::remove_file(&rig.key_path).unwrap();
        reply(
            &mut route.stream,
            &op,
            FrameType::Response,
            json!({"result":filed()}),
        )
        .await;
        for outcome in ["pending", "sealing", "sealed"] {
            let mut route = Challenged::accept(&listener, &rig.data, &key).await;
            let op = route.op(&key, status_op()).await;
            reply(
                &mut route.stream,
                &op,
                FrameType::Response,
                json!({"result":{"outcome":outcome}}),
            )
            .await;
        }
    };
    let (output, ()) = tokio::time::timeout(TEST_DEADLINE, async {
        tokio::join!(rig.routed().output(), peer)
    })
    .await
    .unwrap();
    assert_output(output.unwrap(), 0, &format!("{APPROVAL}{MADE}"), "");
    assert!(!rig.data.join("store.db").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn ctrl_c_exits_130_without_cancelling_the_card() {
    use rustix::process::{kill_process, Pid, Signal};
    use tokio::io::{AsyncBufReadExt, BufReader};

    for (name, during_status) in [("interrupt-status", true), ("interrupt-sleep", false)] {
        let rig = Rig::new(name);
        let key = rig.provision_key();
        let listener = rig.daemon().await;
        tokio::time::timeout(TEST_DEADLINE, async {
            let mut child = rig
                .routed()
                .stdout(process::Stdio::piped())
                .stderr(process::Stdio::piped())
                .spawn()
                .unwrap();
            let pid = Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap()).unwrap();
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            file_card(&listener, &rig.data, &key).await;
            let mut line = String::new();
            stdout.read_line(&mut line).await.unwrap();
            assert_eq!(line, APPROVAL);
            let mut route = Challenged::accept(&listener, &rig.data, &key).await;
            let op = route.op(&key, status_op()).await;
            if !during_status {
                reply(
                    &mut route.stream,
                    &op,
                    FrameType::Response,
                    json!({"result":{"outcome":"pending"}}),
                )
                .await;
                // The CLI has dropped the completed RPC and will wait before polling again.
                route.eof().await;
            }
            kill_process(pid, Signal::INT).unwrap();
            route.eof().await;
            let output = child.wait_with_output().await.unwrap();
            stdout.read_line(&mut line).await.unwrap();
            assert_eq!(line, APPROVAL, "no second output line after interrupt");
            assert_output(
                output,
                130,
                "",
                "Stopped waiting; the card stays on the phone\n",
            );
        })
        .await
        .unwrap();
    }
}
