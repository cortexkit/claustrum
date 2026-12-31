#![cfg(unix)]

mod common;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[allow(dead_code)]
#[path = "support/recovery_create.rs"]
mod recovery_create;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_store::open_sqlite;
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    admin_auth::{generate_admin_nonce, AdminMacKey, TranscriptParts},
    recovery::{self, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{self, KeySource},
    secret::Secret,
    store::EncryptedStore,
    vault_id_for, MasterKey, MODULE_ID,
};
use recovery_create::{request, Daemon, Vault};
use serde_json::{json, Value};
use std::{
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{self, ExitStatus},
    time::Duration,
};
use subc_protocol::{Frame, FrameType};
use subc_transport::{
    authenticate_server, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

const PREPARE: &str = "recovery.key_create_prepare";
const FILE: &str = "recovery.password_file_create";
const CONFIRM: &str = "recovery.key_create_confirm";
const STATUS: &str = "admin.status";
const REQUEST: &str = "b7aeb7aeb7aeb7aeb7aeb7aeb7aeb7ae";
const PASSWORD: &str = "synthetic file password";
const WAITING: &str = "waiting for you to verify it's you";
const SAME_KEY: &str = "Use the same key? [Y/n] ";
const CONNECTION_KEY: [u8; 32] = [9; 32];
const DAEMON_ID: [u8; 16] = [4; 16];
const DEADLINE: Duration = Duration::from_secs(30);

struct Rig {
    vault: Vault,
    key: MasterKey,
    destination: PathBuf,
    listener: TcpListener,
}

impl Rig {
    async fn new(label: &str) -> Self {
        let mut vault = Vault::new(label);
        vault.config.data_dir = vault
            .root
            .canonicalize()
            .unwrap()
            .join("share/cortexkit/claustrum");
        let key = resolver::bootstrap(&vault.config).unwrap();
        let sqlite =
            credentials_core::test_support::open_ready_sqlite(&vault.descriptor()).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        drop(EncryptedStore::open(sqlite, key).unwrap());
        let key = resolver::resolve(&vault.config, None).unwrap();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        fs::create_dir(vault.root.join("tmp")).unwrap();
        connection_file::write_atomic(
            vault.root.join("tmp/subc-connection.json"),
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
        let destination = vault
            .root
            .canonicalize()
            .unwrap()
            .join("recovery-copy.ckrec");
        Self {
            vault,
            key,
            destination,
            listener,
        }
    }

    fn hold_lease(&self) -> EncryptedStore {
        let key = resolver::resolve(&self.vault.config, None).unwrap();
        EncryptedStore::open(open_sqlite(&self.vault.descriptor()).unwrap(), key).unwrap()
    }

    fn cli(&self, args: &[&str]) -> process::Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        isolated_cli::isolate_in(&mut command, &self.vault.root);
        command.env("XDG_RUNTIME_DIR", self.vault.root.join("tmp"));
        let KeySource::OperatorPath { path } = &self.vault.config.source else {
            unreachable!()
        };
        command.args(args).arg("--key-path").arg(path);
        command
    }

    fn file_cli(&self, verb: &str) -> process::Command {
        let mut command = self.cli(&["recovery-key", verb, "--json"]);
        command.arg("--to").arg(&self.destination);
        command
    }
}

#[derive(Clone, Copy)]
enum Ui {
    FilePassword,
    Words,
    /// Answer the question about the key of the other computers.
    SecondKey(&'static str),
    Piped,
}

struct Output {
    status: ExitStatus,
    stdout: Vec<u8>,
    terminal: Secret<String>,
}

impl Output {
    fn assert_exit(&self, expected: i32) {
        assert_eq!(
            self.status.code(),
            Some(expected),
            "unexpected recovery CLI exit"
        );
    }

    fn saw(&self, text: &str) -> bool {
        self.terminal.expose().contains(text)
    }

    fn assert_receipt(&self, id: &str, path: &Path) {
        self.assert_exit(0);
        let path = serde_json::to_string(path).unwrap();
        let receipt = format!("{{\"recovery_key_id\":\"{id}\",\"path\":{path}}}\n");
        assert!(
            self.stdout == receipt.as_bytes(),
            "unexpected recovery receipt"
        );
        assert!(!self.saw(PASSWORD), "the terminal echoed the password");
        assert!(!self.saw("24 words"), "file mode displayed words");
        assert_eq!(self.terminal.expose().matches(WAITING).count(), 1);
    }
}

async fn run(command: process::Command, ui: Ui) -> Output {
    if matches!(ui, Ui::Piped) {
        let output = timeout(
            DEADLINE,
            tokio::process::Command::from(command)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("piped CLI hung")
        .unwrap();
        return Output {
            status: output.status,
            stdout: output.stdout,
            terminal: Secret::new(String::from_utf8(output.stderr).unwrap()),
        };
    }
    tokio::task::spawn_blocking(move || {
        let (status, screen, stdout) = match ui {
            Ui::FilePassword => {
                let answer = Secret::new(format!("{PASSWORD}\n"));
                terminal_cli::run_with_stdout(
                    command,
                    &[
                        (
                            "Recovery export password (hidden)",
                            answer.expose().as_bytes(),
                            true,
                        ),
                        (
                            "Confirm recovery export password (hidden)",
                            answer.expose().as_bytes(),
                            true,
                        ),
                    ],
                    DEADLINE,
                )
            }
            Ui::Words => {
                let (status, screen) = terminal_cli::run(command, &[]);
                (status, screen, Vec::new())
            }
            Ui::SecondKey(answer) => {
                let (status, screen) =
                    terminal_cli::run(command, &[(SAME_KEY, answer.as_bytes(), false)]);
                (status, screen, Vec::new())
            }
            Ui::Piped => unreachable!(),
        };
        Output {
            status,
            stdout,
            terminal: Secret::new(screen),
        }
    })
    .await
    .unwrap()
}

async fn receive(stream: &mut TcpStream) -> Frame {
    read_frame(stream)
        .await
        .unwrap()
        .expect("CLI closed the route before sending the expected frame")
}

async fn respond(stream: &mut TcpStream, to: &Frame, kind: FrameType, body: Value) {
    let frame = Frame::build(
        kind,
        to.header.flags,
        to.header.channel,
        to.header.epoch,
        to.header.corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn open_route(mut stream: TcpStream, channel: u16) -> TcpStream {
    authenticate_server(&mut stream, &CONNECTION_KEY, &DAEMON_ID, "test", DEADLINE)
        .await
        .unwrap();
    let catalog = receive(&mut stream).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&catalog.body).unwrap(),
        json!({"op":"catalog.list"})
    );
    respond(
        &mut stream,
        &catalog,
        FrameType::Response,
        json!({"modules":[{"module_id":MODULE_ID,"state":"running"}]}),
    )
    .await;
    let route = receive(&mut stream).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&route.body).unwrap()["op"],
        "route.open"
    );
    respond(
        &mut stream,
        &route,
        FrameType::Response,
        json!({"route_channel":channel,"route_epoch":1}),
    )
    .await;
    stream
}

enum Answer {
    Success(Value),
    Refusal(String),
    Lost,
}

struct Step {
    op: Value,
    answer: Answer,
    before_reply: Option<Box<dyn FnOnce()>>,
}

impl Step {
    fn new(op: Value, answer: Answer) -> Self {
        Self {
            op,
            answer,
            before_reply: None,
        }
    }

    fn success(op: Value, value: Value) -> Self {
        Self::new(op, Answer::Success(value))
    }
}

async fn challenge(stream: &mut TcpStream, vault_id: &[u8; 32], key: &MasterKey) -> [u8; 32] {
    let request = receive(stream).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        json!({"method":"admin.challenge"})
    );
    let nonce = generate_admin_nonce().unwrap();
    respond(stream, &request, FrameType::Response, json!({"result": {
        "vault_id_hex": hex(vault_id), "key_id_hex": key.key_id().to_hex(), "nonce_hex":hex(&nonce)
    }})).await;
    nonce
}

async fn script(rig: &Rig, command: process::Command, ui: Ui, steps: Vec<Step>) -> Output {
    let cli = run(command, ui);
    tokio::pin!(cli);
    let serve = async {
        let vault_id = vault_id_for(&rig.vault.config.data_dir).unwrap();
        for step in steps {
            let (socket, _) = rig.listener.accept().await.unwrap();
            let mut stream = open_route(socket, 7).await;
            let nonce = challenge(&mut stream, &vault_id, &rig.key).await;
            let frame = receive(&mut stream).await;
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            let raw = body["params"]["op_body"].as_str().unwrap().as_bytes();
            let actual: Value = serde_json::from_slice(raw).unwrap();
            assert_eq!(
                actual["op"], step.op["op"],
                "unexpected operation (possibly a repeated confirm)"
            );
            assert!(actual == step.op, "wrong fields in {}", step.op["op"]);
            let tag = AdminMacKey::derive(&rig.key).sign(&TranscriptParts {
                vault_id: &vault_id,
                key_id: rig.key.key_id(),
                nonce: &nonce,
                op_body: raw,
            });
            assert_eq!(body["method"], "admin.op");
            assert_eq!(body["params"]["tag_hex"], hex(&tag));
            if let Some(before) = step.before_reply {
                before();
            }
            let lost = matches!(step.answer, Answer::Lost);
            match step.answer {
                Answer::Success(value) => {
                    respond(
                        &mut stream,
                        &frame,
                        FrameType::Response,
                        json!({"result":value}),
                    )
                    .await
                }
                Answer::Refusal(message) => {
                    respond(
                        &mut stream,
                        &frame,
                        FrameType::Error,
                        json!({"code":"admin_refused","message":message}),
                    )
                    .await
                }
                Answer::Lost => (),
            }
            if !lost {
                assert!(
                    read_frame(&mut stream).await.unwrap().is_none(),
                    "unexpected second op on the same route"
                );
            }
        }
        assert!(
            rig.listener.accept().await.is_err(),
            "unexpected additional admin route"
        );
    };
    timeout(DEADLINE, async {
        tokio::select! {
            biased;
            () = serve => panic!("the route script must wait until the CLI exits"),
            output = &mut cli => output,
        }
    })
    .await
    .expect("online CLI or responder hung")
}

fn prepare(replace: bool) -> Value {
    json!({"op":PREPARE,"v":2,"replace":replace})
}

fn prepared(id: &str) -> Value {
    json!({"request_id":REQUEST,"recovery_key_id":id,"expires_at_ms":600_000})
}

fn file_op(create: bool) -> Value {
    let mut op = json!({"op":FILE,"v":2,"password":PASSWORD});
    if create {
        op["create_request_id"] = json!(REQUEST);
    }
    op
}

fn file_reply(id: &str, bytes: &[u8]) -> Value {
    json!({"recovery_key_id":id,"file_b64url":URL_SAFE_NO_PAD.encode(bytes),"file_name":"ignored.ckrec"})
}

fn confirm(id: &str) -> Value {
    json!({"op":CONFIRM,"v":2,"request_id":REQUEST,"recovery_key_id":id})
}

fn status(id: Option<&str>, pending: bool, unreadable: bool) -> Value {
    json!({"recovery_key_id":id,"recovery_change_pending":pending,"recovery_key_unreadable":unreadable})
}

fn status_op() -> Value {
    json!({"op":STATUS,"v":1})
}

fn sample_file(key: &RecoveryKey) -> Vec<u8> {
    recovery::seal_export_file(key, &Secret::new(PASSWORD.into()))
        .unwrap()
        .to_vec()
}

#[tokio::test]
async fn recovery_online_confirm_is_sent_once_and_settled_using_live_status() {
    let rig = Rig::new("recovery-online-confirm").await;
    let _lease = rig.hold_lease();
    let key = RecoveryKey::new([1; 32]);
    let id = recovery::recovery_key_id(&key);
    let file = sample_file(&key);
    let old = "4".repeat(32);
    let refused = || Answer::Refusal("request_unknown/permanent".into());
    for (confirm_answer, status_answer, exit) in [
        (
            refused(),
            Answer::Success(status(Some(&old), false, false)),
            43,
        ),
        (refused(), Answer::Success(status(None, false, false)), 43),
        (refused(), Answer::Success(status(None, false, true)), 45),
        (
            refused(),
            Answer::Success(
                json!({"recovery_change_pending":false,"recovery_key_unreadable":false}),
            ),
            45,
        ),
        (
            Answer::Refusal("recovery_change_unfinished/transient".into()),
            Answer::Success(status(Some(&old), true, false)),
            45,
        ),
        (
            Answer::Lost,
            Answer::Success(status(Some(&old), false, false)),
            45,
        ),
        (
            Answer::Lost,
            Answer::Success(status(Some(&id), false, false)),
            0,
        ),
        (
            refused(),
            Answer::Success(status(Some(&id), true, false)),
            0,
        ),
        (
            Answer::Success(json!({"recovery_key_id":old})),
            Answer::Success(status(None, false, false)),
            45,
        ),
        (
            Answer::Success(json!({})),
            Answer::Success(status(Some(&id), true, false)),
            0,
        ),
        (refused(), Answer::Lost, 45),
    ] {
        let destination = rig.destination.clone();
        let mut confirm = Step::new(confirm(&id), confirm_answer);
        confirm.before_reply = Some(Box::new(move || {
            assert!(
                destination.is_file(),
                "confirm arrived before the file was saved"
            );
        }));
        let output = script(
            &rig,
            rig.file_cli("create"),
            Ui::FilePassword,
            vec![
                Step::success(prepare(false), prepared(&id)),
                Step::success(file_op(true), file_reply(&id, &file)),
                confirm,
                Step::new(status_op(), status_answer),
            ],
        )
        .await;
        output.assert_exit(exit);
        assert!(fs::read(&rig.destination).unwrap() == file);
        assert_eq!(output.saw("can be deleted"), exit == 43);
        assert_eq!(
            output.saw("Stop the vault and wait for it to exit"),
            exit == 45
        );
        if exit == 0 {
            output.assert_receipt(&id, &rig.destination);
        } else {
            assert!(output.stdout.is_empty());
        }
        fs::remove_file(&rig.destination).unwrap();
    }
}

#[tokio::test]
async fn recovery_online_words_are_reencoded_and_shown_only_for_the_checked_id() {
    let rig = Rig::new("recovery-online-words").await;
    let _lease = rig.hold_lease();
    let key = RecoveryKey::new([2; 32]);
    let id = recovery::recovery_key_id(&key);
    let canonical = recovery::encode_words(&key);
    let mut reply = prepared(&id);
    reply["words"] = json!(format!("\t{}\r ", canonical.expose().replace(' ', " \t ")));
    let args = ["recovery-key", "create", "--format", "lines"];
    let output = script(
        &rig,
        rig.cli(&args),
        Ui::Words,
        vec![
            Step::success(prepare(false), reply),
            Step::success(confirm(&id), json!({"recovery_key_id":id})),
        ],
    )
    .await;
    output.assert_exit(0);
    assert!(
        output
            .terminal
            .expose()
            .lines()
            .any(|line| line == canonical.expose()),
        "expected canonical recovery words on one terminal line"
    );
    assert!(output.saw(&format!("done {id}")));

    let other = recovery::encode_words(&RecoveryKey::new([3; 32]));
    let mut reply = prepared(&id);
    reply["words"] = json!(other.expose());
    let output = script(
        &rig,
        rig.cli(&args),
        Ui::Words,
        vec![Step::success(prepare(false), reply)],
    )
    .await;
    output.assert_exit(1);
    assert_create_unusable(&output);
    assert!(
        !output.saw(other.expose()),
        "unexpected recovery words on failure"
    );
}

#[tokio::test]
async fn recovery_online_words_are_kept_only_when_confirm_is_unknown_or_succeeds() {
    let rig = Rig::new("recovery-online-words-outcome").await;
    let _lease = rig.hold_lease();
    let key = RecoveryKey::new([2; 32]);
    let id = recovery::recovery_key_id(&key);
    let canonical = recovery::encode_words(&key);
    let mut reply = prepared(&id);
    reply["words"] = json!(canonical.expose());
    for (answer, exit, hint) in [
        (
            Answer::Refusal("request_unknown/permanent".into()),
            43,
            "Discard these words",
        ),
        (Answer::Lost, 45, "Keep these words"),
    ] {
        let output = script(
            &rig,
            rig.cli(&["recovery-key", "create"]),
            Ui::Words,
            vec![
                // A person is asked first if the other computers have a key. These have none.
                Step::success(status_op(), status(None, false, false)),
                Step::success(prepare(false), reply.clone()),
                Step::new(confirm(&id), answer),
                Step::success(status_op(), status(None, false, false)),
            ],
        )
        .await;
        output.assert_exit(exit);
        assert!(output.saw("Your recovery key: 24 words"));
        assert!(output.saw(hint));
        assert!(!output.saw("Saved."));
        assert!(!output.saw("Throw these words away"));
    }
}

fn status_with_fleet(fleet: &str) -> Value {
    let mut status = status(None, false, false);
    status["fleet_recovery_key_id"] = json!(fleet);
    status
}

#[tokio::test]
async fn a_second_recovery_key_is_made_only_after_a_no_to_the_same_key() {
    let rig = Rig::new("recovery-online-second-key").await;
    let _lease = rig.hold_lease();
    let fleet = "c".repeat(32);
    let import = format!("ck auth recovery-key import --expect-id {fleet}");
    // Enter keeps the default, and so does a yes. The script allows no other op than the
    // status, so the vault was never asked to make a key.
    for answer in ["\n", "y\n"] {
        let output = script(
            &rig,
            rig.cli(&["recovery-key", "create"]),
            Ui::SecondKey(answer),
            vec![Step::success(status_op(), status_with_fleet(&fleet))],
        )
        .await;
        output.assert_exit(1);
        assert!(output.saw(&format!(
            "Your other computers have a recovery key (ID {fleet})."
        )));
        assert!(output
            .saw("With a second key you have two papers, and each opens only its own computer."));
        assert!(output.saw("No new key was made."));
        assert!(output.saw(&import));
        assert!(!output.saw(WAITING));
    }

    let key = RecoveryKey::new([2; 32]);
    let id = recovery::recovery_key_id(&key);
    let mut reply = prepared(&id);
    reply["words"] = json!(recovery::encode_words(&key).expose());
    reply["fleet_recovery_key_id"] = json!(fleet);
    let output = script(
        &rig,
        rig.cli(&["recovery-key", "create"]),
        Ui::SecondKey("n\n"),
        vec![
            Step::success(status_op(), status_with_fleet(&fleet)),
            Step::success(prepare(false), reply),
            Step::success(confirm(&id), json!({"recovery_key_id":id})),
        ],
    )
    .await;
    output.assert_exit(0);
    assert!(output.saw("Saved. These words now recover this vault's key."));
    assert!(!output.saw("You have two keys now"), "said twice");
}

#[tokio::test]
async fn scripts_get_no_question_about_a_second_key_but_are_told_about_it() {
    let rig = Rig::new("recovery-online-second-key-script").await;
    let _lease = rig.hold_lease();
    let fleet = "c".repeat(32);
    let key = RecoveryKey::new([2; 32]);
    let id = recovery::recovery_key_id(&key);
    let mut with_words = prepared(&id);
    with_words["words"] = json!(recovery::encode_words(&key).expose());
    with_words["fleet_recovery_key_id"] = json!(fleet);
    let mut for_file = prepared(&id);
    for_file["fleet_recovery_key_id"] = json!(fleet);

    let lines = script(
        &rig,
        rig.cli(&["recovery-key", "create", "--format", "lines"]),
        Ui::Words,
        vec![
            Step::success(prepare(false), with_words),
            Step::success(confirm(&id), json!({"recovery_key_id":id})),
        ],
    )
    .await;
    lines.assert_exit(0);
    let json_form = script(
        &rig,
        rig.file_cli("create"),
        Ui::FilePassword,
        vec![
            Step::success(prepare(false), for_file),
            Step::success(file_op(true), file_reply(&id, &sample_file(&key))),
            Step::success(confirm(&id), json!({"recovery_key_id":id})),
        ],
    )
    .await;
    json_form.assert_receipt(&id, &rig.destination);
    for output in [&lines, &json_form] {
        assert!(!output.saw(SAME_KEY));
        assert!(output.saw(&format!(
            "Your other computers have another recovery key (ID {fleet})."
        )));
        assert!(output.saw(&format!(
            "ck auth recovery-key import --replace --expect-id {fleet}"
        )));
    }
}

#[tokio::test]
async fn a_replacement_says_that_the_other_computers_keep_the_earlier_key() {
    let rig = Rig::new("recovery-online-replace-fleet").await;
    let _lease = rig.hold_lease();
    let fleet = "c".repeat(32);
    let key = RecoveryKey::new([2; 32]);
    let id = recovery::recovery_key_id(&key);
    let mut reply = prepared(&id);
    reply["words"] = json!(recovery::encode_words(&key).expose());
    reply["fleet_recovery_key_id"] = json!(fleet);
    let output = script(
        &rig,
        rig.cli(&["recovery-key", "create", "--replace"]),
        Ui::Words,
        vec![
            Step::success(prepare(true), reply),
            Step::success(confirm(&id), json!({"recovery_key_id":id})),
        ],
    )
    .await;
    output.assert_exit(0);
    let screen = output.terminal.expose();
    let saved = screen.find("These words replace your old recovery key.");
    let others = screen.find(&format!(
        "Your other computers still keep the recovery key with the ID {fleet}."
    ));
    assert!(saved.is_some() && saved < others);
    assert!(output.saw(&format!(
        "ck auth recovery-key import --replace --expect-id {id}"
    )));
}

fn assert_create_unusable(output: &Output) {
    output.assert_exit(1);
    assert!(output.saw("the vault's reply could not be used; no new recovery key was kept"));
    assert!(!output.saw("recovery key id"));
    assert!(output.stdout.is_empty());
}

#[tokio::test]
async fn recovery_online_unusable_replies_leave_no_file_and_never_confirm() {
    let rig = Rig::new("recovery-online-malformed").await;
    let _lease = rig.hold_lease();
    let key = RecoveryKey::new([1; 32]);
    let other_key = RecoveryKey::new([3; 32]);
    let id = recovery::recovery_key_id(&key);
    let other_id = recovery::recovery_key_id(&other_key);
    let file = sample_file(&key);
    let other_file = sample_file(&other_key);
    let output = script(
        &rig,
        rig.file_cli("create"),
        Ui::FilePassword,
        vec![Step::success(
            prepare(false),
            json!({"request_id":"BAD","recovery_key_id":id}),
        )],
    )
    .await;
    assert_create_unusable(&output);
    assert!(!rig.destination.exists());

    for reply in [
        file_reply(&other_id, &file),
        json!({"file_b64url":URL_SAFE_NO_PAD.encode(&file)}),
        json!({"recovery_key_id":id,"file_b64url":"!!!"}),
        file_reply(&id, b"not an export"),
        file_reply(&id, &other_file),
    ] {
        let output = script(
            &rig,
            rig.file_cli("create"),
            Ui::FilePassword,
            vec![
                Step::success(prepare(false), prepared(&id)),
                Step::success(file_op(true), reply),
            ],
        )
        .await;
        assert_create_unusable(&output);
        assert!(!rig.destination.exists());
    }
    for reply in [json!({}), file_reply(&id, &other_file)] {
        let output = script(
            &rig,
            rig.file_cli("export"),
            Ui::FilePassword,
            vec![Step::success(file_op(false), reply)],
        )
        .await;
        output.assert_exit(1);
        assert!(output.saw("the vault's reply could not be used; no file was written"));
        assert!(output.stdout.is_empty());
        assert!(!rig.destination.exists());
    }
}

#[tokio::test]
async fn recovery_online_approval_unavailable_always_exits_eight_and_says_to_stop() {
    let rig = Rig::new("recovery-online-approval-unavailable").await;
    let _lease = rig.hold_lease();
    for reason in [
        "unsupported_platform",
        "no_presence",
        "operator_prompt_setup_required",
        "provider_error",
        "root_user",
        "route_closed",
    ] {
        let output = script(
            &rig,
            rig.file_cli("export"),
            Ui::FilePassword,
            vec![Step::new(
                file_op(false),
                Answer::Refusal(format!("approval_unavailable/transient: reason={reason}")),
            )],
        )
        .await;
        output.assert_exit(8);
        assert!(output.saw(&format!("refused: approval_unavailable ({reason})")));
        assert!(output.saw("Stop the vault and run the command again."));
        assert_ne!(output.terminal.expose().matches(WAITING).count(), 0);
        assert!(output.stdout.is_empty());
        assert!(!rig.destination.exists());
    }
}

#[tokio::test]
async fn a_refusal_that_the_person_chose_never_says_to_stop_the_vault() {
    let rig = Rig::new("recovery-online-app-only").await;
    let _lease = rig.hold_lease();
    for (message, exit) in [
        ("approval_unavailable/transient: reason=app_only", 8),
        ("approval_declined/permanent: reason=person", 7),
    ] {
        for (verb, op) in [("create", prepare(false)), ("export", file_op(false))] {
            let output = script(
                &rig,
                rig.file_cli(verb),
                Ui::FilePassword,
                vec![Step::new(op, Answer::Refusal(message.into()))],
            )
            .await;
            output.assert_exit(exit);
            assert!(!output.saw("Stop the vault"), "{verb}: {message}");
            assert_eq!(
                output.saw(
                    "At the safety level Locked, only the Alfonso app can make this change. \
                     If Alfonso doesn't offer it, lower the safety level there first."
                ),
                exit == 8,
                "{verb}: {message}"
            );
            assert!(!rig.destination.exists());
        }
    }
}

#[tokio::test]
async fn an_existing_recovery_key_is_named_before_anybody_is_asked() {
    let rig = Rig::new("recovery-online-key-exists").await;
    let store = rig.hold_lease();
    let key = RecoveryKey::new([0x53; 32]);
    store
        .stage_recovery_key(RecoveryChange::Imported, &key)
        .unwrap();
    store
        .publish_recovery_wrap(&rig.vault.config.data_dir, &key)
        .unwrap();
    store
        .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
        .unwrap();
    let output = rig
        .cli(&["recovery-key", "create"])
        .arg("--to")
        .arg(&rig.destination)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(11));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "refused: recovery_key_exists\nThis vault already has a recovery key. If you lost the \
         words, make a new one:\n    ck auth recovery-key create --replace\n"
    );
    assert!(output.stdout.is_empty());
}

#[tokio::test]
async fn a_recovery_question_that_nobody_answered_in_time_is_asked_again() {
    let rig = Rig::new("recovery-online-approval-timeout").await;
    let _lease = rig.hold_lease();
    let output = script(
        &rig,
        rig.file_cli("export"),
        Ui::FilePassword,
        vec![Step::new(
            file_op(false),
            Answer::Refusal("approval_unavailable/transient: reason=timeout".into()),
        )],
    )
    .await;
    output.assert_exit(8);
    assert!(output.saw("Nobody answered in time. Run the command again."));
    assert!(!output.saw("Stop the vault"));
}

#[tokio::test]
async fn recovery_online_refusals_keep_their_exit_and_never_fall_back_offline() {
    let rig = Rig::new("recovery-online-refusal").await;
    let _lease = rig.hold_lease();
    for (message, exit, expected) in [
        ("approval_declined/permanent: reason=person", 7, "refused: approval_declined"),
        ("approval_declined/permanent: reason=backoff", 7, "refused: approval_declined"),
        ("recovery_busy/transient", 42, "refused: recovery_busy"),
        ("request_unknown/permanent", 43, "refused: request_unknown"),
        ("file_limit_reached/permanent", 44, "refused: file_limit_reached"),
        ("recovery_key_changed/permanent", 48, "refused: recovery_key_changed"),
        ("invalid_params/permanent", 1, "the vault refused this: invalid_params/permanent"),
        ("store_error/transient", 1, "the vault refused this: store_error/transient"),
        ("admin op body not decodable: unknown variant `recovery.password_file_create`, expected ...", 47, "refused: vault_too_old"),
        ("admin op body not decodable: unknown variant `another.op`, expected ...", 1, "the vault refused this:"),
        ("unsupported admin op schema version/variant pairing 2", 1, "the vault refused this:"),
    ] {
        let output = script(&rig, rig.file_cli("export"), Ui::FilePassword, vec![
            Step::new(file_op(false), Answer::Refusal(message.into())),
        ]).await;
        output.assert_exit(exit);
        assert!(output.saw(expected), "missing refusal for {message}");
        assert!(output.stdout.is_empty());
        assert!(!rig.destination.exists());
    }
    let mut command = rig.file_cli("create");
    command.arg("--replace");
    let output = script(
        &rig,
        command,
        Ui::FilePassword,
        vec![Step::new(
            prepare(true),
            Answer::Refusal("no_recovery_key/permanent".into()),
        )],
    )
    .await;
    output.assert_exit(12);
    assert!(output.saw("refused: no_recovery_key"));
    assert!(!rig.destination.exists());
}

#[tokio::test]
async fn recovery_online_lost_prepare_and_export_replies_keep_no_copy() {
    let rig = Rig::new("recovery-online-lost").await;
    let _lease = rig.hold_lease();
    for (verb, op, hint) in [
        (
            "create",
            prepare(false),
            "no new recovery key was kept by this command and no file was written",
        ),
        (
            "export",
            file_op(false),
            "a RecoveryKeyExported audit row may have been recorded",
        ),
    ] {
        let output = script(
            &rig,
            rig.file_cli(verb),
            Ui::FilePassword,
            vec![Step::new(op, Answer::Lost)],
        )
        .await;
        output.assert_exit(45);
        assert!(output.saw(hint));
        assert!(output.stdout.is_empty());
        assert!(!rig.destination.exists());
    }
}

#[tokio::test]
async fn recovery_online_destination_failure_after_file_reply_sends_no_confirm() {
    let mut rig = Rig::new("recovery-online-write-failure").await;
    let store = rig.hold_lease();
    let parent = rig.vault.root.join("out");
    let moved = rig.vault.root.join("moved");
    fs::create_dir(&parent).unwrap();
    rig.destination = parent.join("key.ckrec");
    let key = RecoveryKey::new([1; 32]);
    let id = recovery::recovery_key_id(&key);
    let mut file = Step::success(file_op(true), file_reply(&id, &sample_file(&key)));
    file.before_reply = Some(Box::new(move || {
        fs::rename(&parent, &moved).unwrap();
        fs::File::create(parent).unwrap();
    }));
    let output = script(
        &rig,
        rig.file_cli("create"),
        Ui::FilePassword,
        vec![Step::success(prepare(false), prepared(&id)), file],
    )
    .await;
    output.assert_exit(27);
    assert!(output.saw("no new recovery key was kept"));
    assert!(!rig.destination.exists());
    assert!(!rig.vault.root.join("moved/key.ckrec").exists());
    assert!(store.read_audit(None).unwrap().is_empty());
}

#[tokio::test]
async fn recovery_online_path_checks_precede_any_route_open() {
    let rig = Rig::new("recovery-online-path-choice").await;
    for (running, args, exit, hint) in [
        (false, &[][..], 10, "needs_terminal"),
        (true, &[][..], 10, "needs_terminal"),
        (true, &["--json"][..], 1, "--json requires --to"),
        (
            true,
            &["--format", "lines", "--to", "unused"][..],
            1,
            "--format cannot be used with --to",
        ),
        (
            true,
            &["--discard-pending"][..],
            1,
            "--discard-pending requires --replace",
        ),
    ] {
        let _lease = running.then(|| rig.hold_lease());
        let mut command = rig.cli(&["recovery-key", "create"]);
        command.args(args);
        let output = script(&rig, command, Ui::Piped, vec![]).await;
        output.assert_exit(exit);
        assert!(output.saw(hint));
        assert!(output.stdout.is_empty());
    }
    let _lease = rig.hold_lease();
    for (verb, flags, exit, hint) in [
        ("create", &[][..], 3, "--subc"),
        ("export", &[][..], 3, "--subc"),
        (
            "create",
            &["--replace", "--discard-pending"][..],
            46,
            "discard_pending_needs_stopped_vault",
        ),
    ] {
        let mut command = rig.file_cli(verb);
        command
            .arg("--data-dir")
            .arg(&rig.vault.config.data_dir)
            .args(flags);
        let output = script(&rig, command, Ui::Piped, vec![]).await;
        output.assert_exit(exit);
        assert!(output.saw(hint));
    }
    fs::write(&rig.destination, b"existing copy").unwrap();
    for verb in ["create", "export"] {
        let output = script(&rig, rig.file_cli(verb), Ui::Piped, vec![]).await;
        output.assert_exit(22);
        assert!(!output.saw(WAITING));
        assert_eq!(fs::read(&rig.destination).unwrap(), b"existing copy");
    }
}

#[tokio::test]
async fn recovery_online_does_not_send_an_op_to_another_vault() {
    let rig = Rig::new("recovery-online-other-vault").await;
    let _lease = rig.hold_lease();
    let mut command = rig.file_cli("create");
    command
        .arg("--data-dir")
        .arg(&rig.vault.config.data_dir)
        .arg("--subc")
        .arg(rig.vault.root.join("tmp/subc-connection.json"));
    let serve = async {
        let (socket, _) = rig.listener.accept().await.unwrap();
        let mut stream = open_route(socket, 7).await;
        challenge(&mut stream, &[5; 32], &rig.key).await;
        assert!(
            read_frame(&mut stream).await.unwrap().is_none(),
            "CLI signed an op for another vault"
        );
    };
    let (output, ()) = timeout(DEADLINE, async {
        tokio::join!(run(command, Ui::FilePassword), serve)
    })
    .await
    .unwrap();
    output.assert_exit(1);
    assert!(output.saw("vault-id mismatch"));
    assert!(!rig.destination.exists());
}

struct Relayed {
    stream: TcpStream,
    request: Frame,
    reply: Frame,
}

impl Relayed {
    async fn forward(mut self) {
        forward_frame(&mut self.stream, &self.request, self.reply).await;
    }

    fn result(&self) -> Value {
        assert_eq!(self.reply.header.ty, FrameType::Response);
        serde_json::from_slice::<Value>(&self.reply.body).unwrap()["result"].take()
    }
}

async fn forward_frame(stream: &mut TcpStream, request: &Frame, reply: Frame) {
    let reply = Frame::build(
        reply.header.ty,
        request.header.flags,
        request.header.channel,
        request.header.epoch,
        request.header.corr,
        reply.body,
    )
    .unwrap();
    write_frame(stream, &reply).await.unwrap();
}

async fn relay(
    rig: &Rig,
    daemon: &mut Daemon,
    channel: u16,
    op_name: &str,
    check: impl FnOnce(&Value),
    summary: Option<&str>,
) -> Relayed {
    let (socket, _) = rig.listener.accept().await.unwrap();
    let route = daemon.bind(channel, false).await;
    let mut stream = open_route(socket, channel).await;
    let challenge = receive(&mut stream).await;
    let reply = daemon.call(route, &challenge.body).await;
    forward_frame(&mut stream, &challenge, reply).await;

    let request = receive(&mut stream).await;
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    let op: Value = serde_json::from_str(body["params"]["op_body"].as_str().unwrap()).unwrap();
    assert_eq!(op["op"], op_name);
    check(&op);
    let corr = daemon.send(route, &request.body).await;
    if let Some(summary) = summary {
        let prompt = daemon.read_prompt_with_summary(route, summary).await;
        daemon.approve(prompt).await;
    }
    let reply = daemon.reply(route, corr).await;
    Relayed {
        stream,
        request,
        reply,
    }
}

#[tokio::test]
async fn recovery_status_coverage_agrees_across_live_surfaces_and_restart() {
    use recovery::{
        lock_entry::LockEntry,
        lock_row::{LockSetActor, LockVerdict, LockVerdictReason},
    };

    let rig = Rig::new("recovery-status-coverage").await;
    let account = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let entry = |marker| {
        LockEntry::build(account, &RecoveryKey::new([marker; 32]), None, None)
            .unwrap()
            .validate(account)
            .unwrap()
    };
    let accepted = entry(0x71);
    let waiting = entry(0x72);
    {
        let store = rig.hold_lease();
        store
            .accept_recovery_lock(&rig.vault.config.data_dir, &accepted, LockSetActor::Engram)
            .unwrap();
        let mut row = store.read_recovery_lock().unwrap().unwrap();
        row.waiting = Some(waiting.entry().clone());
        row.verdict = Some(LockVerdict {
            entry_sha256: waiting.link().body_sha256,
            reason: LockVerdictReason::EntryWaits,
        });
        store.write_recovery_lock(&row).unwrap();
    }
    for _ in 0..2 {
        let mut daemon = Daemon::start(&rig.vault).await;
        let desktop = daemon.bind(7, true).await;
        let frame = daemon
            .call(desktop, &request("recovery.status", json!({})))
            .await;
        let desktop: Value = serde_json::from_slice(&frame.body).unwrap();
        let admin = async {
            let reply = relay(
                &rig,
                &mut daemon,
                8,
                STATUS,
                |op| assert_eq!(op, &status_op()),
                None,
            )
            .await;
            let result = reply.result();
            reply.forward().await;
            // Status asks for transfer progress on a separate route after admin.status.
            relay(
                &rig,
                &mut daemon,
                9,
                "recovery.transfer_status",
                |_| {},
                None,
            )
            .await
            .forward()
            .await;
            result
        };
        let (output, admin) = timeout(DEADLINE, async {
            tokio::join!(run(rig.cli(&["status", "--json"]), Ui::Piped), admin)
        })
        .await
        .expect("status did not finish");
        output.assert_exit(0);
        let cli: Value = serde_json::from_slice(&output.stdout).unwrap();
        for report in [&desktop["result"], &admin, &cli] {
            assert_eq!(
                report["recovery_opens_with"],
                json!([accepted.recovery_key_id()])
            );
            assert_eq!(report["recovery_lock"], "needs_person");
            assert_eq!(
                report["recovery_lock_waiting"],
                json!({
                    "recovery_key_id": waiting.recovery_key_id(),
                    "entry_sha256": waiting.link().body_sha256_hex(),
                })
            );
        }
        daemon.finish().await;
    }
}

#[tokio::test]
async fn recovery_online_creates_and_exports_against_running_authenticated_daemon() {
    let rig = Rig::new("recovery-online-real-daemon").await;
    let mut daemon = Daemon::start(&rig.vault).await;
    let create = async {
        let prepared = relay(
            &rig,
            &mut daemon,
            7,
            PREPARE,
            |op| assert_eq!(op, &prepare(false)),
            Some("Create a recovery key"),
        )
        .await;
        let mut result = prepared.result();
        if let Value::String(words) = result["words"].take() {
            drop(Secret::new(words));
        }
        let request_id = result["request_id"].as_str().unwrap();
        let id = result["recovery_key_id"].as_str().unwrap();
        prepared.forward().await;
        relay(
            &rig,
            &mut daemon,
            8,
            FILE,
            |op| {
                assert_eq!(op["create_request_id"], request_id);
                assert!(op["password"] == PASSWORD, "wrong file password");
            },
            None,
        )
        .await
        .forward()
        .await;
        let confirm = relay(
            &rig,
            &mut daemon,
            9,
            CONFIRM,
            |op| {
                assert_eq!(op["request_id"], request_id);
                assert_eq!(op["recovery_key_id"], id);
                assert!(rig.destination.exists());
            },
            None,
        )
        .await;
        assert_eq!(confirm.result()["recovery_key_id"], id);
        // The vault has kept the new recovery key, but the CLI learns that only from admin.status.
        drop(confirm);
        let status = relay(
            &rig,
            &mut daemon,
            10,
            STATUS,
            |op| assert_eq!(op, &status_op()),
            None,
        )
        .await;
        let result = status.result();
        assert_eq!(result["recovery_key_id"], id);
        assert_eq!(result["recovery_change_pending"], false);
        assert_eq!(result["recovery_key_unreadable"], false);
        status.forward().await;
        id.to_owned()
    };
    let (output, id) = timeout(DEADLINE, async {
        tokio::join!(run(rig.file_cli("create"), Ui::FilePassword), create)
    })
    .await
    .expect("online create did not finish");
    output.assert_receipt(&id, &rig.destination);
    let opened = recovery::read_export_file(&rig.destination)
        .unwrap()
        .open(&Secret::new(PASSWORD.into()))
        .unwrap();
    assert_eq!(recovery::recovery_key_id(&opened), id);

    let desktop = daemon.bind(11, true).await;
    let frame = daemon
        .call(desktop, &request("recovery.status", json!({})))
        .await;
    let result: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(result["result"]["recovery_key_id"], id);
    assert!(result["result"]["password_file_made_at_ms"]
        .as_u64()
        .is_some());
    assert_recovery_audit(
        &rig,
        &id,
        &["recovery_key_created", "recovery_key_exported"],
    );

    let export_path = rig
        .vault
        .root
        .canonicalize()
        .unwrap()
        .join("exported.ckrec");
    let mut command = rig.cli(&["recovery-key", "export", "--json"]);
    command.arg("--to").arg(&export_path);
    let export = async {
        relay(
            &rig,
            &mut daemon,
            12,
            FILE,
            |op| assert!(op == &file_op(false), "wrong export request"),
            Some("Make a password-protected file of the recovery key"),
        )
        .await
        .forward()
        .await;
    };
    let (output, ()) = timeout(DEADLINE, async {
        tokio::join!(run(command, Ui::FilePassword), export)
    })
    .await
    .expect("online export did not finish");
    output.assert_receipt(&id, &export_path);
    let opened = recovery::read_export_file(&export_path)
        .unwrap()
        .open(&Secret::new(PASSWORD.into()))
        .unwrap();
    assert_eq!(recovery::recovery_key_id(&opened), id);

    let read = async {
        relay(
            &rig,
            &mut daemon,
            13,
            STATUS,
            |op| assert_eq!(op, &status_op()),
            None,
        )
        .await
        .forward()
        .await;
    };
    let (output, ()) = timeout(DEADLINE, async {
        tokio::join!(run(rig.cli(&["status", "--json"]), Ui::Piped), read)
    })
    .await
    .expect("online status did not finish");
    output.assert_exit(0);
    let status: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["recovery_key_id"], id);
    daemon.finish().await;
    assert_recovery_audit(
        &rig,
        &id,
        &[
            "recovery_key_created",
            "recovery_key_exported",
            "recovery_key_exported",
        ],
    );
}

fn assert_recovery_audit(rig: &Rig, id: &str, expected: &[&str]) {
    let mut rows =
        credentials_core::store::read_audit_read_only(&rig.vault.db_path(), None).unwrap();
    rows.retain(|row| row.op.starts_with("recovery_key_"));
    rows.sort_by_key(|row| row.seq);
    assert_eq!(
        rows.iter().map(|row| row.op.as_str()).collect::<Vec<_>>(),
        expected
    );
    assert!(rows
        .iter()
        .all(|row| row.actor == "route-admin" && row.payload_hash.as_deref() == Some(id)));
}
