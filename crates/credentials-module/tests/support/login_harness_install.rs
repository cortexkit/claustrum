//! `ck auth login` in a real terminal, against a stand-in CortexKit service that runs the
//! programs some plans need but not the vault, so the sign-in itself is stored offline.

use super::*;
use credentials_core::plan_detection::PROFILE_URL;
use std::path::Path;
use std::sync::{Arc, Mutex};
use subc_protocol::{Flags, Frame, FrameType, Priority};
use subc_transport::{
    authenticate_server, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
};

const NEED_OPENCODE: &str = "Chats with your OpenCode Zen key need OpenCode. \
                             Install it with `ck harness install opencode`.";

fn sample(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/thalamus-harness/thalamus-harness-install-v1.1")
        .join(format!("{name}.reply.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// `status-not-installed`, changed so that the program for OpenCode Zen is in `row`'s state.
fn opencode(row: Value) -> Value {
    let mut reply = sample("status-not-installed");
    let listed = reply["result"]["harnesses"][2].as_object_mut().unwrap();
    assert_eq!(listed["harness"], "opencode");
    listed.extend(row.as_object().unwrap().clone());
    reply
}

struct Service {
    connection: PathBuf,
    /// The methods that reached the module, in order.
    methods: Arc<Mutex<Vec<String>>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
}

impl Service {
    /// Answer each method call with the next of `replies`. `None` stands for a service
    /// without the module.
    fn start(root: &Path, replies: Option<Vec<Value>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let connection = root.join("subc-connection.json");
        let info = ConnectionInfo {
            schema: connection_file::SCHEMA_VERSION,
            wire_version: None,
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: vec![9; 32],
            daemon_id: [4; 16],
            pid: std::process::id(),
            daemon_ver: "test".into(),
        };
        connection_file::write_atomic(&connection, &info).unwrap();
        let methods = Arc::<Mutex<Vec<String>>>::default();
        let seen = methods.clone();
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let join = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let available = replies.is_some();
                let mut replies = replies.unwrap_or_default().into_iter();
                // The CLI opens one connection after the other.
                loop {
                    let (mut stream, _) = tokio::select! {
                        _ = &mut stopped => return,
                        accepted = listener.accept() => accepted.unwrap(),
                    };
                    authenticate_server(
                        &mut stream,
                        &info.key,
                        &info.daemon_id,
                        &info.daemon_ver,
                        HANG_GUARD,
                    )
                    .await
                    .unwrap();
                    while let Ok(Some(request)) = read_frame(&mut stream).await {
                        let body: Value = serde_json::from_slice(&request.body).unwrap();
                        let reply = if let Some(method) = body["method"].as_str() {
                            seen.lock().unwrap().push(method.to_owned());
                            replies.next().expect("one reply for each request")
                        } else if body["op"] == "catalog.list" {
                            json!({ "modules": [] })
                        } else if available && body["target"]["module_id"] == "thalamus-harness" {
                            assert_eq!(body["op"], "route.open");
                            json!({ "route_channel": 7, "route_epoch": 3 })
                        } else {
                            json!({ "code": "module_unavailable", "message": "raw text" })
                        };
                        let ty = if reply.get("code").is_some() {
                            FrameType::Error
                        } else {
                            FrameType::Response
                        };
                        let frame = Frame::build(
                            ty,
                            Flags::new(false, Priority::Passive, false),
                            request.header.channel,
                            request.header.epoch,
                            request.header.corr,
                            serde_json::to_vec(&reply).unwrap(),
                        )
                        .unwrap();
                        // After Ctrl-C the CLI is gone before its last answer.
                        let _ = write_frame(&mut stream, &frame).await;
                    }
                }
            });
        });
        Self {
            connection,
            methods,
            stop: Some(stop),
            join: Some(join),
        }
    }

    fn finish(mut self) -> Vec<String> {
        let _ = self.stop.take().unwrap().send(());
        self.join.take().unwrap().join().unwrap();
        let methods = self.methods.lock().unwrap().clone();
        methods
    }
}

/// Storing an OpenCode Zen key asks nothing and sends nothing, so its stdout is always the
/// same.
fn key_login(fixture: &Fixture, service: Option<&Service>, flags: &[&str]) -> Command {
    let key = fixture.root.join("api-key");
    std::fs::write(&key, "fixture-api-key").unwrap();
    let mut command = fixture.vault_command();
    if let Some(service) = service {
        command.arg("--subc").arg(&service.connection);
    }
    command
        .args(["login", "--provider", "opencode-zen", "--payload-file"])
        .arg(key)
        .args(flags);
    command
}

/// The stdout of the same sign-in without a CortexKit service.
fn plain_stdout() -> Vec<u8> {
    let output = key_login(&Fixture::new(), None, &[])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("logged in and stored"));
    output.stdout
}

struct Shown {
    terminal: String,
    methods: Vec<String>,
}

/// Sign in at a terminal and check that the sign-in reports the same success as always.
fn key_login_at_terminal(replies: Option<Vec<Value>>, steps: &[(&str, &[u8], bool)]) -> Shown {
    let fixture = Fixture::new();
    let service = Service::start(&fixture.root, replies);
    let command = key_login(&fixture, Some(&service), &[]);
    let (status, terminal, stdout) = terminal_cli::run_with_stdout(command, steps, HANG_GUARD);
    assert_eq!(status.code(), Some(0), "{terminal}");
    assert_eq!(
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&plain_stdout())
    );
    Shown {
        terminal,
        methods: service.finish(),
    }
}

/// Run a browser sign-in at a terminal. The stand-in browser approves it at once.
fn browser_login_at_terminal(
    fixture: &Fixture,
    mut command: Command,
    replies: &Value,
    steps: &[(&str, &[u8], bool)],
) -> (ExitStatus, String, String) {
    let path = fixture.root.join("replies.json");
    std::fs::write(&path, serde_json::to_vec(replies).unwrap()).unwrap();
    command.env("CK_AUTH_TEST_LOGIN_REPLIES", path);
    let opened = fixture.helper_tools(&mut command, false);
    let browser = thread::spawn(move || {
        let deadline = Instant::now() + HANG_GUARD;
        let url = loop {
            let log = std::fs::read_to_string(&opened).unwrap_or_default();
            if let Some(line) = log.strip_suffix('\n') {
                break line.split_once(' ').unwrap().1.to_owned();
            }
            assert!(Instant::now() < deadline, "no browser was opened");
            thread::sleep(Duration::from_millis(10));
        };
        let mut callback = TcpStream::connect(callback_address(&url)).unwrap();
        write!(
            callback,
            "GET /callback?code=from-browser&state={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
            param(&url, "state")
        )
        .unwrap();
        let mut page = String::new();
        callback.read_to_string(&mut page).unwrap();
    });
    let (status, terminal, stdout) = terminal_cli::run_with_stdout(command, steps, HANG_GUARD);
    browser.join().unwrap();
    (
        status,
        terminal,
        String::from_utf8_lossy(&stdout).into_owned(),
    )
}

#[test]
fn a_new_claude_sign_in_installs_the_missing_program_after_a_yes() {
    let fixture = Fixture::new();
    let service = Service::start(
        &fixture.root,
        Some(vec![
            sample("status-not-installed"),
            sample("download-start"),
            sample("status-ready"),
        ]),
    );
    let mut command = fixture.command("anthropic", &["--approve-on", "this", "--browser", "open"]);
    command.arg("--subc").arg(&service.connection);
    let replies = json!([
        {"method":"POST", "url":format!("{}/token", fixture.origin), "status":200, "body":{
            "access_token":"fake-access", "refresh_token":"fake-refresh", "expires_in":3600}},
        {"method":"GET", "url":PROFILE_URL, "status":404, "body":{}},
    ]);
    let (status, terminal, stdout) =
        browser_login_at_terminal(&fixture, command, &replies, &[("[y/N]", b"y\r", false)]);
    assert_eq!(status.code(), Some(0), "{terminal}");
    let question = "Claude Code isn't installed on this computer. Chats on your Claude plan \
                    need it. Install it now (about 1 MB)? [y/N]";
    assert_eq!(terminal.matches(question).count(), 1, "{terminal}");
    assert!(
        terminal.contains("Claude Code 2.1.8 is installed."),
        "{terminal}"
    );
    assert!(
        stdout.ends_with("logged in and stored oauth:anthropic\n"),
        "{stdout}"
    );
    assert!(!stdout.contains("Claude Code"), "{stdout}");
    assert_eq!(
        service.finish(),
        ["harness.status", "harness.install", "harness.status"]
    );
}

#[test]
fn enter_alone_after_a_new_or_replaced_sign_in_installs_nothing() {
    let fixture = Fixture::new();
    let status = || Some(vec![sample("status-not-installed")]);
    for (flags, receipt) in [
        (&[][..], "logged in and stored apikey:opencode-zen\n"),
        (
            &["--replace"],
            "logged in and replaced apikey:opencode-zen\n",
        ),
    ] {
        let service = Service::start(&fixture.root, status());
        let (exit, terminal, stdout) = terminal_cli::run_with_stdout(
            key_login(&fixture, Some(&service), flags),
            &[("[y/N]", b"\r", false)],
            HANG_GUARD,
        );
        assert_eq!(exit.code(), Some(0), "{terminal}");
        assert!(String::from_utf8_lossy(&stdout).contains(receipt));
        assert_eq!(terminal.matches("[y/N]").count(), 1, "{terminal}");
        assert!(terminal.contains(NEED_OPENCODE), "{terminal}");
        assert_eq!(service.finish(), ["harness.status"]);
    }
}

#[test]
fn a_sign_in_with_a_usable_program_or_without_the_module_shows_nothing() {
    let ready = opencode(json!({ "state": "ready", "source": "person", "version": "1.2.3" }));
    let mut unrelated = sample("status-not-installed");
    unrelated["result"]["harnesses"][2]["sign_ins"] = json!([]);
    let refused = sample("refusal-no-list");
    for (replies, methods) in [
        (Some(vec![ready]), &["harness.status"][..]),
        (Some(vec![unrelated]), &["harness.status"]),
        (Some(vec![refused]), &["harness.status"]),
        (None, &[]),
    ] {
        let shown = key_login_at_terminal(replies, &[]);
        for word in ["OpenCode", "Chats", "nstall", "y/N"] {
            assert!(!shown.terminal.contains(word), "{}", shown.terminal);
        }
        assert_eq!(shown.methods, methods);
    }
}

#[test]
fn a_sign_in_without_a_terminal_names_the_command_and_asks_nothing() {
    let fixture = Fixture::new();
    let service = Service::start(&fixture.root, Some(vec![sample("status-not-installed")]));
    let output = key_login(&fixture, Some(&service), &[])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert_eq!(output.stdout, plain_stdout());
    assert_eq!(stderr.lines().last(), Some(NEED_OPENCODE), "{stderr}");
    assert!(!stderr.contains("y/N"), "{stderr}");
    assert_eq!(service.finish(), ["harness.status"]);
}

#[test]
fn a_json_sign_in_at_a_terminal_asks_nothing_and_keeps_its_stdout() {
    use credentials_core::google_workspace as workspace;

    let fixture = Fixture::new();
    let mut needed = sample("status-not-installed");
    needed["result"]["harnesses"][0]["sign_ins"] = json!([workspace::DEFAULT_ID]);
    let service = Service::start(&fixture.root, Some(vec![needed]));
    let secret = fixture.root.join("client-secret");
    std::fs::write(&secret, "fixture-client-secret\n").unwrap();
    let mut command = fixture.command(
        workspace::PROVIDER,
        &["--approve-on", "this", "--browser", "open", "--json"],
    );
    command
        .arg("--subc")
        .arg(&service.connection)
        .args(["--client-id", "fixture-client", "--client-secret-file"])
        .arg(secret)
        .args(["--scope", "https://www.googleapis.com/auth/gmail.send"]);
    let replies = json!([
        {"method":"POST", "url":format!("{}/token", fixture.origin), "status":200, "body":{
            "access_token":"fake-access", "refresh_token":"fake-refresh",
            "scope":"openid email https://www.googleapis.com/auth/gmail.send"}},
        {"method":"GET", "url":workspace::USERINFO_URL, "status":200, "body":{
            "sub":"fixture-subject", "email":"fixture@example.test", "email_verified":true}},
    ]);
    // A question would wait here for an answer that never comes.
    let (status, terminal, stdout) = browser_login_at_terminal(&fixture, command, &replies, &[]);
    assert_eq!(status.code(), Some(0), "{terminal}");
    assert!(!terminal.contains("y/N"), "{terminal}");
    assert!(
        terminal.contains("Chats on your Google Workspace plan need Claude Code."),
        "{terminal}"
    );
    let reply: Value = serde_json::from_str(&stdout).expect("stdout is one JSON value");
    assert_eq!(reply["id"], workspace::DEFAULT_ID);
    assert_eq!(service.finish(), ["harness.status"]);
}

#[test]
fn a_failed_install_after_a_sign_in_is_explained_in_words() {
    let installing = json!({ "result": { "harness": "opencode", "state": "installing" } });
    for (last, reason) in [
        (
            opencode(json!({
                "state": "failed", "reason": "raw text", "reason_code": "disk_full",
            })),
            "There isn't enough free space on the disk.",
        ),
        (
            opencode(json!({
                "state": "failed", "reason": "raw text", "reason_code": "moon_phase",
            })),
            "OpenCode couldn't be installed.",
        ),
    ] {
        let shown = key_login_at_terminal(
            Some(vec![
                sample("status-not-installed"),
                installing.clone(),
                last,
            ]),
            &[("[y/N]", b"y\r", false)],
        );
        assert!(
            shown
                .terminal
                .contains(&format!("{reason} {NEED_OPENCODE}")),
            "{}",
            shown.terminal
        );
        for raw in ["moon_phase", "disk_full", "raw text", "{"] {
            assert!(!shown.terminal.contains(raw), "{}", shown.terminal);
        }
    }
}

#[test]
fn ctrl_c_at_the_question_or_the_download_keeps_the_sign_in_successful() {
    let shown = key_login_at_terminal(
        Some(vec![sample("status-not-installed")]),
        // Waits for echo to be off: the question is on the screen a moment before the CLI
        // reads keys, and a Ctrl-C in between is a signal that doesn't answer it.
        &[("[y/N]", b"\x03", true)],
    );
    assert!(shown.terminal.contains(NEED_OPENCODE), "{}", shown.terminal);
    assert_eq!(shown.methods, ["harness.status"]);

    // The service repeats that the download runs, for as long as the CLI asks.
    let installing = json!({ "result": { "harness": "opencode", "state": "installing" } });
    let mut replies = vec![sample("status-not-installed"), installing];
    replies.extend(std::iter::repeat_n(
        opencode(json!({ "state": "installing", "received_bytes": 5_000_000 })),
        HANG_GUARD.as_secs() as usize,
    ));
    let shown = key_login_at_terminal(
        Some(replies),
        &[
            ("[y/N]", b"y\r", false),
            ("Downloading OpenCode", b"\x03", false),
        ],
    );
    assert!(
        shown
            .terminal
            .contains("The install goes on in the background."),
        "{}",
        shown.terminal
    );
}
