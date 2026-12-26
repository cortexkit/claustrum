//! Browser sign-ins in a real Windows console, where a read can't be interrupted. A pipe
//! can't stand in for the console, so each test opens a pseudo console.
#![cfg(all(windows, debug_assertions))]
#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use cortexkit_test_support::{ckdev_binary, dev_command};
use harness_service::{sample, Service};
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use serde_json::{json, Value};
use subc_os::windows_acl;
use subc_os::windows_console_test::restore_ctrl_c;

#[path = "support/harness_service.rs"]
mod harness_service;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

/// This only stops a real hang; it isn't a speed check.
const HANG_GUARD: Duration = Duration::from_secs(120);

/// How Windows reports that Ctrl-C ended a program.
const STATUS_CONTROL_C_EXIT: u32 = 0xC000_013A;

const PASTE_PROMPT: &str = "then Enter:";
const REPLACE: &str = "Replace it?";
const INSTALL: &str = "Install it now";
const NEED_CLAUDE: &str = "Install it with `ck harness install claude-code`.";

/// A vault of its own and a token service that says who signed in.
struct Fixture {
    root: PathBuf,
    token_server: TcpListener,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = isolated_cli::scratch_home().join(format!(
            "windows-console-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        windows_acl::create_private_dir(&root).unwrap();
        let fixture = Self {
            root,
            token_server: TcpListener::bind("127.0.0.1:0").unwrap(),
        };
        let output = fixture.command(&["bootstrap"]).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        fixture
    }

    /// A vault that already holds a sign-in as Anna. Her code came through a pipe.
    fn with_anna() -> Self {
        let fixture = Self::new();
        let tokens = fixture.exchange_as("user-anna");
        let mut login = Piped::start(fixture.login(&["--approve-on", "other"]));
        let url = login.authorize_url();
        writeln!(login.stdin, "code#{}", param(&url, "state")).unwrap();
        login.finish();
        assert!(tokens.join().unwrap().contains("code"));
        assert_eq!(fixture.stored_version(), Some(1));
        fixture
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        command
            .args(args)
            .arg("--data-dir")
            .arg(self.root.join("vault"))
            .arg("--key-path")
            .arg(self.root.join("master.key"));
        command
    }

    fn login(&self, flags: &[&str]) -> Command {
        let mut command = self.command(&["login", "--provider", "xai", "--browser", "show"]);
        let origin = format!("http://{}", self.token_server.local_addr().unwrap());
        command.args(flags).env(
            "CK_AUTH_TEST_LOGIN_WIRE",
            json!({
                "authorize_url": format!("{origin}/authorize"),
                "token_url": format!("{origin}/token"),
                "redirect_uri": "http://127.0.0.1:0/callback",
                "code_redirect_uri": format!("{origin}/code"),
            })
            .to_string(),
        );
        command
    }

    /// `command` as a program starts it that collects both outputs in files, here through a
    /// batch file. Its input stays the console.
    fn collected(&self, command: &Command) -> Command {
        let quoted = |text: &std::ffi::OsStr| format!("\"{}\"", text.to_str().unwrap());
        let words: Vec<_> = std::iter::once(command.get_program())
            .chain(command.get_args())
            .map(quoted)
            .collect();
        let script = self.root.join("login.cmd");
        std::fs::write(
            &script,
            format!(
                "@{} 1>{} 2>{}\r\n",
                words.join(" "),
                quoted(self.root.join("out.txt").as_os_str()),
                quoted(self.root.join("errors.txt").as_os_str())
            ),
        )
        .unwrap();
        let mut wrapper = Command::new(std::env::var_os("ComSpec").unwrap());
        wrapper.args(["/d", "/c"]).arg(script);
        for (name, value) in command.get_envs() {
            match value {
                Some(value) => wrapper.env(name, value),
                None => wrapper.env_remove(name),
            };
        }
        wrapper
    }

    /// Wait for `needle` in the collected standard output.
    fn collected_until(&self, needle: &str) -> String {
        let deadline = Instant::now() + HANG_GUARD;
        loop {
            let shown = std::fs::read_to_string(self.root.join("out.txt")).unwrap_or_default();
            if shown.contains(needle) {
                return shown;
            }
            if Instant::now() >= deadline {
                let errors = std::fs::read_to_string(self.root.join("errors.txt"));
                panic!("no {needle:?} in {shown}; errors: {errors:?}");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Answer one token exchange as `user` and return the request's body.
    fn exchange_as(&self, user: &str) -> thread::JoinHandle<String> {
        let part = |value: Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
        };
        let access_token = format!(
            "{}.{}.signature",
            part(json!({ "alg": "none" })),
            part(json!({ "sub": user }))
        );
        let reply =
            json!({ "access_token": access_token, "refresh_token": "fake", "expires_in": 3600 })
                .to_string();
        let server = self.token_server.try_clone().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
            String::from_utf8(body).unwrap()
        })
    }

    fn stored_version(&self) -> Option<u64> {
        let output = self.command(&["list", "--json"]).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let listed: Value = serde_json::from_slice(&output.stdout).unwrap();
        let rows = listed["credentials"].as_array().unwrap();
        rows.iter().find(|row| row["id"] == "oauth:xai")?["record_version"].as_u64()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn param(url: &str, name: &str) -> String {
    let (_, query) = url.split_once('?').unwrap();
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        .unwrap()
        .replace("%3A", ":")
        .replace("%2F", "/")
}

/// Send `code` to the waiting sign-in as the browser does, and return the page it shows.
fn browser(url: &str, code: &str, state: &str) -> String {
    let redirect = param(url, "redirect_uri");
    let address = redirect
        .strip_prefix("http://")
        .and_then(|rest| rest.strip_suffix("/callback"))
        .unwrap();
    let mut browser = TcpStream::connect(address).unwrap();
    write!(
        browser,
        "GET /callback?code={code}&state={state} HTTP/1.1\r\nHost: localhost\r\n\r\n"
    )
    .unwrap();
    let mut page = String::new();
    browser.read_to_string(&mut page).unwrap();
    page
}

fn authorize_url(shown: &str) -> String {
    shown
        .split_whitespace()
        .find(|word| word.contains("/authorize?"))
        .expect("the sign-in shows its link")
        .to_owned()
}

/// What a person can read of a console's output. The console draws with escape codes: those
/// that move or erase stand between two pieces of text, so they become a space.
fn readable(shown: &[u8]) -> String {
    let shown = String::from_utf8_lossy(shown);
    let mut text = String::new();
    let mut rest = shown.chars();
    while let Some(next) = rest.next() {
        if next != '\x1b' {
            text.push(next);
            continue;
        }
        match rest.next() {
            Some('[') => {
                let last = rest.find(|c| matches!(c, '@'..='~'));
                if !matches!(last, Some('m' | 'h' | 'l') | None) {
                    text.push(' ');
                }
            }
            // The window title.
            Some(']') => {
                rest.find(|c| *c == '\x07');
            }
            _ => {}
        }
    }
    text
}

/// The next piece of output, or `None` at its end.
fn next<T>(output: &Receiver<T>, deadline: Instant) -> Result<Option<T>, &'static str> {
    match output.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(piece) => Ok(Some(piece)),
        Err(RecvTimeoutError::Disconnected) => Ok(None),
        Err(RecvTimeoutError::Timeout) => Err("the sign-in shows nothing more"),
    }
}

/// A sign-in in a pseudo console.
struct Console {
    child: Box<dyn Child + Send + Sync>,
    /// `None` once the console is closed, which also ends its programs.
    master: Option<Box<dyn MasterPty + Send>>,
    keys: Box<dyn Write + Send>,
    output: Receiver<Vec<u8>>,
    shown: Vec<u8>,
    /// How much of `shown` belongs to earlier steps.
    done: usize,
}

impl Console {
    fn start(command: &Command) -> Self {
        // A build machine can start programs so that they ignore Ctrl-C.
        restore_ctrl_c().unwrap();
        // Wide enough that no line wraps, the sign-in link included.
        let pty = native_pty_system()
            .openpty(PtySize {
                rows: 60,
                cols: 1000,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut builder = CommandBuilder::new(command.get_program());
        builder.args(command.get_args());
        builder.cwd(std::env::current_dir().unwrap());
        for (name, value) in command.get_envs() {
            match value {
                Some(value) => builder.env(name, value),
                None => builder.env_remove(name),
            }
        }
        let mut reader = pty.master.try_clone_reader().unwrap();
        let (sender, output) = mpsc::channel();
        // It reads to the end even when nobody listens: closing a console waits for that.
        thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok(read @ 1..) = reader.read(&mut buffer) {
                let _ = sender.send(buffer[..read].to_vec());
            }
        });
        let mut keys = pty.master.take_writer().unwrap();
        // A new console first asks where the cursor is, and waits for the answer.
        keys.write_all(b"\x1b[1;1R").unwrap();
        let child = pty.slave.spawn_command(builder).unwrap();
        Self {
            child,
            master: Some(pty.master),
            keys,
            output,
            shown: Vec::new(),
            done: 0,
        }
    }

    fn text(&self) -> String {
        readable(&self.shown[self.done..])
    }

    /// Wait for `needle` in what was shown since the last call.
    fn until(&mut self, needle: &str) -> String {
        let deadline = Instant::now() + HANG_GUARD;
        loop {
            let text = self.text();
            if text.contains(needle) {
                self.done = self.shown.len();
                return text;
            }
            match next(&self.output, deadline) {
                Ok(Some(piece)) => self.shown.extend(piece),
                end => panic!("{end:?} instead of {needle:?}: {text}"),
            }
        }
    }

    fn press(&mut self, keys: &str) {
        self.keys.write_all(keys.as_bytes()).unwrap();
        self.keys.flush().unwrap();
    }

    /// Wait until the program ends by itself. Returns its exit code and everything shown.
    fn finish(mut self) -> (u32, String) {
        let deadline = Instant::now() + HANG_GUARD;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                self.shown.extend(self.output.try_iter().flatten());
                panic!("the sign-in still waits for a key: {}", self.text());
            }
            thread::sleep(Duration::from_millis(10));
        };
        drop(self.master.take());
        while let Some(piece) = next(&self.output, deadline).unwrap() {
            self.shown.extend(piece);
        }
        self.done = 0;
        (status.exit_code(), self.text())
    }
}

/// A sign-in whose input is a pipe that stays open until the program has ended.
struct Piped {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    output: Receiver<String>,
}

impl Piped {
    fn start(mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (sender, output) = mpsc::channel();
        thread::spawn(move || {
            for line in stdout.lines() {
                let _ = sender.send(line.unwrap());
            }
        });
        Self {
            child,
            stdin,
            output,
        }
    }

    fn authorize_url(&self) -> String {
        let deadline = Instant::now() + HANG_GUARD;
        loop {
            let line = next(&self.output, deadline)
                .unwrap()
                .expect("the sign-in shows its link");
            if line.contains("/authorize?") {
                return authorize_url(&line);
            }
        }
    }

    fn finish(mut self) {
        let deadline = Instant::now() + HANG_GUARD;
        let mut shown = Vec::new();
        while let Some(line) = next(&self.output, deadline).unwrap() {
            shown.push(line);
        }
        let status = self.child.wait().unwrap();
        assert!(status.success(), "{status}: {shown:?}");
        drop(self.stdin);
    }
}

/// The program that Claude chats need is missing, and xAI chats now need it too.
fn missing_program() -> Value {
    let mut reply = sample("status-not-installed");
    assert_eq!(reply["result"]["harnesses"][0]["harness"], "claude-code");
    reply["result"]["harnesses"][0]["sign_ins"] = json!(["oauth:xai"]);
    reply
}

#[test]
fn after_the_browser_wins_each_question_takes_one_answer() {
    let fixture = Fixture::with_anna();
    let service = Service::start(
        &fixture.root,
        Some(vec![
            missing_program(),
            sample("download-start"),
            sample("status-ready"),
        ]),
    );
    let tokens = fixture.exchange_as("user-ben");
    let mut command = fixture.login(&["--approve-on", "this", "--replace"]);
    command.arg("--subc").arg(&service.connection);
    let mut console = Console::start(&command);
    let url = authorize_url(&console.until(PASTE_PROMPT));
    browser(&url, "from-browser", &param(&url, "state"));
    let accounts = console.until(REPLACE);
    assert!(
        accounts.contains("user-anna") && accounts.contains("user-ben"),
        "{accounts}"
    );
    console.press("y");
    console.until(INSTALL);
    console.press("y\r");
    let (code, shown) = console.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("Replace it? yes"), "{shown}");
    assert!(
        shown.contains("logged in and replaced oauth:xai"),
        "{shown}"
    );
    assert!(shown.contains("Claude Code 2.1.8 is installed."), "{shown}");
    assert!(tokens.join().unwrap().contains("from-browser"));
    assert_eq!(fixture.stored_version(), Some(2));
    assert_eq!(
        service.finish(),
        ["harness.status", "harness.install", "harness.status"]
    );
}

#[test]
fn a_no_after_the_browser_wins_keeps_the_saved_account() {
    let fixture = Fixture::with_anna();
    for answer in ["n", "\r"] {
        let tokens = fixture.exchange_as("user-ben");
        let command = fixture.login(&["--approve-on", "this", "--replace"]);
        let mut console = Console::start(&command);
        let url = authorize_url(&console.until(PASTE_PROMPT));
        browser(&url, "from-browser", &param(&url, "state"));
        console.until(REPLACE);
        console.press(answer);
        let (code, shown) = console.finish();
        assert_ne!(code, 0, "{shown}");
        assert!(shown.contains("Nothing was saved."), "{shown}");
        tokens.join().unwrap();
        assert_eq!(fixture.stored_version(), Some(1));
    }
}

/// The half-typed line starts with a no, so it would keep the saved account if it were
/// taken for the answer.
#[test]
fn a_half_typed_code_does_not_answer_the_question_after_it() {
    let fixture = Fixture::with_anna();
    let tokens = fixture.exchange_as("user-ben");
    let command = fixture.login(&["--approve-on", "this", "--replace"]);
    let mut console = Console::start(&command);
    let url = authorize_url(&console.until(PASTE_PROMPT));
    console.press("not a callback\r");
    console.until("Could not parse the login callback");
    console.press("nnn");
    // A callback that doesn't fit is explained, which takes longer than reading three keys.
    browser(&url, "from-browser", "another-state");
    console.until("callback state does not match");
    browser(&url, "from-browser", &param(&url, "state"));
    console.until(REPLACE);
    console.press("y");
    let (code, shown) = console.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains("nnn"), "{shown}");
    tokens.join().unwrap();
    assert_eq!(fixture.stored_version(), Some(2));
}

#[test]
fn a_code_pasted_into_the_console_wins_and_the_question_after_it_takes_one_answer() {
    let fixture = Fixture::with_anna();
    let tokens = fixture.exchange_as("user-ben");
    let command = fixture.login(&["--approve-on", "this", "--replace"]);
    let mut console = Console::start(&command);
    let url = authorize_url(&console.until(PASTE_PROMPT));
    // The last character is a slip that Backspace takes back.
    console.press(&format!("pasted-code#{}X\x7f\r", param(&url, "state")));
    console.until(REPLACE);
    console.press("y");
    let (code, shown) = console.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains("pasted-code"), "a code is never shown");
    assert!(tokens.join().unwrap().contains("pasted-code"));
    assert_eq!(fixture.stored_version(), Some(2));
}

#[test]
fn ctrl_c_ends_a_sign_in_that_waits_for_the_code_or_for_an_answer() {
    let fixture = Fixture::with_anna();
    let command = fixture.login(&["--approve-on", "this", "--replace"]);

    let mut console = Console::start(&command);
    console.until(PASTE_PROMPT);
    console.press("\x03");
    let (code, shown) = console.finish();
    assert_eq!(code, STATUS_CONTROL_C_EXIT, "{shown}");

    let tokens = fixture.exchange_as("user-ben");
    let mut console = Console::start(&command);
    let url = authorize_url(&console.until(PASTE_PROMPT));
    browser(&url, "from-browser", &param(&url, "state"));
    console.until(REPLACE);
    console.press("\x03");
    let (code, shown) = console.finish();
    assert_eq!(code, STATUS_CONTROL_C_EXIT, "{shown}");
    tokens.join().unwrap();
    assert_eq!(fixture.stored_version(), Some(1));
}

/// The sign-in is saved by then, so Ctrl-C only means no.
#[test]
fn ctrl_c_at_the_install_question_keeps_the_sign_in_successful() {
    let fixture = Fixture::new();
    let service = Service::start(&fixture.root, Some(vec![missing_program()]));
    let tokens = fixture.exchange_as("user-anna");
    let mut command = fixture.login(&["--approve-on", "this"]);
    command.arg("--subc").arg(&service.connection);
    let mut console = Console::start(&command);
    let url = authorize_url(&console.until(PASTE_PROMPT));
    browser(&url, "from-browser", &param(&url, "state"));
    console.until(INSTALL);
    console.press("\x03");
    let (code, shown) = console.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains(NEED_CLAUDE), "{shown}");
    tokens.join().unwrap();
    assert_eq!(fixture.stored_version(), Some(1));
    assert_eq!(service.finish(), ["harness.status"]);
}

#[test]
fn a_browser_sign_in_ends_while_the_console_read_still_waits() {
    let fixture = Fixture::new();
    let tokens = fixture.exchange_as("user-anna");
    let mut console = Console::start(&fixture.login(&["--approve-on", "this"]));
    let url = authorize_url(&console.until(PASTE_PROMPT));
    let page = browser(&url, "from-browser", &param(&url, "state"));
    assert!(page.contains("You can close this tab"), "{page}");
    let (code, shown) = console.finish();
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("logged in and stored oauth:xai"), "{shown}");
    assert!(tokens.join().unwrap().contains("from-browser"));
    assert_eq!(fixture.stored_version(), Some(1));
}

/// Nothing can be pasted then, but the browser can still answer.
#[test]
fn a_browser_sign_in_waits_in_a_console_whose_outputs_are_both_collected() {
    let fixture = Fixture::new();
    let tokens = fixture.exchange_as("user-anna");
    let console =
        Console::start(&fixture.collected(&fixture.login(&["--approve-on", "this"])));
    let url = authorize_url(&fixture.collected_until(PASTE_PROMPT));
    // An answer with a wrong state is refused, and the sign-in goes on waiting.
    browser(&url, "from-browser", "another-state");
    fixture.collected_until("callback state does not match");
    browser(&url, "from-browser", &param(&url, "state"));
    let (code, shown) = console.finish();
    assert_eq!(code, 0, "{shown}");
    fixture.collected_until("logged in and stored oauth:xai");
    assert!(tokens.join().unwrap().contains("from-browser"));
    assert_eq!(fixture.stored_version(), Some(1));
}

#[test]
fn a_sign_in_that_needs_a_paste_says_why_it_can_not_read_one() {
    let fixture = Fixture::new();
    let console =
        Console::start(&fixture.collected(&fixture.login(&["--approve-on", "other"])));
    let (code, shown) = console.finish();
    assert_ne!(code, 0, "{shown}");
    let errors = std::fs::read_to_string(fixture.root.join("errors.txt")).unwrap();
    assert!(
        errors.contains("hidden callback input needs a console output"),
        "{errors}"
    );
}

/// A code through a pipe is how [`Fixture::with_anna`] signs in, so this covers the browser.
#[test]
fn a_browser_sign_in_ends_while_its_input_pipe_stays_open() {
    let fixture = Fixture::with_anna();
    let tokens = fixture.exchange_as("user-anna");
    let login = Piped::start(fixture.login(&["--approve-on", "this", "--replace"]));
    let url = login.authorize_url();
    browser(&url, "from-browser", &param(&url, "state"));
    login.finish();
    assert!(tokens.join().unwrap().contains("from-browser"));
    assert_eq!(fixture.stored_version(), Some(2));
}

#[test]
fn every_windows_console_command_uses_an_isolated_home() {
    let fixture = Fixture::new();
    isolated_cli::assert_isolated(&fixture.login(&[]));
}
