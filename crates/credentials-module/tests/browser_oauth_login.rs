//! Process-level browser OAuth regression tests. All CLI runs use an isolated home.
#![cfg(all(unix, debug_assertions))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::test_support::TestTempDir;
use serde_json::{json, Value};

/// How long a test waits for a step (a line of output, the process to exit, the token
/// exchange) before it gives up. This only stops a real hang; it isn't a speed check.
/// It's generous because loaded build hosts can take many seconds to start the CLI.
const HANG_GUARD: Duration = Duration::from_secs(120);

#[path = "support/harness_service.rs"]
mod harness_service;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/login_harness_install.rs"]
mod login_harness_install;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

fn cli() -> Command {
    let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
    isolated_cli::isolate(&mut command);
    command
}

#[test]
fn every_browser_oauth_command_uses_an_isolated_home() {
    isolated_cli::assert_isolated(&cli());
}

struct Fixture {
    root: TestTempDir,
    origin: String,
    token_server: TcpListener,
}

impl Fixture {
    fn root_name(now: SystemTime) -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        format!(
            "browser-login-{}-{}-{}",
            std::process::id(),
            now.duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn new() -> Self {
        let root = TestTempDir::new(Self::root_name(SystemTime::now()));
        std::fs::create_dir_all(root.join("vault")).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("master.key"))
            .unwrap()
            .write_all("17".repeat(32).as_bytes())
            .unwrap();
        let token_server = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", token_server.local_addr().unwrap());
        Self {
            root,
            origin,
            token_server,
        }
    }

    fn command(&self, provider: &str, flags: &[&str]) -> Command {
        // Let the CLI bind directly. Picking a free port here and releasing it
        // for the CLI to rebind leaves a window for another process to take it.
        self.command_with_callback(provider, flags, (Ipv4Addr::LOCALHOST, 0).into())
    }

    fn command_with_callback(
        &self,
        provider: &str,
        flags: &[&str],
        callback: SocketAddr,
    ) -> Command {
        let mut command = self.vault_command();
        command
            .args(["login", "--provider", provider])
            .args(flags)
            .env("DISPLAY", ":0")
            .env_remove("WAYLAND_DISPLAY")
            .env(
                "CK_AUTH_TEST_LOGIN_WIRE",
                json!({
                    "authorize_url": format!("{}/authorize", self.origin),
                    "token_url": format!("{}/token", self.origin),
                    "redirect_uri": format!("http://{callback}/callback"),
                    "code_redirect_uri": format!("{}/code", self.origin),
                })
                .to_string(),
            );
        command
    }

    fn vault_command(&self) -> Command {
        let mut command = cli();
        command
            .arg("--data-dir")
            .arg(self.root.join("vault"))
            .arg("--key-path")
            .arg(self.root.join("master.key"));
        command
    }

    fn exchange(&self, success: bool) -> thread::JoinHandle<Value> {
        self.exchange_with(success.then(|| ("fake-access".to_owned(), None)))
    }

    /// Answer one token exchange as the given xAI user.
    fn exchange_as(&self, user: &str) -> thread::JoinHandle<Value> {
        use base64::Engine as _;
        let part = |value: Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
        };
        let token = |claims: Value| {
            let header = part(json!({"alg": "none"}));
            format!("{header}.{}.signature", part(claims))
        };
        self.exchange_with(Some((
            token(json!({"sub": user})),
            Some(token(json!({"email": format!("{user}@example.com")}))),
        )))
    }

    /// Answers with an access token and perhaps an identity token, or refuses.
    fn exchange_with(&self, tokens: Option<(String, Option<String>)>) -> thread::JoinHandle<Value> {
        let listener = self.token_server.try_clone().unwrap();
        listener.set_nonblocking(true).unwrap();
        thread::spawn(move || {
            let deadline = Instant::now() + HANG_GUARD;
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(10))
                    }
                    other => panic!("token exchange was not reached: {other:?}"),
                }
            };
            // On macOS an accepted socket inherits the listener's non-blocking mode, so a
            // read that runs before the request arrives fails with WouldBlock. Linux and
            // Windows hand back a blocking socket.
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(HANG_GUARD)).unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            assert!(first.starts_with("POST /token "), "{first}");
            let mut length = None;
            let mut is_json = false;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header == "\r\n" {
                    break;
                }
                if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = Some(value.trim().parse::<usize>().unwrap());
                }
                is_json |= header.contains("application/json");
            }
            let mut body = vec![0; length.unwrap()];
            reader.read_exact(&mut body).unwrap();
            let request = if is_json {
                serde_json::from_slice(&body).unwrap()
            } else {
                let text = String::from_utf8(body).unwrap();
                let mut value = serde_json::Map::new();
                for pair in text.split('&') {
                    let (key, raw) = pair.split_once('=').unwrap();
                    value.insert(key.to_string(), Value::String(decode(raw)));
                }
                Value::Object(value)
            };
            let (status, response) = if let Some((access_token, id_token)) = tokens {
                let mut reply = json!({"access_token":access_token, "refresh_token":"fake-refresh", "expires_in":3600});
                if let Some(id_token) = id_token {
                    reply["id_token"] = json!(id_token);
                }
                ("200 OK", reply)
            } else {
                ("400 Bad Request", json!({"error":"fake_exchange_reached"}))
            };
            let response = response.to_string();
            write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
            request
        })
    }

    fn helper_tools(&self, command: &mut Command, fail: bool) -> PathBuf {
        let dir = self.root.join("tools");
        std::fs::create_dir_all(&dir).unwrap();
        let log = self.root.join("helper.log");
        for tool in ["xdg-open", "open", "pbcopy", "wl-copy", "xclip", "xsel"] {
            let script = format!("#!/bin/sh\nprintf '%s %s\\n' '{tool}' \"$*\" >> \"$CK_AUTH_TEST_HELPER_LOG\"\n{}\nexit {}\n", if tool == "open" || tool == "xdg-open" { ":" } else { "/bin/cat > \"$CK_AUTH_TEST_HELPER_INPUT\"" }, u8::from(fail));
            let path = dir.join(tool);
            // A shell writes the file. If this process did, a child that another test
            // starts at that moment would hold it open, and running it would fail with
            // "text file busy".
            let written = Command::new("/bin/sh")
                .args(["-c", "printf %s \"$2\" > \"$1\" && chmod 700 \"$1\"", "sh"])
                .arg(path)
                .arg(script)
                .status()
                .unwrap();
            assert!(written.success());
        }
        command
            .env("PATH", dir)
            .env("CK_AUTH_TEST_HELPER_LOG", &log)
            .env("CK_AUTH_TEST_HELPER_INPUT", self.root.join("clipboard"));
        log
    }
}

#[test]
fn fixture_names_are_unique_when_the_clock_repeats() {
    let now = std::time::UNIX_EPOCH;
    assert_ne!(Fixture::root_name(now), Fixture::root_name(now));
}

// A port probe can hit an unrelated test's listener after the CLI closes its own.
// On Linux, the socket's inode is an identifier that distinguishes the CLI's
// listener from a different listener that later reuses the same port.
#[cfg(target_os = "linux")]
fn callback_listener_inode(callback: SocketAddr) -> String {
    let local = format!("0100007F:{:04X}", callback.port());
    let sockets = std::fs::read_to_string("/proc/net/tcp").unwrap();
    let inode = sockets
        .lines()
        .skip(1)
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields[1] == local && fields[3] == "0A").then(|| fields[9].to_string())
        })
        .expect("this computer must hold the callback LISTEN socket");
    assert_ne!(inode, "0", "the callback listener must have a socket inode");
    inode
}

#[cfg(target_os = "linux")]
fn assert_callback_listener_closed(inode: &str) {
    let sockets = std::fs::read_to_string("/proc/net/tcp").unwrap();
    assert!(
        !sockets
            .lines()
            .skip(1)
            .any(|line| line.split_whitespace().nth(9) == Some(inode)),
        "pasting must close the losing listener (socket inode {inode})"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[should_panic(expected = "pasting must close the losing listener")]
fn callback_listener_closed_rejects_a_live_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let inode = callback_listener_inode(listener.local_addr().unwrap());
    assert_callback_listener_closed(&inode);
}

fn decode(raw: &str) -> String {
    let mut bytes = Vec::new();
    let mut input = raw.bytes();
    while let Some(byte) = input.next() {
        bytes.push(match byte {
            b'+' => b' ',
            b'%' => u8::from_str_radix(
                &String::from_utf8(vec![input.next().unwrap(), input.next().unwrap()]).unwrap(),
                16,
            )
            .unwrap(),
            other => other,
        });
    }
    String::from_utf8(bytes).unwrap()
}

fn param(url: &str, name: &str) -> String {
    url.split_once('?')
        .unwrap()
        .1
        .split('&')
        .find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == name).then(|| decode(value))
        })
        .unwrap()
}

fn callback_address(authorize_url: &str) -> SocketAddr {
    let redirect_uri = param(authorize_url, "redirect_uri");
    let (address, _) = redirect_uri
        .strip_prefix("http://")
        .unwrap()
        .split_once('/')
        .unwrap();
    let address: SocketAddr = address.parse().unwrap();
    assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(
        address.port(),
        0,
        "authorize URL must carry the bound callback port"
    );
    address
}

struct Login {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<std::io::Result<String>>,
    output: String,
    stderr: Option<thread::JoinHandle<String>>,
}

impl Login {
    fn start(command: Command) -> Self {
        Self::start_on(command, Stdio::piped())
    }

    fn start_on(mut command: Command, stdin: Stdio) -> Self {
        let mut child = command
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let stderr = thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = stderr.read_to_end(&mut bytes);
            let mut out = String::from_utf8_lossy(&bytes).into_owned();
            if let Err(error) = result {
                out.push_str(&format!("\nreading stderr: {error}"));
            }
            out
        });
        let (tx, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let read_failed = line.is_err();
                if tx.send(line.map(|line| line + "\n")).is_err() || read_failed {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            lines,
            output: String::new(),
            stderr: Some(stderr),
        }
    }

    fn until(&mut self, needle: &str) {
        let deadline = Instant::now() + HANG_GUARD;
        while !self.output.contains(needle) {
            match self
                .lines
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(Ok(line)) => self.output.push_str(&line),
                Ok(Err(error)) => {
                    self.fail(format_args!("reading stdout: {error}"), Instant::now())
                }
                // Stdout can reach EOF just before the child's exit becomes waitable.
                Err(error) => self.fail(format_args!("waiting for {needle}: {error}"), deadline),
            }
        }
    }

    fn authorize_url(&mut self) -> String {
        self.until("/authorize?");
        self.output
            .lines()
            .find(|line| line.starts_with("  http"))
            .unwrap()
            .trim()
            .to_string()
    }

    fn paste(&mut self, value: &str) {
        writeln!(self.stdin.as_mut().unwrap(), "{value}").unwrap();
    }

    fn wait_for_exit(&mut self, deadline: Instant) -> Option<ExitStatus> {
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn take_stderr(&mut self) -> String {
        self.stderr.take().unwrap().join().unwrap()
    }

    fn fail(&mut self, reason: std::fmt::Arguments<'_>, deadline: Instant) -> ! {
        let status = self.wait_for_exit(deadline).unwrap_or_else(|| {
            let _ = self.child.kill();
            self.child.wait().expect("reap the failed login child")
        });
        let stderr = self.take_stderr();
        // Don't dump the authorization URL or pasted callback in a failure report.
        panic!("{reason}; child: {status}; stderr: {stderr}");
    }

    fn finish(mut self, success: bool) -> String {
        let deadline = Instant::now() + HANG_GUARD;
        let status = self.wait_for_exit(deadline).unwrap_or_else(|| {
            self.fail(format_args!("login did not complete promptly"), deadline)
        });
        while let Ok(line) = self.lines.recv() {
            match line {
                Ok(line) => self.output.push_str(&line),
                Err(error) => self.fail(format_args!("reading stdout: {error}"), deadline),
            }
        }
        let stderr = self.take_stderr();
        assert_eq!(
            status.success(),
            success,
            "child: {status}; stdout: {}\nstderr: {stderr}",
            self.output
        );
        self.output + &stderr
    }
}

#[test]
fn paste_while_listening_completes_without_waiting_and_show_spawns_nothing() {
    let fixture = Fixture::new();
    let server = fixture.exchange(true);
    let mut command = fixture.command("xai", &["--approve-on", "this", "--browser", "show"]);
    let helpers = fixture.helper_tools(&mut command, false);
    let mut login = Login::start(command);
    let url = login.authorize_url();
    let callback = callback_address(&url);
    #[cfg(target_os = "linux")]
    let listener_inode = {
        let inode = callback_listener_inode(callback);
        // process_hardening.rs makes the CLI non-dumpable, hiding its descriptors
        // from same-user /proc/<pid>/fd reads. Prove ownership through its callback
        // page and stdout instead, then verify the same socket is still listening.
        let mut probe = TcpStream::connect(callback).unwrap();
        write!(
            probe,
            "GET /callback?code=ownership-probe&state=wrong-{} HTTP/1.1\r\nHost: localhost\r\n\r\n",
            param(&url, "state")
        )
        .unwrap();
        probe.set_read_timeout(Some(HANG_GUARD)).unwrap();
        let mut page = String::new();
        probe.read_to_string(&mut page).unwrap();
        assert!(
            page.contains("<title>CortexKit · sign-in</title>"),
            "{page}"
        );
        login.until("callback state does not match");
        assert_eq!(
            callback_listener_inode(callback),
            inode,
            "a rejected browser callback must leave the CLI's listener open"
        );
        inode
    };
    assert!(
        TcpListener::bind(callback).is_err(),
        "this computer must hold the callback socket"
    );
    // An incomplete browser request must not monopolize callback input either.
    let mut partial = TcpStream::connect(callback).unwrap();
    partial.write_all(b"GET /callback?code=unfinished").unwrap();
    login.paste(&format!(
        "http://{callback}/callback?code=pasted-now&state={}",
        param(&url, "state")
    ));
    let output = login.finish(true);
    assert!(
        output.contains("logged in and stored oauth:xai"),
        "{output}"
    );
    assert!(
        !output.contains("Where will you approve") && !output.contains("Open it in your browser")
    );
    assert!(!helpers.exists(), "show must not spawn either helper");
    let exchange = server.join().unwrap();
    assert_eq!(exchange["code"], "pasted-now");
    assert_eq!(
        exchange["redirect_uri"],
        format!("http://{callback}/callback")
    );
    use base64::Engine;
    let verifier = exchange["code_verifier"].as_str().unwrap();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
    assert_eq!(param(&url, "code_challenge"), challenge);
    assert_eq!(exchange["code_challenge"], challenge);
    assert!(
        !url.contains(verifier),
        "the PKCE verifier must stay in-process"
    );
    #[cfg(target_os = "linux")]
    assert_callback_listener_closed(&listener_inode);
}

#[test]
fn browser_callback_wins_without_waiting_for_stdin_to_close() {
    let fixture = Fixture::new();
    let server = fixture.exchange(true);
    let command = fixture.command("xai", &["--approve-on", "this", "--browser", "show"]);
    let mut login = Login::start(command);
    let url = login.authorize_url();
    let mut browser = TcpStream::connect(callback_address(&url)).unwrap();
    write!(
        browser,
        "GET /callback?code=from-browser&state={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        param(&url, "state")
    )
    .unwrap();
    browser.set_read_timeout(Some(HANG_GUARD)).unwrap();
    let mut page = String::new();
    browser.read_to_string(&mut page).unwrap();
    assert!(page.contains("<h1>You can close this tab</h1>"));
    assert!(page.contains("CortexKit is finishing your sign-in."));
    assert!(!page.contains("Authentication successful"));
    // Keep the stdin writer alive until the child exits. EOF cannot rescue the race.
    assert!(login.stdin.is_some());
    login.finish(true);
    assert_eq!(server.join().unwrap()["code"], "from-browser");
}

/// The two ends of a new terminal: the keyboard and the program's input.
fn terminal_pair() -> (std::fs::File, std::fs::File) {
    use std::os::fd::FromRawFd;
    let (mut master_fd, mut slave_fd) = (-1, -1);
    // SAFETY: both output pointers are valid; optional arguments request defaults.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    // SAFETY: openpty returned two distinct owned descriptors.
    unsafe {
        (
            std::fs::File::from_raw_fd(master_fd),
            std::fs::File::from_raw_fd(slave_fd),
        )
    }
}

/// Whether `fd` can be read at once, or gets that far within `limit`.
fn readable(fd: &impl std::os::fd::AsRawFd, limit: Duration) -> bool {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll points to one initialized descriptor.
    unsafe { libc::poll(&mut poll, 1, limit.as_millis() as i32) == 1 }
}

/// After the browser has answered, the operating system can ask for the person's
/// password in the same terminal. The sign-in must not still be reading there.
#[test]
fn a_browser_sign_in_lets_go_of_the_terminal() {
    use std::os::fd::AsRawFd;

    let fixture = Fixture::new();
    let (mut master, mut terminal) = terminal_pair();
    // It stays an ordinary input, not the child's controlling terminal, whose input
    // would be thrown away when the child exits.
    let command = fixture.command("xai", &["--approve-on", "this", "--browser", "show"]);
    let mut login = Login::start_on(command, Stdio::from(terminal.try_clone().unwrap()));
    let url = login.authorize_url();
    login.until("then Enter:");
    let mut browser = TcpStream::connect(callback_address(&url)).unwrap();
    write!(
        browser,
        "GET /callback?code=from-browser&state={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        param(&url, "state")
    )
    .unwrap();

    // The CLI connects here only after it has taken the browser's answer.
    assert!(readable(&fixture.token_server, HANG_GUARD));
    master.write_all(b"the next question's answer\n").unwrap();
    fixture.exchange(true).join().unwrap();
    login.finish(true);

    // SAFETY: terminal is a live descriptor; this only stops a failing test's read.
    assert_ne!(
        unsafe { libc::fcntl(terminal.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
        -1
    );
    let mut line = [0; 64];
    let read = terminal.read(&mut line).unwrap();
    assert_eq!(&line[..read], b"the next question's answer\n");
}

/// Ctrl-D hands over an unfinished line. The sign-in must not wait for the rest of it.
#[test]
fn a_browser_sign_in_ends_after_an_unfinished_line_in_the_terminal() {
    use rustix::termios::{tcgetattr, LocalModes};

    let fixture = Fixture::new();
    let (mut master, terminal) = terminal_pair();
    // Typed ahead, so that the test sees it arrive before the CLI can take it.
    master.write_all(b"half a code\x04").unwrap();
    assert!(readable(&terminal, HANG_GUARD));
    let command = fixture.command("xai", &["--approve-on", "this", "--browser", "show"]);
    let mut login = Login::start_on(command, Stdio::from(terminal.try_clone().unwrap()));
    let url = login.authorize_url();
    login.until("then Enter:");
    let deadline = Instant::now() + HANG_GUARD;
    while readable(&terminal, Duration::ZERO) {
        assert!(
            Instant::now() < deadline,
            "the unfinished line was not read"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let mut browser = TcpStream::connect(callback_address(&url)).unwrap();
    write!(
        browser,
        "GET /callback?code=from-browser&state={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        param(&url, "state")
    )
    .unwrap();
    // The CLI connects here only after it has let go of the terminal.
    assert!(
        readable(&fixture.token_server, HANG_GUARD),
        "the sign-in still waits for the rest of the line"
    );
    let server = fixture.exchange(true);
    login.finish(true);
    assert_eq!(server.join().unwrap()["code"], "from-browser");
    let modes = tcgetattr(&terminal).unwrap().local_modes;
    assert!(modes.contains(LocalModes::ECHO), "typing must show again");
}

/// The person said no in the browser, so waiting for another answer can't help.
#[test]
fn provider_denial_ends_the_sign_in_from_the_browser_or_a_paste() {
    const DECLINED: &str = "You declined the sign-in. Nothing was saved.";
    let options = ["--approve-on", "this", "--browser", "show"];
    // Snowflake has its own driver. Its account goes in the authorize URL.
    let snowflake = [&["--account", "org-account"], &options[..]].concat();
    for (provider, options) in [("xai", &options[..]), ("snowflake", &snowflake)] {
        for paste in [false, true] {
            let fixture = Fixture::new();
            let mut login = Login::start(fixture.command(provider, options));
            let url = login.authorize_url();
            let state = param(&url, "state");
            if paste {
                login.paste(&format!("error=access_denied&state={state}"));
            } else {
                let redirect = param(&url, "redirect_uri");
                let path = redirect.splitn(4, '/').nth(3).unwrap();
                let mut browser = TcpStream::connect(callback_address(&url)).unwrap();
                write!(
                    browser,
                    "GET /{path}?error=access_denied&state={state} HTTP/1.1\r\nHost: localhost\r\n\r\n"
                )
                .unwrap();
                browser.set_read_timeout(Some(HANG_GUARD)).unwrap();
                let mut page = String::new();
                browser.read_to_string(&mut page).unwrap();
                assert!(page.contains("400 Bad Request"));
                assert!(page.contains("<h1>This sign-in didn't come through</h1>"));
            }
            let output = login.finish(false);
            assert!(output.contains(DECLINED), "{provider} {paste}: {output}");
        }
    }
}

/// Devin and Snowflake have their own drivers. `--approve-on` decides there too, also on
/// a computer without a display.
#[test]
fn providers_with_their_own_driver_follow_the_chosen_computer() {
    let account = ["--account", "org-account"];
    for (provider, account, location) in [
        ("snowflake", &account[..], "other"),
        ("snowflake", &account[..], "this"),
        // Devin's callback port is fixed, so another program can hold it. That's why its
        // sign-in on this computer isn't tried here.
        ("devin", &[][..], "other"),
    ] {
        let fixture = Fixture::new();
        let flags = [account, &["--approve-on", location, "--browser", "show"]].concat();
        let mut command = fixture.command(provider, &flags);
        if location == "this" {
            command.env_remove("DISPLAY");
        }
        let mut login = Login::start(command);
        let url = login.authorize_url();
        login.paste(&format!(
            "error=access_denied&state={}",
            param(&url, "state")
        ));
        let output = login.finish(false);
        assert_eq!(
            output.contains("Approve in the browser on this computer"),
            location == "this",
            "{provider} {location}: {output}"
        );
        assert_eq!(
            output.contains("copy the full callback URL from the browser"),
            location == "other",
            "{provider} {location}: {output}"
        );
    }
}

#[test]
fn opening_a_browser_for_another_computer_is_refused_before_anything_opens() {
    for provider in ["cursor", "devin", "snowflake", "digitalocean", "xai"] {
        let fixture = Fixture::new();
        let mut flags = vec!["--approve-on", "other", "--browser", "open"];
        if provider == "snowflake" {
            flags.extend(["--account", "org-account"]);
        }
        let mut command = fixture.command(provider, &flags);
        let helpers = fixture.helper_tools(&mut command, false);
        let output = Login::start(command).finish(false);
        assert!(
            output.contains("--browser open requires --approve-on this"),
            "{provider}: {output}"
        );
        assert!(!output.contains("Use this URL"), "{provider}: {output}");
        assert!(!helpers.exists(), "{provider} started a helper");
    }
}

/// Without `--approve-on`, a computer without a display counts as one where nobody can
/// approve: no sign-in opens a browser there, and none waits for a callback.
#[cfg(target_os = "linux")]
#[test]
fn without_a_display_every_sign_in_expects_the_approval_on_another_computer() {
    let account = ["--account", "org-account"];
    for (provider, account) in [
        ("cursor", &[][..]),
        ("devin", &[][..]),
        ("snowflake", &account[..]),
        ("digitalocean", &[][..]),
        ("xai", &[][..]),
    ] {
        let headless = |browser: &str| {
            let fixture = Fixture::new();
            let flags = [account, &["--browser", browser]].concat();
            let mut command = fixture.command(provider, &flags);
            command.env_remove("DISPLAY");
            (fixture, command)
        };
        let (fixture, mut command) = headless("open");
        let helpers = fixture.helper_tools(&mut command, false);
        let output = Login::start(command).finish(false);
        assert!(
            output.contains("--browser open requires --approve-on this"),
            "{provider}: {output}"
        );
        assert!(!output.contains("Use this URL"), "{provider}: {output}");
        assert!(!helpers.exists(), "{provider} started a helper");

        // Cursor's sign-in asks its real service for the answer and has no paste.
        if provider != "cursor" {
            let (_fixture, command) = headless("show");
            let mut login = Login::start(command);
            login.stdin = None;
            let output = login.finish(false);
            assert!(output.contains("Use this URL"), "{provider}: {output}");
            assert!(
                !output.contains("Approve in the browser on this computer"),
                "{provider}: {output}"
            );
        }
    }
}

#[test]
fn new_openai_api_keys_and_chatgpt_sign_in_list_distinct_provider_ids() {
    let fixture = Fixture::new();
    let server = fixture.exchange(true);
    let mut login =
        Login::start(fixture.command("openai", &["--approve-on", "other", "--browser", "show"]));
    let url = login.authorize_url();
    login.paste(&format!(
        "{}?code=fixture-code&state={}",
        param(&url, "redirect_uri"),
        param(&url, "state"),
    ));
    login.finish(true);
    assert_eq!(server.join().unwrap()["code"], "fixture-code");

    let payload = fixture.root.join("api-key");
    std::fs::write(&payload, "fixture-api-key").unwrap();
    let put = |id: &str, flags: &[&str]| {
        let out = fixture
            .vault_command()
            .args(["put", "--id", id, "--payload-file"])
            .arg(&payload)
            .args(flags)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "put {id}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    put("apikey:openai", &[]);
    put("apikey:openai:work", &[]);
    put("apikey:openai:legacy", &["--provider-id", "openai"]);

    let out = fixture
        .vault_command()
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "list: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rows = listed["credentials"].as_array().unwrap();
    for (id, method, provider_id) in [
        ("chatgpt:openai", "chatgpt", "openai"),
        ("apikey:openai:legacy", "apikey", "openai"),
        ("apikey:openai", "apikey", "openai-platform"),
        ("apikey:openai:work", "apikey", "openai-platform"),
    ] {
        let row = rows.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(row["auth_method"], method, "{id}");
        assert_eq!(row["provider_ids"], json!([provider_id]), "{id}");
    }

    let report = fixture
        .vault_command()
        .arg("provider-report")
        .output()
        .unwrap();
    assert!(
        report.status.success(),
        "provider-report: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert_eq!(
        String::from_utf8(report.stdout).unwrap(),
        "ID\tSTORED\tTABLE\napikey:openai:legacy\t[\"openai\"]\t[\"openai-platform\"]\n"
    );
}

fn stored_version(fixture: &Fixture, id: &str) -> Value {
    let out = fixture
        .vault_command()
        .args(["list", "--json"])
        .output()
        .unwrap();
    let listed: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rows = listed["credentials"].as_array().unwrap();
    rows.iter().find(|row| row["id"] == id).unwrap()["record_version"].clone()
}

/// The browser was signed in to another account than the saved one.
#[test]
fn another_account_needs_the_flag_without_a_terminal() {
    let fixture = Fixture::new();
    let base = ["--approve-on", "other", "--browser", "show"];
    let sign_in = |user: &str, flags: &[&str], success: bool| {
        let server = fixture.exchange_as(user);
        let mut login = Login::start(fixture.command("xai", &[&base[..], flags].concat()));
        let url = login.authorize_url();
        login.paste(&format!("code#{}", param(&url, "state")));
        let output = login.finish(success);
        server.join().unwrap();
        output
    };
    sign_in("user-anna", &[], true);
    let refused = sign_in("user-ben", &["--replace"], false);
    for part in [
        "user-anna@example.com",
        "user-ben@example.com",
        "--replace-account",
        "Nothing was saved.",
    ] {
        assert!(refused.contains(part), "{refused}");
    }
    assert!(!refused.contains("Replace it?"), "{refused}");
    assert_eq!(stored_version(&fixture, "oauth:xai"), 1);

    sign_in("user-anna", &["--replace"], true);
    assert_eq!(stored_version(&fixture, "oauth:xai"), 2);
    sign_in("user-ben", &["--replace", "--replace-account"], true);
    assert_eq!(stored_version(&fixture, "oauth:xai"), 3);
}

#[test]
fn a_terminal_asks_before_another_account_replaces_the_saved_one() {
    for (answer, replaced) in [(&b"y"[..], true), (b"n", false), (b"\r", false)] {
        let fixture = Fixture::new();
        let server = fixture.exchange_as("user-anna");
        let mut login =
            Login::start(fixture.command("xai", &["--approve-on", "other", "--browser", "show"]));
        let url = login.authorize_url();
        login.paste(&format!("code#{}", param(&url, "state")));
        login.finish(true);
        server.join().unwrap();

        let server = fixture.exchange_as("user-ben");
        let mut command = fixture.command(
            "xai",
            &["--approve-on", "this", "--browser", "copy", "--replace"],
        );
        command.env("TERM", "xterm-256color");
        fixture.helper_tools(&mut command, false);
        // The copied link reaches the browser, which answers on the callback port.
        let clipboard = fixture.root.join("clipboard");
        let browser = thread::spawn(move || {
            let deadline = Instant::now() + HANG_GUARD;
            let url = loop {
                let url = std::fs::read_to_string(&clipboard).unwrap_or_default();
                if url.contains("state=") && url.contains("redirect_uri=") {
                    break url;
                }
                assert!(Instant::now() < deadline, "no link was copied");
                thread::sleep(Duration::from_millis(10));
            };
            let mut browser = TcpStream::connect(callback_address(&url)).unwrap();
            write!(
                browser,
                "GET /callback?code=from-browser&state={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
                param(&url, "state")
            )
            .unwrap();
        });
        let (status, output) =
            terminal_cli::run_for(command, &[("Replace it?", answer, false)], HANG_GUARD);
        browser.join().unwrap();
        server.join().unwrap();
        let (accounts, _) = output.split_once("Replace it?").expect("the question");
        assert!(
            accounts.contains("user-anna@example.com") && accounts.contains("user-ben@example.com")
        );
        assert_eq!(status.success(), replaced, "{output}");
        let version = if replaced { 2 } else { 1 };
        assert_eq!(stored_version(&fixture, "oauth:xai"), version, "{output}");
    }
}

#[test]
fn another_device_binds_nothing_and_bad_pastes_let_the_user_retry() {
    let fixture = Fixture::new();
    let server = fixture.exchange(true);
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut login = Login::start(fixture.command_with_callback(
        "xai",
        &["--approve-on", "other", "--browser", "show"],
        occupied.local_addr().unwrap(),
    ));
    let url = login.authorize_url();
    assert_eq!(callback_address(&url), occupied.local_addr().unwrap());
    login.paste("not a callback");
    login.until("Could not parse the login callback");
    login.paste("old-code#wrong-state");
    login.until("callback state does not match");
    login.paste(&format!("fresh-code#{}", param(&url, "state")));
    let output = login.finish(true);
    assert!(
        output.matches("paste it here, then Enter:").count() >= 3,
        "{output}"
    );
    assert!(!output.contains("at any time"));
    assert_eq!(server.join().unwrap()["code"], "fresh-code");
}

#[test]
fn anthropic_cli_requests_one_year_on_both_redirects() {
    for location in ["this", "other"] {
        let fixture = Fixture::new();
        // A refused exchange lets the wire test stop before the profile lookup.
        let server = fixture.exchange(false);
        let mut login = Login::start(fixture.command(
            "anthropic",
            &["--approve-on", location, "--browser", "show"],
        ));
        let url = login.authorize_url();
        let redirect = param(&url, "redirect_uri");
        let state = param(&url, "state");
        assert_eq!(param(&url, "scope"), "user:profile user:inference");
        if location == "this" {
            let mut socket = TcpStream::connect(callback_address(&url)).unwrap();
            write!(
                socket,
                "GET /callback?code=fixture-code&state={state} HTTP/1.1\r\nHost: localhost\r\n\r\n"
            )
            .unwrap();
            socket.set_read_timeout(Some(HANG_GUARD)).unwrap();
            let mut page = String::new();
            socket.read_to_string(&mut page).unwrap();
            assert!(page.contains("<h1>You can close this tab</h1>"));
        } else {
            assert_eq!(redirect, format!("{}/code", fixture.origin));
            login.paste(&format!("fixture-code#{state}"));
        }
        login.finish(false);
        let exchange = server.join().unwrap();
        assert_eq!(exchange["redirect_uri"], redirect);
        assert_eq!(exchange["expires_in"], 31_536_000);
    }
}

#[test]
fn non_tty_defaults_show_and_headless_defaults_to_another_device() {
    for headless in [false, true] {
        let fixture = Fixture::new();
        let server = fixture.exchange(true);
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let another_device = cfg!(target_os = "linux") && headless;
        let mut command = if another_device {
            fixture.command_with_callback("xai", &[], occupied.local_addr().unwrap())
        } else {
            fixture.command("xai", &[])
        };
        if headless {
            command.env_remove("DISPLAY");
        }
        let helpers = fixture.helper_tools(&mut command, false);
        let mut login = Login::start(command);
        let url = login.authorize_url();
        let callback = callback_address(&url);
        if another_device {
            assert_eq!(callback, occupied.local_addr().unwrap());
        } else {
            assert!(TcpListener::bind(callback).is_err());
        }
        login.paste(&format!("code#{}", param(&url, "state")));
        let output = login.finish(true);
        assert!(
            !output.contains("Where will you approve") && !output.contains("or copy the link?")
        );
        assert_eq!(output.contains("at any time"), !another_device);
        assert!(!helpers.exists());
        server.join().unwrap();
    }
    let output = cli().arg("login").stdin(Stdio::null()).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("needs --provider"));
}

#[test]
fn interactive_browser_choice_precedes_the_link_and_callback_wait() {
    for (location, question, show) in [
        (
            "this",
            "Open it in your browser, or copy the link?",
            &b"\x1b[B\x1b[B\r"[..],
        ),
        ("other", "Copy the link, or just show it?", &b"\x1b[B\r"[..]),
    ] {
        let fixture = Fixture::new();
        let mut command =
            fixture.command("anthropic", &["--approve-on", location, "--no-listener"]);
        command.env("TERM", "xterm-256color");
        let helpers = fixture.helper_tools(&mut command, false);
        let paste_prompt = "After approving, the page shows a short code";
        // A rejected paste proves callback input is being read without another menu.
        let (status, output) = terminal_cli::run(
            command,
            &[
                ("Just show it", show, false),
                (paste_prompt, b"not a callback\r", true),
                ("Could not parse the login callback", b"\x04", true),
            ],
        );
        let url_prefix = format!("  {}/authorize?", fixture.origin);
        let url = output
            .lines()
            .find(|line| line.starts_with(&url_prefix))
            .expect("expected a fake authorization URL")
            .trim();
        let transcript = output.replace(url, "[URL redacted]");
        println!("Anthropic login (--approve-on {location} --no-listener):\n{transcript}");

        let (before_url, after_url) = transcript.split_once("[URL redacted]").unwrap();
        let (before_heading, _) = before_url
            .split_once("in a browser signed into the account to custody:")
            .unwrap();
        assert!(
            before_heading.contains(question),
            "{location}: the browser question must precede the URL"
        );
        let (before_wait, _) = after_url.split_once(paste_prompt).unwrap();
        assert!(
            before_wait.trim().is_empty(),
            "{location}: the paste instructions must immediately follow the URL"
        );
        assert_eq!(output.matches(url).count(), 1);
        assert!(!helpers.exists());
        assert!(!status.success());
        assert!(output.contains("Could not parse the login callback"));
        assert!(output.contains("stdin closed before a valid login callback was received"));
    }
}

#[test]
#[ignore = "the plan rules are off: PLAN_RULES_SHOWN"]
fn a_new_plan_sign_in_offers_the_api_key_first() {
    for (provider, rules, key_prompt) in [
        (
            "anthropic",
            "https://code.claude.com/docs/en/legal-and-compliance",
            "Enter API key for Anthropic (API Key)",
        ),
        (
            "antigravity",
            "https://antigravity.google/terms/",
            "Enter API key for Google AI Studio (API Key)",
        ),
    ] {
        let fixture = Fixture::new();
        let mut command = fixture.command(provider, &["--approve-on", "other"]);
        command.env("TERM", "xterm-256color");
        let (status, output) = terminal_cli::run(
            command,
            &[
                ("Sign in anyway", b"\r", false),
                (key_prompt, b"\x03", false),
            ],
        );
        assert!(!status.success());
        let (before, _) = output.split_once("Use an API key instead").unwrap();
        assert!(before.contains(rules), "{output}");
        assert!(!output.contains("Copy the link"), "{output}");
    }
}

#[test]
#[ignore = "the plan rules are off: PLAN_RULES_SHOWN"]
fn a_new_gemini_cli_sign_in_points_to_the_api_key() {
    let fixture = Fixture::new();
    let output = fixture
        .command("google", &["--id", "oauth:google", "--sign-in-anyway"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("Use an API key: ck auth login --provider google"),
        "{stderr}"
    );
}

#[test]
#[ignore = "the plan rules are off: PLAN_RULES_SHOWN"]
fn a_new_plan_sign_in_without_a_terminal_needs_the_flag() {
    let fixture = Fixture::new();
    let output = fixture
        .command("anthropic", &["--approve-on", "other", "--browser", "show"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("Anthropic doesn't allow using a Claude plan"));
    assert!(stderr.contains("add --sign-in-anyway"), "{stderr}");
    assert!(stderr.contains("ck auth login --provider anthropic --id apikey:anthropic"));
    assert!(output.stdout.is_empty());

    // Signing in again to an existing login was decided before.
    let output = fixture
        .command(
            "anthropic",
            &["--approve-on", "other", "--browser", "show", "--replace"],
        )
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("doesn't allow"), "{stderr}");
}

#[test]
fn a_new_plan_sign_in_starts_without_a_question() {
    let fixture = Fixture::new();
    for provider in ["anthropic", "antigravity", "google"] {
        let output = fixture
            .command(provider, &["--approve-on", "other", "--browser", "show"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let shown = [output.stdout, output.stderr].concat();
        let shown = String::from_utf8_lossy(&shown);
        assert!(!shown.contains("doesn't allow"), "{provider}: {shown}");
        assert!(shown.contains("/authorize?"), "{provider}: {shown}");
    }
}

#[test]
fn clipboard_gets_the_url_once_on_stdin_and_not_in_argv() {
    let fixture = Fixture::new();
    let server = fixture.exchange(true);
    let mut command = fixture.command("xai", &["--approve-on", "other", "--browser", "copy"]);
    let helpers = fixture.helper_tools(&mut command, false);
    let mut login = Login::start(command);
    let url = login.authorize_url();
    login.until("paste it here, then Enter:");
    assert_eq!(
        std::fs::read_to_string(fixture.root.join("clipboard")).unwrap(),
        url
    );
    let expected = if cfg!(target_os = "macos") {
        "pbcopy \n"
    } else {
        "xclip -selection clipboard\n"
    };
    assert_eq!(std::fs::read_to_string(helpers).unwrap(), expected);
    login.paste(&format!("code#{}", param(&url, "state")));
    login.finish(true);
    server.join().unwrap();
}

#[test]
fn explicit_open_runs_the_opener_once() {
    let fixture = Fixture::new();
    let server = fixture.exchange(true);
    let mut command = fixture.command("xai", &["--approve-on", "this", "--browser", "open"]);
    let helpers = fixture.helper_tools(&mut command, false);
    let mut login = Login::start(command);
    let url = login.authorize_url();
    assert!(TcpListener::bind(callback_address(&url)).is_err());
    login.paste(&format!("code#{}", param(&url, "state")));
    login.finish(true);
    server.join().unwrap();
    let tool = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    assert_eq!(
        std::fs::read_to_string(helpers).unwrap(),
        format!("{tool} {url}\n")
    );
    assert!(!fixture.root.join("clipboard").exists());
}

#[test]
fn clipboard_failure_shows_the_url_and_still_accepts_a_callback() {
    let fixture = Fixture::new();
    let server = fixture.exchange(true);
    let mut command = fixture.command("xai", &["--approve-on", "other", "--browser", "copy"]);
    fixture.helper_tools(&mut command, true);
    let mut login = Login::start(command);
    let url = login.authorize_url();
    login.until("Could not copy the link to the clipboard");
    login.paste(&format!("code#{}", param(&url, "state")));
    let output = login.finish(true);
    assert_eq!(output.matches(&url).count(), 1);
    assert!(output.contains("Use the URL above instead."));
    server.join().unwrap();
}

#[test]
#[should_panic(expected = "child: exit status: 1; stderr: error: callback port is in use")]
fn login_wait_reports_a_child_refusal_before_the_url() {
    let fixture = Fixture::new();
    // Hold an explicit callback port so the CLI refuses before writing to stdout.
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut login = Login::start(fixture.command_with_callback(
        "antigravity",
        &["--approve-on", "this", "--browser", "show"],
        occupied.local_addr().unwrap(),
    ));
    login.authorize_url();
}

#[test]
fn google_busy_callback_port_refuses_without_authorization_url() {
    let fixture = Fixture::new();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let output = fixture
        .command_with_callback(
            "antigravity",
            &["--approve-on", "this", "--browser", "show"],
            occupied.local_addr().unwrap(),
        )
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("port is in use"), "{stderr}");
    assert!(
        stderr.contains("retry") && stderr.contains("--approve-on other"),
        "{stderr}"
    );
    assert!(
        !stdout.contains("/authorize?") && !stderr.contains("/authorize?"),
        "{stdout}\n{stderr}"
    );
}

#[test]
fn digitalocean_busy_callback_port_refuses_without_authorization_url() {
    let fixture = Fixture::new();
    let _occupied = TcpListener::bind("127.0.0.1:1456").unwrap();
    let output = fixture
        .command(
            "digitalocean",
            &["--approve-on", "this", "--browser", "show"],
        )
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("port is in use"), "{stderr}");
    assert!(
        stderr.contains("retry") && stderr.contains("--approve-on other"),
        "{stderr}"
    );
    assert!(
        !stdout.contains("response_type=token") && !stderr.contains("response_type=token"),
        "{stdout}\n{stderr}"
    );

    let mut login = Login::start(fixture.command(
        "digitalocean",
        &["--approve-on", "other", "--browser", "show"],
    ));
    login.until("paste it here:");
    login.paste("invalid-fragment");
    login.until("Could not read the login callback.");
    login.stdin = None;
    let output = login.finish(false);
    assert!(output.contains("response_type=token"), "{output}");
}

#[test]
fn google_reuses_concurrent_paste_and_other_device_listener_policy() {
    for location in ["this", "other"] {
        let fixture = Fixture::new();
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        // An exchange refusal proves the real Google driver reached the fake token
        // server without proceeding to its unrelated userinfo/project APIs.
        let server = fixture.exchange(false);
        let flags = ["--approve-on", location, "--browser", "show"];
        let command = if location == "this" {
            fixture.command("antigravity", &flags)
        } else {
            fixture.command_with_callback("antigravity", &flags, occupied_addr)
        };
        let mut login = Login::start(command);
        let url = login.authorize_url();
        let callback = callback_address(&url);
        if location == "other" {
            // Google would refuse before printing a URL if it tried to bind this port.
            assert_eq!(callback, occupied_addr);
        } else {
            assert_ne!(callback, occupied_addr);
            assert!(TcpListener::bind(callback).is_err());
        }
        login.paste("broken");
        login.until("Could not parse the login callback");
        login.paste(&format!("google-code#{}", param(&url, "state")));
        let output = login.finish(false);
        assert!(
            output.contains("Google token endpoint rejected the authorization code"),
            "{output}"
        );
        let exchange = server.join().unwrap();
        assert_eq!(exchange["code"], "google-code");
        assert_eq!(exchange["redirect_uri"], param(&url, "redirect_uri"));
    }
}

#[test]
fn proprietary_browser_flow_uses_the_action_choice_instead_of_auto_opening() {
    let fixture = Fixture::new();
    let mut command = fixture.command("digitalocean", &["--no-listener", "--browser", "show"]);
    let helpers = fixture.helper_tools(&mut command, false);
    command.stdin(Stdio::piped());
    let mut login = Login::start(command);
    login.until("paste it here:");
    // A paste that doesn't fit is asked for again, as for every other sign-in.
    login.paste("invalid-fragment");
    login.until("Could not read the login callback.");
    login.stdin = None;
    login.finish(false);
    assert!(!helpers.exists());
}

/// Run explicitly to capture both real dialoguer menus against a local fake provider.
#[test]
#[ignore = "manual terminal transcript; run with --ignored --nocapture"]
fn manual_this_computer_and_another_device_transcripts() {
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;

    for other in [false, true] {
        let fixture = Fixture::new();
        let server = fixture.exchange(true);
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut command = if other {
            fixture.command_with_callback("xai", &[], occupied.local_addr().unwrap())
        } else {
            fixture.command("xai", &[])
        };
        let helpers = fixture.helper_tools(&mut command, false);
        let (mut master_fd, mut slave_fd) = (-1, -1);
        // openpty initializes both owned descriptors; no Rust references cross exec.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master_fd,
                    &mut slave_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        let mut master = unsafe { File::from_raw_fd(master_fd) };
        let slave = unsafe { File::from_raw_fd(slave_fd) };
        unsafe {
            assert_ne!(
                libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC),
                -1
            );
            assert_ne!(
                libc::fcntl(slave.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC),
                -1
            );
            assert_ne!(
                libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK),
                -1
            );
        }
        command
            .env("TERM", "xterm-256color")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        // Give dialoguer the same controlling terminal and session as a shell login.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1
                    || libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0) == -1
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let deadline = Instant::now() + HANG_GUARD;
        let mut output = String::new();
        let mut stage = 0;
        let mut inputs = Vec::new();
        loop {
            let mut buffer = [0; 8192];
            match master.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => output.push_str(&String::from_utf8_lossy(&buffer[..n])),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
                Err(error) => panic!("reading terminal: {error}"),
            }
            let next = match stage {
                0 if output.contains("Where will you approve this login?") => Some(if other {
                    "\x1b[B\r".to_string()
                } else {
                    "\r".to_string()
                }),
                1 if output.contains(if other {
                    "Copy the link, or just show it?"
                } else {
                    "Open it in your browser, or copy the link?"
                }) =>
                {
                    Some(if other {
                        "\x1b[B\r".to_string()
                    } else {
                        "\x1b[B\x1b[B\r".to_string()
                    })
                }
                2 if output.contains("paste it here, then Enter:") => {
                    let url = output
                        .lines()
                        .find(|line| line.starts_with("  http://"))
                        .unwrap()
                        .trim();
                    let callback = callback_address(url);
                    if other {
                        assert_eq!(callback, occupied.local_addr().unwrap());
                    } else {
                        assert!(TcpListener::bind(callback).is_err());
                    }
                    Some(format!("manual-code#{}\r", param(url, "state")))
                }
                _ => None,
            };
            if let Some(input) = next {
                master.write_all(input.as_bytes()).unwrap();
                inputs.push(input);
                stage += 1;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                panic!("terminal login timed out: {output}");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let status = child.wait().unwrap();
        assert!(status.success(), "{output}");
        assert_eq!(stage, 3);
        assert!(
            output.contains("logged in and stored oauth:xai"),
            "{output}"
        );
        assert!(!helpers.exists());
        assert_eq!(server.join().unwrap()["code"], "manual-code");
        println!(
            "TRANSCRIPT_JSON {}",
            json!({
                "approval": if other { "another device" } else { "this computer" },
                "command": format!("ck auth login --provider xai --data-dir {} --key-path {}", fixture.root.join("vault").display(), fixture.root.join("master.key").display()),
                "terminal_output": output,
                "input_bytes": inputs,
                "exit_code": status.code(),
            })
        );
    }
}

#[test]
fn a_bad_paste_does_not_cancel_a_browser_callback_in_progress() {
    let fixture = Fixture::new();
    let server = fixture.exchange(true);
    let command = fixture.command("xai", &["--approve-on", "this", "--browser", "show"]);
    let mut login = Login::start(command);
    let url = login.authorize_url();
    let callback = callback_address(&url);
    let mut browser = match TcpStream::connect(callback) {
        Ok(browser) => browser,
        Err(error) => {
            let _ = login.child.kill();
            let output = login.finish(false);
            panic!("connecting to callback {callback}: {error}; {output}");
        }
    };
    write!(
        browser,
        "GET /callback?code=fragmented-browser&state={}",
        param(&url, "state")
    )
    .unwrap();
    // Leave a request unfinished while the terminal rejects a pasted line.
    thread::sleep(Duration::from_millis(100));
    login.paste("not a callback");
    login.until("Could not parse the login callback");
    browser
        .write_all(b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    login.finish(true);
    assert_eq!(server.join().unwrap()["code"], "fragmented-browser");
}
