//! After a sign-in: offer to install the program that its chats run through.
//!
//! Chats on some plans run through the provider's own program, for example Claude Code.
//! Without that program every chat is refused, although the sign-in itself worked. The
//! module that runs those programs knows which sign-ins need which one, so no such list
//! is kept here.
//!
//! The sign-in is already stored when this runs. Nothing here returns an error, and
//! everything is written to stderr, so scripts see the same exit code and stdout.

use std::future::Future;
use std::io::IsTerminal;
use std::pin::{pin, Pin};
use std::time::Duration;

use credentials_core::catalog::LOGIN_PROVIDERS;
use credentials_core::display_name::validate_display_name;
use dialoguer::console::{Key, Term};
use serde::Deserialize;
use serde_json::{json, Value};

use super::api_key_login::API_KEY_PROVIDERS;
use super::cli_support::backup_recover::flow::approval_sentence;
use super::route_client::{self, ManagementCallError, ManagementRoute, RouteStream};
use super::{browser_login, has_flag, parse_credential_id, tokio_block_on, AuthMethod, GlobalArgs};

const HARNESS_MODULE_ID: &str = "thalamus-harness";
/// How long a finished sign-in may wait to learn whether a program is missing. It covers
/// connecting, opening the route and the first answer together.
const STATUS_MAX_WAIT: Duration = Duration::from_secs(5);
/// The install request is answered only after the person has verified it's them.
const INSTALL_MAX_WAIT: Duration = Duration::from_secs(600);
const POLL_EVERY: Duration = Duration::from_secs(1);
/// How long the progress of a started install is shown. The sign-in was finished before it,
/// and the service installs on its own, so a stuck download must not hold up the command.
const PROGRESS_MAX_WAIT: Duration = Duration::from_secs(600);

/// The version is known not to work, although the program starts.
const KNOWN_BROKEN: &str = "known_broken";
const UNREACHABLE: &str = "The CortexKit service stopped answering.";

/// Offer the program that the sign-in `id` needs, if this computer has no usable one.
pub(super) fn offer(global: &GlobalArgs, args: &[String], id: &str) {
    let Some(connection_file) = &global.subc_conn else {
        return;
    };
    let mut screen = Terminal {
        // The question is drawn on stderr and answered on stdin.
        can_ask: browser_login::stdin_is_terminal()
            && std::io::stderr().is_terminal()
            && !has_flag(args, "--json"),
        progress_shown: false,
    };
    tokio_block_on(run(
        route_client::connect_local_or_tcp(connection_file),
        id,
        &mut screen,
        async {
            if tokio::signal::ctrl_c().await.is_err() {
                std::future::pending::<()>().await;
            }
        },
    ));
}

/// The terminal as this flow uses it. Tests record the calls instead.
trait Screen {
    type Confirm;

    fn can_ask(&self) -> bool;
    /// Yes only when the person typed it. Enter alone, Ctrl-C and a read error mean no.
    /// `interrupt` ends on Ctrl-C and may have ended when this returns no.
    async fn ask(&mut self, question: &str, interrupt: Pin<&mut impl Future<Output = ()>>) -> bool;
    /// Let "Verify it's you" ask in this terminal until the returned value is dropped.
    fn confirm(&mut self) -> Self::Confirm;
    /// Replace the progress line.
    fn progress(&mut self, line: &str);
    /// Print a lasting line in place of the progress line.
    fn say(&mut self, line: &str);
}

struct Terminal {
    can_ask: bool,
    progress_shown: bool,
}

impl Screen for Terminal {
    type Confirm = subc_client_rs::terminal_confirm::TerminalConfirm;

    fn can_ask(&self) -> bool {
        self.can_ask
    }

    /// `dialoguer::Confirm` clears only the last row before it draws its answer, which
    /// garbles a question that is wider than the terminal. It can also return on the bare
    /// `y`, and the Enter typed after it would then answer the password question of
    /// "Verify it's you".
    async fn ask(
        &mut self,
        question: &str,
        mut interrupt: Pin<&mut impl Future<Output = ()>>,
    ) -> bool {
        let term = Term::stderr();
        let mut answer = String::new();
        #[cfg(windows)]
        if super::console_input::begin_question().is_err() {
            return false;
        }
        let _ = term.write_str(&format!("{question} [y/N] "));
        loop {
            match next_key(&term, interrupt.as_mut()).await {
                Ok(Key::Enter) => break,
                Ok(Key::Char(typed)) if !typed.is_control() => {
                    answer.push(typed);
                    let _ = term.write_str(typed.encode_utf8(&mut [0; 4]));
                }
                Ok(Key::Backspace) if answer.pop().is_some() => {
                    let _ = term.clear_chars(1);
                }
                Ok(Key::CtrlC) | Err(_) => {
                    answer.clear();
                    break;
                }
                Ok(_) => {}
            }
        }
        let _ = term.write_line("");
        matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    }

    fn confirm(&mut self) -> Self::Confirm {
        subc_client_rs::terminal_confirm::enable()
    }

    fn progress(&mut self, line: &str) {
        let term = Term::stderr();
        let _ = term.clear_line();
        let _ = term.write_str(line);
        self.progress_shown = true;
    }

    fn say(&mut self, line: &str) {
        if std::mem::take(&mut self.progress_shown) {
            let _ = Term::stderr().clear_line();
        }
        eprintln!("{line}");
    }
}

/// The next key, with Ctrl-C as one of them.
#[cfg(unix)]
async fn next_key(
    term: &Term,
    _interrupt: Pin<&mut impl Future<Output = ()>>,
) -> std::io::Result<Key> {
    // The variant that isn't raw leaves Ctrl-C to the signal, which nothing looks at while
    // this read blocks.
    term.read_key_raw()
}

/// On Windows Ctrl-C arrives as a signal, not a key.
#[cfg(not(unix))]
async fn next_key(
    _term: &Term,
    interrupt: Pin<&mut impl Future<Output = ()>>,
) -> std::io::Result<Key> {
    tokio::select! {
        biased;
        () = interrupt => Ok(Key::CtrlC),
        key = super::console_input::next_key() => key,
    }
}

/// `connect` opens the connection to the service, and `interrupt` ends on Ctrl-C.
async fn run<S: RouteStream>(
    connect: impl Future<Output = Result<S, String>>,
    id: &str,
    screen: &mut impl Screen,
    interrupt: impl Future<Output = ()>,
) {
    // Polled here first, before anything can wait: from then on Ctrl-C no longer ends the
    // process with an error code after a sign-in that succeeded.
    let mut interrupt = pin!(interrupt);
    let first = tokio::select! {
        biased;
        () = &mut interrupt => return,
        first = first_status(connect) => first,
    };
    // Without a readable status nobody knows that a program is missing.
    let Some((mut route, rows)) = first else {
        return;
    };
    let Some(row) = rows.into_iter().find(|row| row.is_missing_for(id)) else {
        return;
    };
    let need = Need {
        chats: chats(id),
        name: row.name(),
        harness: row.harness.clone(),
    };
    if !screen.can_ask() || !screen.ask(&need.question(&row), interrupt.as_mut()).await {
        screen.say(&need.with_command());
        return;
    }

    // Until the answer is there, the terminal belongs to "Verify it's you".
    let confirm = screen.confirm();
    let started = tokio::select! {
        biased;
        () = &mut interrupt => None,
        started = route.call(
            "harness.install",
            json!({ "harness": need.harness }),
            INSTALL_MAX_WAIT,
        ) => Some(started),
    };
    drop(confirm);
    let mut row = match started {
        None => return screen.say(&need.with_command()),
        Some(Err(error)) => return screen.say(&need.refused(error)),
        Some(Ok(reply)) => decode::<Row>(reply),
    };
    let mut out_of_time = pin!(tokio::time::sleep(PROGRESS_MAX_WAIT));
    loop {
        match &row {
            Some(row) if row.state == State::Ready => {
                return screen.say(&match row.version() {
                    Some(version) => format!("{} {version} is installed.", need.name),
                    None => format!("{} is installed.", need.name),
                });
            }
            Some(row) if row.state == State::Installing => {
                screen.progress(&progress(&need.name, row));
            }
            Some(row) => return screen.say(&need.failed(row.reason_code.as_deref())),
            None => return screen.say(&need.failed(None)),
        }
        let status = tokio::select! {
            biased;
            () = &mut interrupt => {
                return screen.say("The install goes on in the background.");
            }
            () = &mut out_of_time => {
                return screen.say(
                    "The install takes longer and goes on in the background. \
                     Check it later with `ck harness status`.",
                );
            }
            status = async {
                tokio::time::sleep(POLL_EVERY).await;
                route.call("harness.status", json!({}), route_client::RPC_TIMEOUT).await
            } => status,
        };
        row = match status {
            Ok(reply) => decode::<Status>(reply).and_then(|status| {
                status
                    .harnesses
                    .into_iter()
                    .find(|row| row.harness == need.harness)
            }),
            Err(error) => return screen.say(&need.refused(error)),
        };
    }
}

async fn first_status<S: RouteStream>(
    connect: impl Future<Output = Result<S, String>>,
) -> Option<(ManagementRoute<S>, Vec<Row>)> {
    tokio::time::timeout(STATUS_MAX_WAIT, async {
        let stream = connect.await.ok()?;
        let mut route = ManagementRoute::open(stream, HARNESS_MODULE_ID)
            .await
            .ok()?;
        let reply = route
            .call("harness.status", json!({}), STATUS_MAX_WAIT)
            .await
            .ok()?;
        Some((route, decode::<Status>(reply)?.harnesses))
    })
    .await
    .ok()?
}

#[derive(Deserialize)]
struct Reply<T> {
    result: T,
}

#[derive(Deserialize)]
struct Status {
    harnesses: Vec<Row>,
}

/// One program on this computer.
#[derive(Debug, Deserialize)]
struct Row {
    harness: String,
    state: State,
    /// The vault id prefixes of the sign-ins that need this program.
    #[serde(default)]
    sign_ins: Vec<String>,
    display_name: Option<String>,
    label: Option<String>,
    version: Option<String>,
    path: Option<String>,
    source: Option<String>,
    reason_code: Option<String>,
    /// The size of the download that an install would start.
    download_bytes: Option<u64>,
    received_bytes: Option<u64>,
    total_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Ready,
    NotInstalled,
    NeedsUpdate,
    Installing,
    Failed,
    /// A state added after this program was built. It says nothing about what's missing.
    #[serde(other)]
    Unknown,
}

fn decode<T: serde::de::DeserializeOwned>(reply: Value) -> Option<T> {
    serde_json::from_value::<Reply<T>>(reply)
        .ok()
        .map(|reply| reply.result)
}

impl Row {
    fn is_missing_for(&self, id: &str) -> bool {
        let needed = self.sign_ins.iter().any(|prefix| {
            id.strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
        });
        // The harness id becomes part of a command that the person is told to run.
        let id_is_plain = self
            .harness
            .starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && self
                .harness
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'));
        needed && id_is_plain && self.state != State::Unknown && !self.is_usable()
    }

    /// While an update is downloaded, and after one failed, the row still carries the
    /// version and label of the program that is there. That one keeps working.
    fn is_usable(&self) -> bool {
        match self.state {
            State::Ready => true,
            State::Installing | State::Failed => {
                self.version.is_some() && self.label.as_deref().is_some_and(|l| l != KNOWN_BROKEN)
            }
            State::NotInstalled | State::NeedsUpdate | State::Unknown => false,
        }
    }

    fn name(&self) -> String {
        if let Some(name) = self
            .display_name
            .as_deref()
            .and_then(|name| validate_display_name(name).ok())
        {
            return name;
        }
        // Names that capitalising the words of the id would get wrong.
        if self.harness == "opencode" {
            return "OpenCode".into();
        }
        self.harness
            .split('-')
            .map(|word| {
                let mut rest = word.chars();
                rest.next().map_or_else(String::new, |first| {
                    format!("{}{}", first.to_ascii_uppercase(), rest.as_str())
                })
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn version(&self) -> Option<String> {
        validate_display_name(self.version.as_deref()?).ok()
    }
}

/// Whose chats need the program, as the start of a sentence.
fn chats(id: &str) -> String {
    let belongs = |default_id: &str| {
        id.strip_prefix(default_id)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
    };
    if parse_credential_id(id).method == Some(AuthMethod::ApiKey) {
        match API_KEY_PROVIDERS.iter().find(|p| belongs(p.default_id)) {
            Some(provider) => format!("Chats with your {} key", provider.display_name),
            None => "Chats with this key".into(),
        }
    } else {
        match LOGIN_PROVIDERS
            .iter()
            .find(|p| belongs(p.default_id))
            .and_then(|p| p.connector_display_name)
        {
            Some(name) => format!("Chats on your {name} plan"),
            None => "Chats with this sign-in".into(),
        }
    }
}

struct Need {
    chats: String,
    name: String,
    harness: String,
}

impl Need {
    fn question(&self, row: &Row) -> String {
        let Self { chats, name, .. } = self;
        let known_broken =
            row.state == State::NeedsUpdate || row.label.as_deref() == Some(KNOWN_BROKEN);
        let missing = if known_broken {
            let version = row.version().map(|v| format!(" {v}")).unwrap_or_default();
            format!(
                "{name}{version} on this computer is known not to work. \
                 {chats} need a version that works."
            )
        } else if row.state == State::Failed && (row.path.is_some() || row.source.is_some()) {
            format!("{name} on this computer doesn't work. {chats} need it.")
        } else {
            format!("{name} isn't installed on this computer. {chats} need it.")
        };
        match row.download_bytes {
            Some(bytes) => format!(
                "{missing} Install it now (about {} MB)?",
                megabytes(bytes).max(1)
            ),
            None => format!("{missing} Install it now?"),
        }
    }

    fn without_command(&self) -> String {
        format!("{} need {}.", self.chats, self.name)
    }

    fn with_command(&self) -> String {
        format!(
            "{} Install it with `ck harness install {}`.",
            self.without_command(),
            self.harness
        )
    }

    /// The install was started and ended without the program.
    fn failed(&self, reason_code: Option<&str>) -> String {
        let reason = match reason_code {
            Some("download_failed") => "The download failed.".into(),
            Some("checksum_mismatch") => {
                "The download wasn't the expected file, so it wasn't installed.".into()
            }
            Some("disk_full") => "There isn't enough free space on the disk.".into(),
            Some("doesnt_start") => format!("The installed {} doesn't start.", self.name),
            Some("unsafe_path") => {
                format!("The folder for {} isn't safe to install into.", self.name)
            }
            _ => self.general_failure(),
        };
        format!("{reason} {}", self.with_command())
    }

    /// The service didn't start the install, or stopped answering while it ran.
    fn refused(&self, error: ManagementCallError) -> String {
        let name = &self.name;
        let (code, detail) = match error {
            ManagementCallError::Refused { code, reason } => (code, reason),
            ManagementCallError::Unavailable | ManagementCallError::Indeterminate => {
                return format!("{UNREACHABLE} {}", self.with_command());
            }
        };
        let reason = match code.as_str() {
            // The same command would be refused again, so it isn't named.
            "unsupported_platform" => {
                return format!(
                    "{name} can't be installed on this kind of computer. {}",
                    self.without_command()
                );
            }
            "unsupported_harness" => {
                return format!(
                    "CortexKit can't install {name} for you. {}",
                    self.without_command()
                );
            }
            "busy" => format!("{name} is in use or being installed right now."),
            "no_list" => "CortexKit has no current list of versions to install.".into(),
            "list_damaged" => "CortexKit's list of versions is damaged.".into(),
            "not_listed" => format!("CortexKit has no version of {name} to install right now."),
            "update_required" => format!("CortexKit needs an update before it installs {name}."),
            "harness_broken" => {
                format!("Your settings choose a version of {name} that is known not to work.")
            }
            "install_state_damaged" => format!("CortexKit's record of {name} is damaged."),
            "unsafe_path" => return self.failed(Some("unsafe_path")),
            code => {
                approval_sentence(code, detail.as_deref()).unwrap_or_else(|| self.general_failure())
            }
        };
        format!("{reason} {}", self.with_command())
    }

    fn general_failure(&self) -> String {
        format!("{} couldn't be installed.", self.name)
    }
}

fn progress(name: &str, row: &Row) -> String {
    let received = row.received_bytes.unwrap_or(0);
    match row.total_bytes {
        Some(total) if total > 0 && received >= total => format!("Installing {name}…"),
        Some(total) => format!(
            "Downloading {name}: {} of {} MB",
            megabytes(received),
            megabytes(total).max(1)
        ),
        None if received > 0 => format!("Downloading {name}: {} MB", megabytes(received)),
        None => format!("Downloading {name}…"),
    }
}

fn megabytes(bytes: u64) -> u64 {
    bytes.saturating_add(500_000) / 1_000_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::rc::Rc;
    use subc_protocol::{Flags, Frame, FrameType, Priority};
    use subc_transport::{read_frame, write_frame};
    use tokio::io::DuplexStream;
    use tokio::time::Instant;

    const CLAUDE: &str = "oauth:anthropic";
    const NEED_CLAUDE: &str = "Chats on your Claude plan need Claude Code. \
                               Install it with `ck harness install claude-code`.";
    /// The digest of the set's own checksum list, so the copy can't drift with its list.
    const SAMPLE_SUMS_SHA256: &str =
        "460c15e70e06ad47f4bac3c1d6b4ea97d2cfe767b599d6d865c1fda974b34395";

    fn samples_dir() -> PathBuf {
        PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../credentials-module"
        ))
        .join("tests/fixtures/thalamus-harness/thalamus-harness-install-v1.1")
    }

    fn sample(name: &str) -> Value {
        let path = samples_dir().join(name);
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        serde_json::from_slice(&bytes).unwrap()
    }

    fn status(name: &str) -> Value {
        sample(&format!("{name}.reply.json"))
    }

    /// `status-not-installed` with the Claude Code row changed.
    fn claude_row(change: impl FnOnce(&mut Value)) -> Value {
        let mut reply = status("status-not-installed");
        change(&mut reply["result"]["harnesses"][0]);
        reply
    }

    type Log = Rc<RefCell<Vec<String>>>;

    struct Recorded {
        can_ask: bool,
        yes: bool,
        log: Log,
    }

    struct Confirm(Log);

    impl Drop for Confirm {
        fn drop(&mut self) {
            self.0.borrow_mut().push("verify: off".into());
        }
    }

    impl Screen for Recorded {
        type Confirm = Confirm;

        fn can_ask(&self) -> bool {
            self.can_ask
        }

        async fn ask(
            &mut self,
            question: &str,
            _interrupt: Pin<&mut impl Future<Output = ()>>,
        ) -> bool {
            self.log.borrow_mut().push(format!("ask: {question}"));
            self.yes
        }

        fn confirm(&mut self) -> Confirm {
            self.log.borrow_mut().push("verify: on".into());
            Confirm(self.log.clone())
        }

        fn progress(&mut self, line: &str) {
            self.log.borrow_mut().push(format!("progress: {line}"));
        }

        fn say(&mut self, line: &str) {
            self.log.borrow_mut().push(format!("say: {line}"));
        }
    }

    enum Step {
        /// The next request must be this method; answer it.
        Reply(&'static str, Value),
        /// Answer only after this long.
        Late(&'static str, Duration, Value),
        /// Read the request and never answer.
        Silent(&'static str),
        /// Answer with bytes that aren't JSON.
        Garbage(&'static str),
        /// Press Ctrl-C now.
        Interrupt,
    }
    use Step::{Garbage, Interrupt, Late, Reply, Silent};

    const STATUS: &str = "harness.status";
    const INSTALL: &str = "harness.install";

    async fn next(stream: &mut DuplexStream) -> Option<(Frame, Value)> {
        let frame = read_frame(stream).await.unwrap()?;
        let body = serde_json::from_slice(&frame.body).unwrap();
        Some((frame, body))
    }

    async fn answer(stream: &mut DuplexStream, request: &Frame, body: &[u8], error: bool) {
        let ty = if error {
            FrameType::Error
        } else {
            FrameType::Response
        };
        let frame = Frame::build(
            ty,
            Flags::new(false, Priority::Interactive, false),
            request.header.channel,
            request.header.epoch,
            request.header.corr,
            body.to_vec(),
        )
        .unwrap();
        // The client may have stopped waiting already.
        let _ = write_frame(stream, &frame).await;
    }

    /// Run the flow against a stand-in service that expects exactly `steps`. Returns what
    /// the screen showed, in order.
    async fn play(id: &str, can_ask: bool, yes: bool, steps: Vec<Step>) -> Vec<String> {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let log = Log::default();
        let mut screen = Recorded {
            can_ask,
            yes,
            log: log.clone(),
        };
        let (interrupt, interrupted) = tokio::sync::oneshot::channel::<()>();
        let service = async move {
            let mut interrupt = Some(interrupt);
            let (open, body) = next(&mut server).await.expect("route.open");
            assert_eq!(body["op"], "route.open");
            assert_eq!(
                body["target"],
                json!({ "kind": "management_surface", "module_id": "thalamus-harness" })
            );
            assert!(body.get("consumer_identity").is_none());
            answer(
                &mut server,
                &open,
                br#"{"route_channel":7,"route_epoch":3}"#,
                false,
            )
            .await;
            for step in steps {
                let method = match &step {
                    Reply(method, _) | Late(method, _, _) | Silent(method) | Garbage(method) => {
                        *method
                    }
                    Interrupt => {
                        interrupt.take().unwrap().send(()).unwrap();
                        continue;
                    }
                };
                let (request, body) = next(&mut server).await.expect(method);
                let params = if method == INSTALL {
                    sample("download-start.params.json")
                } else {
                    sample("status-ready.params.json")
                };
                assert_eq!(body, json!({ "method": method, "params": params }));
                match step {
                    Reply(_, reply) => {
                        let error = reply.get("code").is_some();
                        let bytes = serde_json::to_vec(&reply).unwrap();
                        answer(&mut server, &request, &bytes, error).await;
                    }
                    Late(_, delay, reply) => {
                        tokio::time::sleep(delay).await;
                        let bytes = serde_json::to_vec(&reply).unwrap();
                        answer(&mut server, &request, &bytes, false).await;
                    }
                    Garbage(_) => answer(&mut server, &request, b"not JSON", false).await,
                    Silent(_) | Interrupt => {}
                }
            }
            assert!(
                next(&mut server).await.is_none(),
                "a request after the last expected one"
            );
        };
        let flow = async {
            run(async { Ok(client) }, id, &mut screen, async {
                if interrupted.await.is_err() {
                    std::future::pending::<()>().await;
                }
            })
            .await;
        };
        tokio::join!(flow, service);
        drop(screen);
        let shown = log.borrow().clone();
        shown
    }

    fn lines(shown: &[&str]) -> Vec<String> {
        shown.iter().map(|line| (*line).to_owned()).collect()
    }

    #[test]
    fn every_recorded_harness_reply_is_read() {
        let sums = std::fs::read(samples_dir().join("SHA256SUMS")).unwrap();
        assert_eq!(format!("{:x}", Sha256::digest(&sums)), SAMPLE_SUMS_SHA256);
        let sums = String::from_utf8(sums).unwrap();
        let mut listed = vec!["SHA256SUMS".to_owned()];
        let (mut statuses, mut rows, mut refusals) = (0, 0, 0);
        for line in sums.lines() {
            let (digest, name) = line.split_once("  ").unwrap();
            let bytes = std::fs::read(samples_dir().join(name)).unwrap();
            assert_eq!(format!("{:x}", Sha256::digest(&bytes)), digest, "{name}");
            listed.push(name.to_owned());
            if !name.ends_with(".reply.json") {
                continue;
            }
            let reply = sample(name);
            if let Some(code) = reply["code"].as_str() {
                refusals += 1;
                let shown = need_claude().refused(ManagementCallError::Refused {
                    code: code.to_owned(),
                    reason: None,
                });
                assert!(!shown.contains(code), "{name}: {shown}");
                assert!(
                    !shown.contains(reply["message"].as_str().unwrap()),
                    "{name}: {shown}"
                );
            } else if reply["result"].get("harnesses").is_some() {
                statuses += 1;
                let status = decode::<Status>(reply).unwrap_or_else(|| panic!("{name}"));
                assert_eq!(status.harnesses.len(), 4, "{name}");
                assert!(
                    status.harnesses.iter().all(|r| r.state != State::Unknown),
                    "{name}"
                );
            } else {
                rows += 1;
                let row = decode::<Row>(reply).unwrap_or_else(|| panic!("{name}"));
                assert_eq!(row.harness, "claude-code", "{name}");
                assert_ne!(row.state, State::Unknown, "{name}");
            }
        }
        assert_eq!((statuses, rows, refusals), (15, 6, 11));
        let mut present: Vec<_> = std::fs::read_dir(samples_dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        present.sort();
        listed.sort();
        assert_eq!(present, listed);
    }

    fn need_claude() -> Need {
        Need {
            chats: chats(CLAUDE),
            name: "Claude Code".into(),
            harness: "claude-code".into(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_usable_harness_or_an_unrelated_sign_in_shows_nothing() {
        // Claude Code was installed by CortexKit, Antigravity by the person.
        for id in [
            CLAUDE,
            "oauth:anthropic:work",
            "antigravity:google",
            "antigravity:google:work",
        ] {
            let shown = play(id, true, true, vec![Reply(STATUS, status("status-ready"))]).await;
            assert_eq!(shown, lines(&[]), "{id}");
        }
        for id in [
            "oauth:xai",
            "apikey:anthropic",
            "oauth:anthropic-gw-team",
            "oauth",
        ] {
            let reply = status("status-not-installed");
            let shown = play(id, true, true, vec![Reply(STATUS, reply)]).await;
            assert_eq!(shown, lines(&[]), "{id}");
        }
        // An update that runs or failed leaves the earlier version in place.
        for state in ["installing", "failed"] {
            let mut reply = status("status-ready");
            reply["result"]["harnesses"][0]["state"] = json!(state);
            let shown = play(CLAUDE, true, true, vec![Reply(STATUS, reply)]).await;
            assert_eq!(shown, lines(&[]), "{state}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_refused_or_unreadable_harness_status_shows_nothing() {
        for step in [
            Reply(STATUS, sample("refusal-no-list.reply.json")),
            Reply(STATUS, json!({ "result": {} })),
            Reply(
                STATUS,
                json!({ "result": { "harnesses": [{ "state": "failed" }] } }),
            ),
            Reply(STATUS, claude_row(|row| row["state"] = json!("resting"))),
            Reply(
                STATUS,
                claude_row(|row| row["harness"] = json!("x; reboot")),
            ),
            Garbage(STATUS),
            Silent(STATUS),
        ] {
            assert_eq!(play(CLAUDE, true, true, vec![step]).await, lines(&[]));
        }

        let log = Log::default();
        let mut screen = Recorded {
            can_ask: true,
            yes: true,
            log: log.clone(),
        };
        run::<DuplexStream>(
            async { Err("no service".into()) },
            CLAUDE,
            &mut screen,
            std::future::pending(),
        )
        .await;

        // The service is there, but the module isn't.
        let (client, mut server) = tokio::io::duplex(1024);
        tokio::join!(
            run(
                async { Ok(client) },
                CLAUDE,
                &mut screen,
                std::future::pending()
            ),
            async {
                let (open, _) = next(&mut server).await.unwrap();
                answer(&mut server, &open, br#"{"message":"no module"}"#, true).await;
                assert!(next(&mut server).await.is_none());
            }
        );
        assert!(log.borrow().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_harness_status_counts_before_five_seconds_and_not_after() {
        let step = Duration::from_millis(1);
        for (delay, shown) in [
            (STATUS_MAX_WAIT - step, vec![format!("say: {NEED_CLAUDE}")]),
            (STATUS_MAX_WAIT + step, vec![]),
        ] {
            let reply = status("status-not-installed");
            assert_eq!(
                play(CLAUDE, false, false, vec![Late(STATUS, delay, reply)]).await,
                shown,
                "{delay:?}"
            );
        }

        // The limit covers the connection too.
        let started = Instant::now();
        let mut screen = Recorded {
            can_ask: true,
            yes: true,
            log: Log::default(),
        };
        run::<DuplexStream>(
            std::future::pending(),
            CLAUDE,
            &mut screen,
            std::future::pending(),
        )
        .await;
        assert_eq!(started.elapsed(), STATUS_MAX_WAIT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_no_or_no_terminal_shows_the_harness_command_and_installs_nothing() {
        let missing = || vec![Reply(STATUS, status("status-not-installed"))];
        assert_eq!(
            play(CLAUDE, false, true, missing()).await,
            vec![format!("say: {NEED_CLAUDE}")]
        );
        assert_eq!(
            play("oauth:anthropic:work", true, false, missing()).await,
            vec![
                "ask: Claude Code isn't installed on this computer. Chats on your Claude plan \
                 need it. Install it now (about 1 MB)?"
                    .to_owned(),
                format!("say: {NEED_CLAUDE}"),
            ]
        );
        assert_eq!(
            play("antigravity:google", true, false, missing()).await,
            lines(&[
                "ask: Antigravity isn't installed on this computer. Chats on your Antigravity \
                 plan need it. Install it now?",
                "say: Chats on your Antigravity plan need Antigravity. \
                 Install it with `ck harness install antigravity`.",
            ])
        );
        // An API key isn't a plan.
        assert_eq!(
            play("apikey:opencode-zen", true, false, missing()).await,
            lines(&[
                "ask: OpenCode isn't installed on this computer. Chats with your OpenCode Zen \
                 key need it. Install it now?",
                "say: Chats with your OpenCode Zen key need OpenCode. \
                 Install it with `ck harness install opencode`.",
            ])
        );
    }

    #[test]
    fn the_harness_question_says_what_is_wrong_and_how_big_it_is() {
        let question = |reply: Value| {
            let row = decode::<Status>(reply).unwrap().harnesses.remove(0);
            assert!(row.is_missing_for(CLAUDE));
            let mut need = need_claude();
            need.name = row.name();
            need.question(&row)
        };
        assert_eq!(
            question(claude_row(|row| row["download_bytes"] = json!(229_600_000))),
            "Claude Code isn't installed on this computer. Chats on your Claude plan need it. \
             Install it now (about 230 MB)?"
        );
        assert_eq!(
            question(claude_row(|row| {
                row["display_name"] = json!("Claude Code CLI");
                row.as_object_mut().unwrap().remove("download_bytes");
            })),
            "Claude Code CLI isn't installed on this computer. Chats on your Claude plan need \
             it. Install it now?"
        );
        // A name that could move the cursor isn't shown.
        assert!(question(claude_row(
            |row| row["display_name"] = json!("\u{1b}[2JClaude")
        ))
        .starts_with("Claude Code isn't installed"));
        for name in [
            "explicit-known-broken",
            "download-failed",
            "download-in-progress",
        ] {
            assert_eq!(
                question(status(name)),
                "Claude Code 2.1.9 on this computer is known not to work. Chats on your Claude \
                 plan need a version that works. Install it now (about 1 MB)?",
                "{name}"
            );
        }
        for name in [
            "explicit-not-a-file",
            "explicit-probe-failed",
            "failed-internal",
        ] {
            assert!(
                question(status(name)).starts_with("Claude Code on this computer doesn't work."),
                "{name}"
            );
        }
        // The last download failed and left nothing behind.
        assert!(question(status("failed-disk-full")).starts_with("Claude Code isn't installed"));
    }

    fn downloading(received: u64, total: Option<u64>) -> Value {
        claude_row(|row| {
            row["state"] = json!("installing");
            row["received_bytes"] = json!(received);
            if let Some(total) = total {
                row["total_bytes"] = json!(total);
            }
        })
    }

    #[tokio::test(start_paused = true)]
    async fn a_yes_installs_the_harness_and_polls_once_a_second_until_it_is_ready() {
        let started = Instant::now();
        let shown = play(
            CLAUDE,
            true,
            true,
            vec![
                Reply(STATUS, status("status-not-installed")),
                Reply(INSTALL, status("download-start")),
                Reply(STATUS, downloading(12_300_000, None)),
                Reply(STATUS, downloading(100_000_000, Some(230_000_000))),
                Reply(STATUS, downloading(230_000_000, Some(230_000_000))),
                Reply(STATUS, status("status-ready")),
            ],
        )
        .await;
        assert_eq!(
            shown[1..],
            lines(&[
                // Nothing is drawn while the service may ask "Verify it's you".
                "verify: on",
                "verify: off",
                "progress: Downloading Claude Code…",
                "progress: Downloading Claude Code: 12 MB",
                "progress: Downloading Claude Code: 100 of 230 MB",
                "progress: Installing Claude Code…",
                "say: Claude Code 2.1.8 is installed.",
            ])
        );
        assert_eq!(started.elapsed(), 4 * POLL_EVERY);
    }

    #[tokio::test(start_paused = true)]
    async fn ctrl_c_during_the_harness_download_leaves_the_install_running() {
        let shown = play(
            CLAUDE,
            true,
            true,
            vec![
                Reply(STATUS, status("status-not-installed")),
                Reply(INSTALL, status("download-start")),
                Reply(STATUS, downloading(1, Some(4_000_000))),
                Interrupt,
            ],
        )
        .await;
        assert_eq!(
            shown.last().unwrap(),
            "say: The install goes on in the background."
        );

        // Before the service agreed to install, nothing goes on.
        let shown = play(
            CLAUDE,
            true,
            true,
            vec![
                Reply(STATUS, status("status-not-installed")),
                Silent(INSTALL),
                Interrupt,
            ],
        )
        .await;
        assert_eq!(
            shown[1..],
            [
                "verify: on".to_owned(),
                "verify: off".to_owned(),
                format!("say: {NEED_CLAUDE}")
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_harness_install_answer_counts_before_ten_minutes_and_not_after() {
        let step = Duration::from_millis(1);
        for (delay, last) in [
            (
                INSTALL_MAX_WAIT - step,
                "say: Claude Code is installed.".to_owned(),
            ),
            (
                INSTALL_MAX_WAIT + step,
                format!("say: The CortexKit service stopped answering. {NEED_CLAUDE}"),
            ),
        ] {
            let ready = json!({ "result": { "harness": "claude-code", "state": "ready" } });
            let shown = play(
                CLAUDE,
                true,
                true,
                vec![
                    Reply(STATUS, status("status-not-installed")),
                    Late(INSTALL, delay, ready),
                ],
            )
            .await;
            assert_eq!(shown.last(), Some(&last), "{delay:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn harness_progress_is_shown_for_up_to_ten_minutes_and_the_install_goes_on() {
        const LATER: &str = "say: The install takes longer and goes on in the background. \
                             Check it later with `ck harness status`.";
        // One install request, then one status request a second. `play` refuses any other.
        let polled = |times: u64| {
            let mut steps = vec![
                Reply(STATUS, status("status-not-installed")),
                Reply(INSTALL, status("download-start")),
            ];
            steps.extend((0..times).map(|_| Reply(STATUS, downloading(5_000_000, None))));
            steps
        };
        let started = Instant::now();
        let shown = play(CLAUDE, true, true, polled(599)).await;
        assert_eq!(shown.last().unwrap(), LATER);
        assert_eq!(started.elapsed(), PROGRESS_MAX_WAIT);

        // The last status request is sent one second before the end.
        for (delay_ms, last) in [
            (999, "say: Claude Code 2.1.8 is installed."),
            (1_001, LATER),
        ] {
            let mut steps = polled(598);
            steps.push(Late(
                STATUS,
                Duration::from_millis(delay_ms),
                status("status-ready"),
            ));
            let shown = play(CLAUDE, true, true, steps).await;
            assert_eq!(shown.last().unwrap(), last, "{delay_ms}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_harness_install_says_why_in_words() {
        let failed = |code: Value| {
            claude_row(|row| {
                row["state"] = json!("failed");
                row["reason"] = json!("raw text from the service");
                row["reason_code"] = code;
            })
        };
        for (reply, reason) in [
            (
                status("download-failed-before-transfer"),
                "The download failed.",
            ),
            (
                status("download-too-long"),
                "The download wasn't the expected file, so it wasn't installed.",
            ),
            (
                status("failed-disk-full"),
                "There isn't enough free space on the disk.",
            ),
            (
                status("explicit-probe-failed"),
                "The installed Claude Code doesn't start.",
            ),
            (
                status("failed-unsafe-path"),
                "The folder for Claude Code isn't safe to install into.",
            ),
            (
                status("failed-internal"),
                "Claude Code couldn't be installed.",
            ),
            (
                failed(json!("moon_phase")),
                "Claude Code couldn't be installed.",
            ),
            (failed(Value::Null), "Claude Code couldn't be installed."),
            // The row went back to having no program, or vanished.
            (
                status("status-not-installed"),
                "Claude Code couldn't be installed.",
            ),
            (
                json!({ "result": { "harnesses": [] } }),
                "Claude Code couldn't be installed.",
            ),
        ] {
            let shown = play(
                CLAUDE,
                true,
                true,
                vec![
                    Reply(STATUS, status("status-not-installed")),
                    Reply(INSTALL, status("download-start")),
                    Reply(STATUS, reply),
                ],
            )
            .await;
            assert_eq!(
                shown.last().unwrap(),
                &format!("say: {reason} {NEED_CLAUDE}")
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_harness_install_says_why_in_words() {
        for (reply, text) in [
            (
                sample("refusal-unsupported-platform.reply.json"),
                "Claude Code can't be installed on this kind of computer. \
                 Chats on your Claude plan need Claude Code."
                    .to_owned(),
            ),
            (
                sample("refusal-no-list.reply.json"),
                format!("CortexKit has no current list of versions to install. {NEED_CLAUDE}"),
            ),
            (
                sample("refusal-busy.reply.json"),
                format!("Claude Code is in use or being installed right now. {NEED_CLAUDE}"),
            ),
            (
                sample("refusal-invalid-params.reply.json"),
                format!("Claude Code couldn't be installed. {NEED_CLAUDE}"),
            ),
            (
                json!({ "code": "moon_phase", "message": "raw text" }),
                format!("Claude Code couldn't be installed. {NEED_CLAUDE}"),
            ),
            (
                json!({ "code": "operator_declined", "message": "raw text" }),
                format!("You declined Verify it's you. {NEED_CLAUDE}"),
            ),
            (
                json!({
                    "code": "operator_presence_unavailable",
                    "message": "raw text",
                    "detail": { "reason": "moon_phase" },
                }),
                format!("Verifying it's you didn't complete. {NEED_CLAUDE}"),
            ),
        ] {
            let shown = play(
                CLAUDE,
                true,
                true,
                vec![
                    Reply(STATUS, status("status-not-installed")),
                    Reply(INSTALL, reply),
                ],
            )
            .await;
            assert_eq!(
                shown[1..],
                [
                    "verify: on".to_owned(),
                    "verify: off".to_owned(),
                    format!("say: {text}")
                ]
            );
        }
    }
}
