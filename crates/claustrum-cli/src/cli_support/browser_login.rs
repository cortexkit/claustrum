//! Presentation and concurrent callback input for authorization-code logins.

use std::io::{IsTerminal, Write};
use std::process::{Command, Stdio};

use credentials_core::oauth_login::{Callback, LoginTokens};

use super::login_listener::CallbackRefusal;
use crate::{has_flag, login_listener, no_local_display, optional, CliError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApproveOn {
    This,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserAction {
    Open,
    Copy,
    Show,
}

/// Local fake endpoints for process-level tests. Release builds cannot redirect
/// authorization or token exchange through an environment variable.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub fn test_endpoint(field: &str, default: &'static str) -> &'static str {
    let Some(value) = std::env::var("CK_AUTH_TEST_LOGIN_WIRE")
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|config| config.get(field)?.as_str().map(str::to_string))
    else {
        return default;
    };
    assert!(
        value.starts_with("http://127.0.0.1:"),
        "fake OAuth must stay on numeric loopback"
    );
    Box::leak(value.into_boxed_str())
}

#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub fn test_wire(
    wire: &credentials_core::catalog::LoginProvider,
) -> credentials_core::catalog::LoginProvider {
    credentials_core::catalog::LoginProvider {
        authorize_url: test_endpoint("authorize_url", wire.authorize_url),
        token_url: test_endpoint("token_url", wire.token_url),
        redirect_uri: test_endpoint("redirect_uri", wire.redirect_uri),
        code_redirect_uri: wire
            .code_redirect_uri
            .map(|uri| test_endpoint("code_redirect_uri", uri)),
        ..*wire
    }
}

#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub(super) fn test_wire_for_listener(
    wire: &credentials_core::catalog::LoginProvider,
    listener: Option<&login_listener::CallbackListener>,
) -> Result<credentials_core::catalog::LoginProvider, CliError> {
    Ok(credentials_core::catalog::LoginProvider {
        redirect_uri: test_redirect_for_listener(wire.redirect_uri, listener)?,
        ..*wire
    })
}

#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub(super) fn test_redirect_for_listener(
    redirect_uri: &'static str,
    listener: Option<&login_listener::CallbackListener>,
) -> Result<&'static str, CliError> {
    // A fake redirect can ask the kernel to choose a port rather than release a
    // reservation and race to rebind it. Use that same port in both OAuth requests.
    match (redirect_uri.strip_prefix("http://127.0.0.1:0/"), listener) {
        (Some(path), Some(listener)) => {
            let addr = listener
                .local_addr()
                .map_err(|e| CliError::Io(format!("reading test callback address: {e}")))?;
            Ok(Box::leak(format!("http://{addr}/{path}").into_boxed_str()))
        }
        _ => Ok(redirect_uri),
    }
}

fn pick(prompt: &str, items: &[&str], default: usize) -> Result<usize, CliError> {
    dialoguer::Select::with_theme(&dialoguer::theme::ColorfulTheme::default())
        .with_prompt(prompt)
        .items(items)
        .default(default)
        .interact()
        .map_err(|e| CliError::Io(format!("reading login choice: {e}")))
}

fn choice_flag(args: &[String], flag: &str) -> Result<Option<String>, CliError> {
    match optional(args, flag) {
        Some(value) if !value.starts_with("--") => Ok(Some(value)),
        None if !has_flag(args, flag) => Ok(None),
        _ => Err(CliError::Usage(format!("{flag} needs a value"))),
    }
}

/// Where `--approve-on` says that the login is approved. `None` without the flag.
fn named_location(args: &[String]) -> Result<Option<ApproveOn>, CliError> {
    match choice_flag(args, "--approve-on")?.as_deref() {
        Some("this") => Ok(Some(ApproveOn::This)),
        Some("other") => Ok(Some(ApproveOn::Other)),
        Some(_) => Err(CliError::Usage("--approve-on must be this or other".into())),
        None => Ok(None),
    }
}

/// Where a login is approved when neither a flag nor a person says so: a computer without a
/// display has no browser.
fn default_location() -> ApproveOn {
    if no_local_display() {
        ApproveOn::Other
    } else {
        ApproveOn::This
    }
}

/// Where the login is approved. Refuses a `--browser` that contradicts it before anything is
/// opened. Only a sign-in that `asks` puts the question to a person at a terminal.
pub(super) fn checked_location(args: &[String], asks: bool) -> Result<ApproveOn, CliError> {
    let location = if asks {
        approve_on(args)?
    } else {
        named_location(args)?.unwrap_or_else(default_location)
    };
    named_action(args, location)?;
    Ok(location)
}

pub fn approve_on(args: &[String]) -> Result<ApproveOn, CliError> {
    let default = default_location();
    match named_location(args)? {
        Some(location) => Ok(location),
        None if !std::io::stdin().is_terminal() => Ok(default),
        None => Ok(
            if pick(
                "Where will you approve this login?",
                &[
                    "In a browser on this computer",
                    "On another device (paste the result back here)",
                ],
                usize::from(default == ApproveOn::Other),
            )? == 0
            {
                ApproveOn::This
            } else {
                ApproveOn::Other
            },
        ),
    }
}

/// What the flags say to do with the link. `None` when the person has to be asked.
fn named_action(args: &[String], location: ApproveOn) -> Result<Option<BrowserAction>, CliError> {
    if has_flag(args, "--no-browser")
        && choice_flag(args, "--browser")?.is_some_and(|value| value != "show")
    {
        return Err(CliError::Usage(
            "--no-browser cannot be combined with --browser open or copy".into(),
        ));
    }
    let action = match choice_flag(args, "--browser")?.as_deref() {
        Some("open") => BrowserAction::Open,
        Some("copy") => BrowserAction::Copy,
        Some("show") => BrowserAction::Show,
        Some(_) => {
            return Err(CliError::Usage(
                "--browser must be open, copy or show".into(),
            ))
        }
        None if has_flag(args, "--no-browser") || !std::io::stdin().is_terminal() => {
            BrowserAction::Show
        }
        None => return Ok(None),
    };
    if location == ApproveOn::Other && action == BrowserAction::Open {
        return Err(CliError::Usage(
            "--browser open requires --approve-on this".into(),
        ));
    }
    Ok(Some(action))
}

pub fn browser_action(args: &[String], location: ApproveOn) -> Result<BrowserAction, CliError> {
    Ok(match named_action(args, location)? {
        Some(action) => action,
        None if location == ApproveOn::This => match pick(
            "Open it in your browser, or copy the link?",
            &["Open in browser", "Copy link to clipboard", "Just show it"],
            0,
        )? {
            0 => BrowserAction::Open,
            1 => BrowserAction::Copy,
            _ => BrowserAction::Show,
        },
        None => match pick(
            "Copy the link, or just show it?",
            &["Copy link to clipboard", "Just show it"],
            0,
        )? {
            0 => BrowserAction::Copy,
            _ => BrowserAction::Show,
        },
    })
}

pub fn choose_and_present(
    args: &[String],
    location: ApproveOn,
    url: &str,
    account: Option<&str>,
) -> Result<(), CliError> {
    choose_and_present_with(args, location, url, account, |line| println!("{line}"))
}

pub(super) fn choose_and_present_with(
    args: &[String],
    location: ApproveOn,
    url: &str,
    account: Option<&str>,
    print: impl Fn(&str),
) -> Result<(), CliError> {
    let action = browser_action(args, location)?;
    let account = account.unwrap_or("the account to custody");
    print(&format!(
        "Use this URL in a browser signed into {account}:\n\n  {url}\n"
    ));
    if let Err(error) = try_present(
        action,
        url,
        |url| crate::open_in_browser(action, url),
        copy_link,
    ) {
        print(&presentation_failure(action, error, "above"));
    }
    Ok(())
}

pub fn present(
    action: BrowserAction,
    url: &str,
    open: impl FnMut(&str) -> std::io::Result<()>,
    copy: impl FnMut(&str) -> std::io::Result<()>,
) {
    if let Err(error) = try_present(action, url, open, copy) {
        println!("{}", presentation_failure(action, error, "below"));
        println!("  {url}");
    }
}

/// Keep presentation side effects injectable, so showing a link cannot silently
/// start a browser or clipboard helper.
fn try_present(
    action: BrowserAction,
    url: &str,
    mut open: impl FnMut(&str) -> std::io::Result<()>,
    mut copy: impl FnMut(&str) -> std::io::Result<()>,
) -> std::io::Result<()> {
    match action {
        BrowserAction::Open => open(url),
        BrowserAction::Copy => copy(url),
        BrowserAction::Show => Ok(()),
    }
}

fn presentation_failure(action: BrowserAction, error: std::io::Error, position: &str) -> String {
    format!(
        "Could not {}: {error}. Use the URL {position} instead.",
        match action {
            BrowserAction::Open => "open the browser",
            _ => "copy the link to the clipboard",
        }
    )
}

fn pipe_url(program: &str, args: &[&str], url: &str) -> std::io::Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(url.as_bytes());
    let status = child.wait()?;
    written?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "{program} exited with {status}"
        )))
    }
}

pub fn copy_link(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        pipe_url("pbcopy", &[], url)
    }
    #[cfg(target_os = "windows")]
    {
        pipe_url("clip.exe", &[], url)
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("WAYLAND_DISPLAY").is_some() && pipe_url("wl-copy", &[], url).is_ok() {
            return Ok(());
        }
        pipe_url("xclip", &["-selection", "clipboard"], url)
            .or_else(|_| pipe_url("xsel", &["--clipboard", "--input"], url))
    }
}

type PastedLine = std::io::Result<String>;

/// Lines read from stdin on a thread outside Tokio's blocking pool, so that an idle
/// terminal does not hold up runtime shutdown after the browser wins.
///
/// Dropping it stops the reader. On a Unix terminal the drop also waits until the
/// reader has let go: the next one to read there can be the operating system asking for
/// the person's password, and a reader left behind would take it. Elsewhere a blocked
/// read cannot be interrupted; it ends with this process. A Windows console has no reader
/// of its own here, because [`console_input`](crate::console_input) reads it for the whole
/// command.
pub(super) struct PastedLines {
    lines: tokio::sync::mpsc::Receiver<PastedLine>,
    reader: Option<std::thread::JoinHandle<()>>,
    /// Set when the lines come from a Windows console instead of `lines`.
    #[cfg(not(unix))]
    console: Option<crate::console_input::HiddenLine>,
}

impl PastedLines {
    /// No lines at all, without touching stdin: only the browser can answer.
    pub(super) fn none() -> Self {
        Self {
            lines: tokio::sync::mpsc::channel(1).1,
            reader: None,
            #[cfg(not(unix))]
            console: None,
        }
    }

    pub(super) async fn recv(&mut self) -> Option<PastedLine> {
        #[cfg(not(unix))]
        if let Some(line) = &mut self.console {
            return Some(line.read().await);
        }
        self.lines.recv().await
    }
}

#[cfg(test)]
impl From<tokio::sync::mpsc::Receiver<PastedLine>> for PastedLines {
    fn from(lines: tokio::sync::mpsc::Receiver<PastedLine>) -> Self {
        Self {
            lines,
            reader: None,
            #[cfg(not(unix))]
            console: None,
        }
    }
}

impl Drop for PastedLines {
    fn drop(&mut self) {
        self.lines.close();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// Whether standard input is a terminal, answered from the first look.
///
/// On Windows this question waits for as long as another thread reads from a pipe, and a
/// reader of [`pasted_lines`] can stay behind there. Code that runs after a sign-in asks
/// here, so that a script which keeps the pipe open doesn't block it.
pub(crate) fn stdin_is_terminal() -> bool {
    static ANSWER: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ANSWER.get_or_init(|| std::io::stdin().is_terminal())
}

/// Ask a yes or no question after a sign-in, with No as the default.
pub(crate) fn confirm(question: &str) -> dialoguer::Result<bool> {
    #[cfg(unix)]
    return dialoguer::Confirm::new()
        .with_prompt(question)
        .default(false)
        .interact();
    #[cfg(not(unix))]
    crate::console_input::confirm(question)
}

/// Ask for a value that isn't shown while it is typed.
pub(crate) fn password(
    theme: &dyn dialoguer::theme::Theme,
    prompt: &str,
    allow_empty: bool,
) -> dialoguer::Result<String> {
    #[cfg(unix)]
    return dialoguer::Password::with_theme(theme)
        .with_prompt(prompt)
        .allow_empty_password(allow_empty)
        .interact();
    #[cfg(not(unix))]
    crate::console_input::password(theme, prompt, allow_empty)
}

/// Why nothing can be pasted, although the input is a console: Windows needs one of the
/// outputs to be a console, too.
fn unreadable_console() -> Option<std::io::Error> {
    #[cfg(unix)]
    return None;
    #[cfg(not(unix))]
    stdin_is_terminal()
        .then(|| crate::console_input::output().err())
        .flatten()
}

pub(super) fn pasted_lines() -> PastedLines {
    // Before the reader starts, see there.
    stdin_is_terminal();
    let (tx, lines) = tokio::sync::mpsc::channel(1);
    #[cfg(not(unix))]
    if stdin_is_terminal() {
        return PastedLines {
            lines,
            reader: None,
            // Without it `lines` has ended, so only the browser can answer.
            console: unreadable_console().is_none().then(Default::default),
        };
    }
    let interruptible = stdin_can_be_polled();
    let reader = std::thread::spawn(move || {
        let mut typed = Vec::new();
        while !tx.is_closed() {
            if interruptible && !stdin_has_input(STDIN_POLL_MS) {
                continue;
            }
            let line = match read_pasted_piece(&mut typed) {
                Ok(Pasted::Part) => continue,
                Ok(Pasted::Line(line)) => Ok(line),
                Ok(Pasted::End) => break,
                Err(error) => Err(error),
            };
            let failed = line.is_err();
            if tx.blocking_send(line).is_err() || failed {
                break;
            }
        }
    });
    PastedLines {
        lines,
        reader: interruptible.then_some(reader),
        #[cfg(not(unix))]
        console: None,
    }
}

/// How long the reader takes at most to notice that nobody wants its lines any more.
const STDIN_POLL_MS: i64 = 50;

/// Only a terminal hands over single lines, so that none is left in the buffer of
/// `stdin()`, where polling would miss it. macOS cannot poll `/dev/tty` itself.
#[cfg(unix)]
fn stdin_can_be_polled() -> bool {
    use rustix::event::PollFlags;
    std::io::stdin().is_terminal()
        && poll_stdin(0).is_ok_and(|events| !events.contains(PollFlags::NVAL))
}

/// True when a read returns at once, also at the end of the input or after an error.
#[cfg(unix)]
fn stdin_has_input(timeout_ms: i64) -> bool {
    match poll_stdin(timeout_ms) {
        Ok(events) => !events.is_empty(),
        Err(rustix::io::Errno::INTR) => false,
        Err(_) => true,
    }
}

#[cfg(unix)]
fn poll_stdin(timeout_ms: i64) -> rustix::io::Result<rustix::event::PollFlags> {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let stdin = std::io::stdin();
    let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: (timeout_ms * 1_000_000) as _,
    };
    poll(&mut fds, Some(&timeout))?;
    Ok(fds[0].revents())
}

#[cfg(not(unix))]
fn stdin_can_be_polled() -> bool {
    false
}

#[cfg(not(unix))]
fn stdin_has_input(_timeout_ms: i64) -> bool {
    true
}

/// Keep echo disabled until the browser or the paste wins. The guard lives on
/// the caller, not the reader thread, because an idle read cannot always be cancelled.
pub(super) struct HiddenPaste {
    #[cfg(unix)]
    original: Option<rustix::termios::Termios>,
}

impl HiddenPaste {
    pub(super) fn begin() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions};
            let stdin = std::io::stdin();
            if !stdin.is_terminal() {
                return Ok(Self { original: None });
            }
            let original = tcgetattr(&stdin)?;
            let mut hidden = original.clone();
            hidden
                .local_modes
                .remove(LocalModes::ECHO | LocalModes::ECHONL);
            tcsetattr(&stdin, OptionalActions::Now, &hidden)?;
            Ok(Self {
                original: Some(original),
            })
        }
        #[cfg(not(unix))]
        Ok(Self {})
    }
}

#[cfg(unix)]
impl Drop for HiddenPaste {
    fn drop(&mut self) {
        if let Some(ref original) = self.original {
            let _ = rustix::termios::tcsetattr(
                std::io::stdin(),
                rustix::termios::OptionalActions::Now,
                original,
            );
        }
    }
}

enum Pasted {
    /// Not a whole line yet.
    Part,
    Line(String),
    End,
}

/// Add what stdin has now to `typed`, with at most one read. A terminal can hand over a
/// line without its end: Ctrl-D does that. A second read would then wait for the person,
/// and nothing could interrupt it.
fn read_pasted_piece(typed: &mut Vec<u8>) -> std::io::Result<Pasted> {
    use std::io::{BufRead, Error, ErrorKind};
    let mut stdin = std::io::stdin().lock();
    let piece = match stdin.fill_buf() {
        Ok(piece) => piece,
        Err(error) if error.kind() == ErrorKind::Interrupted => return Ok(Pasted::Part),
        Err(error) => return Err(error),
    };
    let whole = if piece.is_empty() {
        if typed.is_empty() {
            return Ok(Pasted::End);
        }
        true
    } else {
        let end = piece.iter().position(|byte| *byte == b'\n');
        let used = end.map_or(piece.len(), |end| end + 1);
        typed.extend_from_slice(&piece[..used]);
        stdin.consume(used);
        end.is_some()
    };
    if !whole {
        return Ok(Pasted::Part);
    }
    String::from_utf8(std::mem::take(typed))
        .map(Pasted::Line)
        .map_err(|_| Error::new(ErrorKind::InvalidData, "the input is not valid UTF-8"))
}

pub async fn read_callback(
    listener: Option<login_listener::CallbackListener>,
    redirect_uri: &str,
    prompt: &str,
    expected_state: &str,
) -> Result<Callback, CliError> {
    read_callback_with(listener, redirect_uri, prompt, expected_state, |line| {
        println!("{line}")
    })
    .await
}

pub(super) async fn read_callback_with(
    listener: Option<login_listener::CallbackListener>,
    redirect_uri: &str,
    prompt: &str,
    expected_state: &str,
    print: impl Fn(&str),
) -> Result<Callback, CliError> {
    let path = login_listener::callback_path(redirect_uri);
    read_answer(
        listener,
        prompt,
        async |listener: &tokio::net::TcpListener| {
            login_listener::receive_code(listener, path, expected_state).await
        },
        |raw| login_listener::validated_callback(raw, expected_state),
        print,
    )
    .await
}

/// As [`read_callback`], for a service that puts its tokens in the URL fragment.
pub(super) async fn read_fragment(
    listener: Option<login_listener::CallbackListener>,
    redirect_uri: &str,
    prompt: &str,
    expected_state: &str,
) -> Result<LoginTokens, CliError> {
    let path = login_listener::callback_path(redirect_uri);
    let now_ms = || chrono::Utc::now().timestamp_millis();
    read_answer(
        listener,
        prompt,
        async |listener: &tokio::net::TcpListener| {
            login_listener::receive_fragment(listener, path, expected_state, now_ms()).await
        },
        |raw| login_listener::validated_fragment(raw, expected_state, now_ms()),
        |line| println!("{line}"),
    )
    .await
}

/// Wait for the browser and for a paste at the same time. An answer that says no ends
/// the sign-in; anything else that doesn't fit is explained, and the wait goes on.
async fn read_answer<T>(
    listener: Option<login_listener::CallbackListener>,
    prompt: &str,
    receive: impl AsyncFn(&tokio::net::TcpListener) -> Result<Option<T>, CallbackRefusal>,
    accept: impl Fn(&str) -> Result<T, CallbackRefusal>,
    print: impl Fn(&str),
) -> Result<T, CliError> {
    let declined = || CliError::Usage("You declined the sign-in. Nothing was saved.".into());
    let listener = listener
        .map(login_listener::CallbackListener::into_async)
        .transpose()
        .map_err(|e| CliError::Io(format!("listening for login callback: {e}")))?;
    if listener.is_some() {
        print("Approve in the browser on this computer, or paste the callback here at any time.");
    }
    let prompt = if listener.is_some() {
        "Copy the full callback URL (or code#state if shown) and paste it here, then Enter:"
    } else {
        prompt
    }
    .replace(" — ", ", ");
    let _hidden =
        HiddenPaste::begin().map_err(|e| CliError::Io(format!("hiding callback input: {e}")))?;
    print(&prompt);
    let mut listening = listener.is_some();
    // Keep the browser future alive across rejected pastes. A bad line must not
    // cancel an HTTP callback that is still arriving in several TCP packets.
    let browser = async {
        let listener = listener?;
        tokio::time::timeout(login_listener::LISTEN_TIMEOUT, async {
            loop {
                match receive(&listener).await {
                    Ok(Some(answer)) => return Ok(answer),
                    Ok(None) => (),
                    Err(CallbackRefusal::Declined) => return Err(declined()),
                    Err(CallbackRefusal::Unusable(reason)) => {
                        print(&format!("{reason}\n{prompt}"));
                    }
                }
            }
        })
        .await
        .ok()
    };
    tokio::pin!(browser);
    let mut lines = pasted_lines();
    let mut stdin_closed = false;
    loop {
        let raw = tokio::select! {
            line = lines.recv(), if !stdin_closed => match line {
                Some(line) => line.map_err(|e| CliError::Io(format!("reading pasted code: {e}")))?,
                None => {
                    stdin_closed = true;
                    if !listening {
                        return Err(match unreadable_console() {
                            Some(error) => CliError::Io(format!("reading pasted code: {error}")),
                            None => CliError::Usage("stdin closed before a valid login callback was received".into()),
                        });
                    }
                    continue;
                }
            },
            callback = &mut browser, if listening => {
                if let Some(answer) = callback {
                    return answer;
                }
                listening = false;
                if stdin_closed {
                    return Err(CliError::Usage("no login callback received before the listener timed out".into()));
                }
                print("The browser listener timed out. You can still paste the callback here.");
                continue;
            }
        };
        match accept(&raw) {
            Ok(answer) => return Ok(answer),
            Err(CallbackRefusal::Declined) => return Err(declined()),
            Err(CallbackRefusal::Unusable(reason)) => print(reason),
        }
        print(&prompt);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn showing_the_link_has_no_side_effects_and_actions_run_exactly_once() {
        for action in [
            BrowserAction::Show,
            BrowserAction::Open,
            BrowserAction::Copy,
        ] {
            let mut opened = Vec::new();
            let mut copied = Vec::new();
            present(
                action,
                "https://example.test/authorize?state=public",
                |url| {
                    opened.push(url.to_string());
                    Ok(())
                },
                |url| {
                    copied.push(url.to_string());
                    Ok(())
                },
            );
            assert_eq!(opened.len(), usize::from(action == BrowserAction::Open));
            assert_eq!(copied.len(), usize::from(action == BrowserAction::Copy));
            for url in opened.iter().chain(copied.iter()) {
                assert_eq!(url, "https://example.test/authorize?state=public");
            }
        }
    }

    #[test]
    fn invalid_or_missing_choices_are_usage_errors() {
        for args in [vec!["--approve-on"], vec!["--approve-on", "elsewhere"]] {
            let args: Vec<_> = args.into_iter().map(str::to_string).collect();
            assert!(approve_on(&args).is_err());
        }
        for args in [
            vec!["--browser"],
            vec!["--browser", "automatically"],
            vec!["--browser", "open"],
        ] {
            let args: Vec<_> = args.into_iter().map(str::to_string).collect();
            assert!(browser_action(&args, ApproveOn::Other).is_err());
        }
    }
}
