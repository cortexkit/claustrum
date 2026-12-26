//! Finishes this computer's waiting request to join an account.
//!
//! A person who lost every computer adds a new one, and nobody can approve it. The account
//! service lets it in by itself after 48 hours, but then something on this computer has to
//! collect its access. The vault always runs, so while a request waits it calls the quiet
//! step of `ck account` for this, `ck-account login --finish`. The step needs the open
//! vault, because it signs with this computer's key.
//!
//! `ck account` keeps the waiting request in `enrollment.json`. That file holds a bearer
//! token, so only its existence and its modification time are looked at here. A computer that
//! is in the account already, but not in Connected Devices, can wait for that alone; the
//! request is then in `connected-devices-request.json` beside it. The same step finishes both.

use crate::{account_token_mint::machine_state_path, data_home::resolve_data_home_from};
use serde::Deserialize;
use std::{
    ffi::OsString,
    future::Future,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::{sleep, timeout, Instant},
};

/// `ck account` tells the vault nothing about a new request, so the vault looks.
const LOOK_INTERVAL: Duration = Duration::from_secs(30);
const USUAL_WAIT: Duration = Duration::from_secs(10 * 60);
/// A new request is often approved on another device within minutes, with the person
/// watching this computer's screen. So at first the step runs more often.
const FRESH_WAIT: Duration = Duration::from_secs(60);
const FRESH_FOR: Duration = Duration::from_secs(30 * 60);
/// An unfinished step often succeeds a moment later, so the next tries come sooner.
const UNFINISHED_WAIT: Duration = Duration::from_secs(60);
const SOON_TRIES: usize = 5;
const FAILURE_WAITS: [Duration; 3] = [
    Duration::from_secs(10 * 60),
    Duration::from_secs(20 * 60),
    Duration::from_secs(60 * 60),
];
/// When the file changed while the step ended a request, the step looks again at once. If the
/// same happens then, these are the waits before the next looks. The last one repeats.
const CHANGED_WAITS: [Duration; 3] = FAILURE_WAITS;
/// How long after the announced time the service is asked: its clock may be a bit behind.
const BY_ITSELF_MARGIN_MS: i64 = 60 * 1000;

/// The step ends by itself within 90 seconds. One that doesn't is ended.
const RUN_LIMIT: Duration = Duration::from_secs(120);
const STDOUT_LIMIT: usize = 4 * 1024;
const STDERR_LIMIT: usize = 64 * 1024;

/// The variables that the step gets. The vault's own environment holds the secret with
/// which the service recognises it, and may name the master key's file, so a variable
/// that isn't in these lists is never passed on.
const PASSED_EVERYWHERE: &[&str] = &[
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "PATH",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];
#[cfg(not(windows))]
const PASSED_HERE: &[&str] = &[
    "USER",
    "LOGNAME",
    "TMPDIR",
    // The service's connection file can be in this folder.
    "XDG_RUNTIME_DIR",
    // To sign, `ck auth` reads the master key, which a Linux desktop keeps in the keyring
    // behind the session bus.
    "DBUS_SESSION_BUS_ADDRESS",
    // Windows doesn't distinguish these from the names in capitals.
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];
#[cfg(windows)]
const PASSED_HERE: &[&str] = &[
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "USERNAME",
    "TEMP",
    "TMP",
    // Windows can't open network connections in a program without it.
    "SystemRoot",
];

fn passed_environment(
    var: impl Fn(&str) -> Option<OsString>,
) -> impl Iterator<Item = (&'static str, OsString)> {
    let names = PASSED_EVERYWHERE.iter().chain(PASSED_HERE);
    names.filter_map(move |name| Some((*name, var(name)?)))
}

/// Where the request waits, and the program that finishes it.
#[derive(Clone)]
pub(crate) struct Place {
    request: PathBuf,
    program: PathBuf,
    /// How many times the program was started.
    #[cfg(test)]
    starts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Place {
    pub(crate) fn from_env() -> Option<Self> {
        Self::resolve(cfg!(windows), |name| std::env::var_os(name))
    }

    /// The program is looked for in the folder where CortexKit's setup puts all programs,
    /// not beside the running vault: on a Mac the vault runs from inside an app, where no
    /// other program is. Like setup, Windows ignores `XDG_DATA_HOME`.
    fn resolve(windows: bool, var: impl Fn(&str) -> Option<OsString>) -> Option<Self> {
        let request = machine_state_path(windows, &var)?.with_file_name("enrollment.json");
        let data_home = resolve_data_home_from(
            var("XDG_DATA_HOME").filter(|_| !windows),
            var("LOCALAPPDATA"),
            var("USERPROFILE"),
            var("HOME"),
        );
        let name = format!("ck-account{}", std::env::consts::EXE_SUFFIX);
        let program = data_home.join("cortexkit").join("bin").join(name);
        // A relative path would depend on the folder in which the vault was started.
        (request.is_absolute() && program.is_absolute()).then(|| Self::new(request, program))
    }

    pub(crate) fn new(request: PathBuf, program: PathBuf) -> Self {
        Self {
            request,
            program,
            #[cfg(test)]
            starts: Default::default(),
        }
    }

    // Only the test of a locked vault asks, and a vault has no password on Windows.
    #[cfg(all(test, unix))]
    pub(crate) fn starts(&self) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
        std::sync::Arc::clone(&self.starts)
    }
}

/// Look after the waiting request until the task is dropped, which also ends a running
/// step. Start this only once the vault is open.
pub(crate) async fn run(place: Place) {
    let request = place.request.clone();
    Watch::new(request, Program::new(place), wall_now_ms)
        .run()
        .await;
}

fn wall_now_ms() -> i64 {
    epoch_ms(SystemTime::now())
}

fn epoch_ms(time: SystemTime) -> i64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_millis()).ok())
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    None,
    Busy,
    Waiting { by_itself_at_ms: Option<i64> },
    Finished,
    Unfinished,
    Cancelled,
    Unreachable,
    Failed,
}

impl Answer {
    /// `printed` has to be exactly one JSON value. A state that a later `ck account` adds
    /// counts as waiting: that program works, and it is asked again at the usual pace.
    fn read(printed: &[u8]) -> Self {
        #[derive(Deserialize)]
        struct Printed {
            state: String,
            by_itself_at_ms: Option<i64>,
        }
        let Ok(printed) = serde_json::from_slice::<Printed>(printed) else {
            return Self::Failed;
        };
        match printed.state.as_str() {
            "none" => Self::None,
            "busy" => Self::Busy,
            "finished" => Self::Finished,
            "unfinished" => Self::Unfinished,
            "cancelled" => Self::Cancelled,
            "unreachable" => Self::Unreachable,
            "failed" => Self::Failed,
            _ => Self::Waiting {
                by_itself_at_ms: printed.by_itself_at_ms,
            },
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Busy => "busy",
            Self::Waiting { .. } => "waiting",
            Self::Finished => "finished",
            Self::Unfinished => "unfinished",
            Self::Cancelled => "cancelled",
            Self::Unreachable => "unreachable",
            Self::Failed => "failed",
        }
    }
}

struct Outcome {
    answer: Answer,
    /// Only the length of what the program wrote to stderr leaves this module.
    stderr_bytes: usize,
}

/// One run of the step. `None` when the program isn't installed.
trait Step: Send {
    fn run(&mut self) -> impl Future<Output = Option<Outcome>> + Send;
}

/// When the step runs next. With neither time set, only a changed file starts it again.
#[derive(Clone, Copy, Default)]
struct Due {
    at: Option<Instant>,
    /// By the computer's clock, which goes on while the computer sleeps. Timers may not,
    /// so this time is compared at each look and never slept towards.
    wall_ms: Option<i64>,
}

impl Due {
    fn reached(&self, wall_ms: i64) -> bool {
        self.at.is_some_and(|at| at <= Instant::now())
            || self.wall_ms.is_some_and(|at| at <= wall_ms)
    }

    fn never(&self) -> bool {
        self.at.is_none() && self.wall_ms.is_none()
    }
}

struct Watch<S, C> {
    request: PathBuf,
    step: S,
    wall_now_ms: C,
    /// The modification time of the request that `due` belongs to.
    seen: Option<SystemTime>,
    /// By the computer's clock, when the request was new.
    since_ms: Option<i64>,
    due: Due,
    /// Runs in a row that ended a request and left a changed file behind.
    changed: usize,
    /// Answers in a row that said unfinished.
    unfinished: usize,
    /// Answers in a row that said unreachable or failed.
    failures: usize,
    /// The state in the newest log line about this request.
    logged: Option<&'static str>,
    missing_logged: bool,
}

impl<S: Step, C: Fn() -> i64 + Send> Watch<S, C> {
    fn new(request: PathBuf, step: S, wall_now_ms: C) -> Self {
        Self {
            request,
            step,
            wall_now_ms,
            seen: None,
            since_ms: None,
            due: Due::default(),
            changed: 0,
            unfinished: 0,
            failures: 0,
            logged: None,
            missing_logged: false,
        }
    }

    async fn run(mut self) {
        loop {
            // A look waits for the run that it starts, so there are never two at a time.
            self.look().await;
            sleep(LOOK_INTERVAL).await;
        }
    }

    async fn look(&mut self) {
        // An error says nothing about the request, so what is known stays.
        let Ok(modified) = waiting(&self.request) else {
            return;
        };
        if modified.is_none() || modified != self.seen {
            self.start_over(modified);
        }
        let started_ms = (self.wall_now_ms)();
        if !self.due.reached(started_ms) {
            return;
        }
        let Some(outcome) = self.step.run().await else {
            if !std::mem::replace(&mut self.missing_logged, true) {
                tracing::info!(target: "claustrum.account", "the ck account program isn't installed, so a waiting request to join an account isn't finished by itself");
            }
            return;
        };
        self.note(&outcome, started_ms);
        // The step itself may write the file, and that is no new request. But after an
        // answer that ends a request, the file can also hold a new one that the step didn't
        // see: `ck account login` can write it just after the step let go of the old one.
        // Nothing tells the two apart without reading the file, so the step looks again: at
        // once the first time, and then less and less often, down to once an hour. A new
        // request can also come during such a look, so there is always a next one. A step
        // that always writes the file is never at rest, but it doesn't run often either.
        if let Ok(modified) = waiting(&self.request) {
            if self.due.never() && modified.is_some() && modified != self.seen {
                let wait = match self.changed {
                    0 => Duration::ZERO,
                    before => CHANGED_WAITS[(before - 1).min(CHANGED_WAITS.len() - 1)],
                };
                self.changed += 1;
                self.since_ms = modified.map(epoch_ms);
                self.due.at = Some(Instant::now() + wait);
            } else {
                self.changed = 0;
            }
            self.seen = modified;
        }
    }

    /// The file appeared, changed or went away.
    fn start_over(&mut self, modified: Option<SystemTime>) {
        // A finished, cancelled or missing request isn't asked for again, except to look at a
        // file that changed meanwhile. So a file that changes after such an answer holds
        // another request, whose state is logged anew.
        // Otherwise the same state isn't logged again: a `ck account` that is too old for
        // this step gives one line and not one for each request.
        if self.seen.is_some() && (self.due.never() || self.changed > 0) {
            self.logged = None;
        }
        self.seen = modified;
        self.since_ms = modified.map(epoch_ms);
        self.due = Due {
            at: modified.map(|_| Instant::now()),
            wall_ms: None,
        };
        self.changed = 0;
        self.unfinished = 0;
        self.failures = 0;
    }

    /// A time in the future means that the clock was set back, so the age is unknown.
    fn fresh(&self, now_ms: i64) -> bool {
        self.since_ms.is_some_and(|since| {
            (0..FRESH_FOR.as_millis() as i64).contains(&now_ms.saturating_sub(since))
        })
    }

    fn note(&mut self, outcome: &Outcome, started_ms: i64) {
        let answer = outcome.answer;
        let count = |matches, before| if matches { before + 1 } else { 0 };
        self.unfinished = count(answer == Answer::Unfinished, self.unfinished);
        self.failures = count(
            matches!(answer, Answer::Unreachable | Answer::Failed),
            self.failures,
        );
        let wait = match answer {
            Answer::None | Answer::Finished | Answer::Cancelled => None,
            Answer::Waiting { .. } if self.fresh(started_ms) => Some(FRESH_WAIT),
            Answer::Busy | Answer::Waiting { .. } => Some(USUAL_WAIT),
            Answer::Unfinished if self.unfinished <= SOON_TRIES => Some(UNFINISHED_WAIT),
            Answer::Unfinished => Some(USUAL_WAIT),
            Answer::Unreachable | Answer::Failed => {
                Some(FAILURE_WAITS[(self.failures - 1).min(FAILURE_WAITS.len() - 1)])
            }
        };
        let by_itself = match answer {
            Answer::Waiting { by_itself_at_ms } => by_itself_at_ms,
            _ => None,
        };
        self.due = Due {
            at: wait.map(|wait| Instant::now() + wait),
            // A run that started after this time has already asked for it. Without this
            // check, a request that still waits then would be asked for at every look.
            wall_ms: by_itself
                .map(|at| at.saturating_add(BY_ITSELF_MARGIN_MS))
                .filter(|at| started_ms < *at),
        };
        let state = answer.name();
        if self.logged.replace(state) != Some(state) {
            tracing::info!(target: "claustrum.account", state, stderr_bytes = outcome.stderr_bytes, "looked after this computer's request to join an account");
        }
    }
}

/// The request that the step would look after. It looks at the one for Connected Devices alone
/// only when there is no other.
fn waiting(request: &Path) -> Result<Option<SystemTime>, ()> {
    match modified(request)? {
        None => modified(&request.with_file_name("connected-devices-request.json")),
        waits => Ok(waits),
    }
}

/// `Ok(None)` when the file isn't there.
fn modified(path: &Path) -> Result<Option<SystemTime>, ()> {
    match std::fs::symlink_metadata(path).and_then(|metadata| metadata.modified()) {
        Ok(time) => Ok(Some(time)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

/// The real step: `ck-account login --finish`.
struct Program {
    path: PathBuf,
    environment: Vec<(&'static str, OsString)>,
    #[cfg(test)]
    starts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Program {
    fn new(place: Place) -> Self {
        Self {
            path: place.program,
            environment: passed_environment(|name| std::env::var_os(name)).collect(),
            #[cfg(test)]
            starts: place.starts,
        }
    }
}

impl Step for Program {
    async fn run(&mut self) -> Option<Outcome> {
        if !self.path.is_file() {
            return None;
        }
        #[cfg(test)]
        self.starts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut command = Command::new(&self.path);
        command
            .args(["login", "--finish"])
            .env_clear()
            .envs(self.environment.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // It stays in the vault's process group, which the service signals to stop the
            // vault, and on Windows in its job. This covers a vault that ends in order.
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let (mut printed, mut errors) = (Vec::new(), Vec::new());
        let mut answer = Answer::Failed;
        if let Ok(mut child) = command.spawn() {
            let stdout = child.stdout.take().expect("stdout was piped");
            let stderr = child.stderr.take().expect("stderr was piped");
            let ended = within_run_limit(async {
                tokio::try_join!(
                    read_up_to(STDOUT_LIMIT, stdout, &mut printed),
                    read_up_to(STDERR_LIMIT, stderr, &mut errors),
                )?;
                child.wait().await
            });
            if matches!(ended.await, Some(Ok(status)) if status.success()) {
                answer = Answer::read(&printed);
            }
            // End a child that is still running, and collect it. It fails for one that has
            // already been collected.
            let _ = child.kill().await;
        }
        Some(Outcome {
            answer,
            stderr_bytes: errors.len(),
        })
    }
}

async fn within_run_limit<T>(work: impl Future<Output = T>) -> Option<T> {
    timeout(RUN_LIMIT, work).await.ok()
}

/// Read `from` to its end, which has to come within `limit` bytes.
async fn read_up_to(
    limit: usize,
    from: impl AsyncRead + Unpin,
    into: &mut Vec<u8>,
) -> std::io::Result<()> {
    from.take(limit as u64 + 1).read_to_end(into).await?;
    if into.len() > limit {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "account_finish_tests.rs"]
mod tests;
