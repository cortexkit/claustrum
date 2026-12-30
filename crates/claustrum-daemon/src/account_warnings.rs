//! Reads the warnings of the account this computer is signed in to, and keeps what is
//! still open for the health reply. When a stranger asks to add a device, each of the
//! person's computers has to show it without anybody typing a command.
//!
//! The vault only shows a request: it neither approves nor stops one. A notice also
//! carries names that a stranger chose, and people and Fonsos read the health line, so
//! nothing here takes a name out of a notice. State lives in memory only.

use super::{ReadSurface, DAEMON_PRINCIPAL};
use crate::account_token_mint::{
    candidate_of, canonical_id, AccountTokenResult, CandidateError, Machine,
};
use crate::causes::{code, Code};
use credentials_core::{
    http::{ReqwestTransport, MAX_RESPONSE_BODY_BYTES},
    refresh_adapters::{BoundedHttpResponse, HttpTransport},
    resolver::MasterKeyError,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::time::{sleep_until, timeout, Instant};

const NOTICES_URL: &str = "https://account.cortexkit.io/v1/machine/notices";
const AUDIENCE: &str = "cortexkit-account";
const DELETION_KIND: &str = "account-deletion-v1";

const MAX_NOTICE_PAGES: usize = 20;
/// The service's cursors are about 200 bytes long.
const MAX_CURSOR_BYTES: usize = 2048;
const CALL_DEADLINE: Duration = Duration::from_secs(10);
/// A token exchange is two calls: the challenge and its redemption.
const TOKEN_DEADLINE: Duration = Duration::from_secs(20);
/// `ck account` tells the vault nothing about a new sign-in, so the vault looks.
const SIGN_IN_CHECK_INTERVAL: Duration = Duration::from_secs(30);
const FIRST_READING_SPREAD: Duration = Duration::from_secs(60);
const SHORTEST_INTERVAL: Duration = Duration::from_secs(50 * 60);
const INTERVAL_SPREAD: Duration = Duration::from_secs(20 * 60);
/// While a request is open, so that the line goes soon after the person has answered.
const OPEN_INTERVAL: Duration = Duration::from_secs(5 * 60);
const FAILURE_WAITS: [Duration; 4] = [
    Duration::from_secs(5 * 60),
    Duration::from_secs(10 * 60),
    Duration::from_secs(20 * 60),
    Duration::from_secs(60 * 60),
];
/// The wait once the account or the key is gone, or once a fresh token was refused as well, and
/// the longest `Retry-After` that is followed. One refusal can also come from a proxy or from a
/// short fault of the service, and a day without warnings is long.
const REFUSED_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

/// In the order in which one of several open requests is named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Deletion,
    Link,
    Join,
    Removal,
}

impl Kind {
    /// The kind behind a notice's `kind`, and the member that holds its view.
    fn of(kind: &str) -> Option<(Self, &'static str)> {
        Some(match kind {
            DELETION_KIND => (Self::Deletion, "deletion"),
            "device-merge-v1" => (Self::Link, "merge"),
            "device-approval-v1" => (Self::Join, "enrollment"),
            "device-removal-v1" => (Self::Removal, "removal"),
            _ => return None,
        })
    }

    const fn wire(self) -> &'static str {
        match self {
            Self::Deletion => DELETION_KIND,
            Self::Link => "device-merge-v1",
            Self::Join => "device-approval-v1",
            Self::Removal => "device-removal-v1",
        }
    }
}

/// How many requests of each kind are open, indexed by [`Kind`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OpenRequests([usize; 4]);

impl OpenRequests {
    /// One warning per kind, with the most important first. The summary has room for one.
    pub(crate) fn warnings(&self) -> impl Iterator<Item = (Code, &'static str, &'static str)> + '_ {
        const STOP: &str = "`ck account devices list`";
        [Kind::Deletion, Kind::Link, Kind::Join, Kind::Removal]
            .into_iter()
            .filter(|kind| self.0[*kind as usize] > 0)
            .map(|kind| match kind {
                Kind::Deletion => (
                    code!("account_deletion_requested"),
                    "Somebody asked to delete your account",
                    "`ck account delete --cancel`",
                ),
                Kind::Link => (
                    code!("account_link_requested"),
                    "Somebody asked to link another account to yours",
                    STOP,
                ),
                Kind::Join => (
                    code!("account_device_requested"),
                    "A new device wants to join your account",
                    STOP,
                ),
                Kind::Removal => (
                    code!("account_removal_requested"),
                    "Somebody asked to remove a device from your account",
                    STOP,
                ),
            })
    }

    pub(crate) fn total(&self) -> usize {
        self.0.iter().sum()
    }

    /// What the health `summary` says, or `None` when nothing is open. The supervisor
    /// relays a summary only if its one command in backticks stands at the very end.
    pub(crate) fn text(&self) -> Option<String> {
        let (_, sentence, command) = self.warnings().next()?;
        let more = match self.total() - 1 {
            0 => String::new(),
            1 => " and 1 more request is open".to_owned(),
            count => format!(" and {count} more requests are open"),
        };
        Some(format!(
            "{sentence}{more}. If that wasn't you, stop it in Alfonso or with {command}."
        ))
    }
}

/// What the health reply shows. `None` until an inbox has been read since the start or
/// since the last change of the sign-in.
#[derive(Default)]
pub(super) struct Shown(std::sync::Mutex<Option<OpenRequests>>);

impl Shown {
    fn set(&self, open: Option<OpenRequests>) {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = open;
    }
}

impl ReadSurface {
    pub(crate) fn open_account_requests(&self) -> Option<OpenRequests> {
        let shown = &self.account_tokens.warnings.0;
        *shown.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// The parts of a notice that the vault understands.
struct Notice {
    operation_id: String,
    operation: Operation,
}

/// The newest state of one request, and the notice that brought it.
#[derive(Clone, Debug)]
struct Operation {
    kind: Kind,
    state_version: u64,
    open: bool,
    notice_id: String,
    server_seq: u64,
    receipt_sent: bool,
}

/// A canonical decimal string. A JSON number is refused: it can lose digits on the way.
fn decimal(value: &Value) -> Option<u64> {
    let text = value.as_str()?;
    let number: u64 = text.parse().ok()?;
    (number.to_string() == text).then_some(number)
}

impl Notice {
    /// Read `value` as a notice of `kind`, whose view is the member `view`.
    fn read(value: &Value, kind: Kind, view: &str) -> Option<Self> {
        let id = |member: &str| {
            let id = value[member].as_str().filter(|id| canonical_id(id))?;
            Some(id.to_owned())
        };
        Some(Self {
            operation_id: id("operation_id")?,
            operation: Operation {
                kind,
                state_version: decimal(&value["state_version"])?,
                // Only the service's word ends a request. The time in the view doesn't: a
                // held request waits beyond it, and no notice tells of that.
                open: value[view]["state"].as_str()? == "pending",
                notice_id: id("notice_id")?,
                server_seq: decimal(&value["server_seq"])?,
                receipt_sent: false,
            },
        })
    }
}

/// Everything read from the inbox of one sign-in.
#[derive(Clone, Debug, Default)]
struct Inbox {
    /// Where the next reading resumes, also after an empty page.
    cursor: Option<String>,
    /// Whether at least one page has arrived.
    seen: bool,
    /// Finished requests stay, so that a late notice with an older version can't
    /// open them again.
    operations: BTreeMap<String, Operation>,
}

impl Inbox {
    fn take(&mut self, notice: Notice) {
        let Notice {
            operation_id,
            operation,
        } = notice;
        let known = self.operations.get(&operation_id);
        if known.is_none_or(|known| known.state_version < operation.state_version) {
            self.operations.insert(operation_id, operation);
        }
    }

    fn open(&self) -> OpenRequests {
        let mut open = OpenRequests::default();
        for operation in self.operations.values().filter(|operation| operation.open) {
            open.0[operation.kind as usize] += 1;
        }
        open
    }
}

/// The service's cursor goes into the URL as it is, so only characters that need no
/// escaping there are taken.
fn usable_cursor(cursor: &Value) -> Option<String> {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.~=".contains(&byte);
    let cursor = cursor.as_str()?;
    (!cursor.is_empty() && cursor.len() <= MAX_CURSOR_BYTES && cursor.bytes().all(plain))
        .then(|| cursor.to_owned())
}

/// Why a reading ended early. `status` is 0 when the service didn't answer.
struct Failure {
    status: u16,
    reason: &'static str,
    retry_after_ms: Option<u64>,
}

impl Failure {
    fn new(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            retry_after_ms: None,
        }
    }
}

const NOT_SIGNED_IN: &str = "account_login_required";

/// The reading stopped at [`MAX_NOTICE_PAGES`], and more notices may follow.
const MORE_PAGES: &str = "more_pages";

/// Refusals that say this computer's account or key no longer exists there. The service
/// writes no final notice for these, so what was read before has to go with them.
const GONE: [&str; 3] = ["account_deleted", "machine_revoked", "machine_not_found"];

/// The code in [`GONE`] that the body of a refusal names, if any.
fn gone(body: Option<&[u8]>) -> Option<&'static str> {
    let body: Value = serde_json::from_slice(body?).ok()?;
    GONE.into_iter().find(|code| body["error"] == **code)
}

/// `machine.json` and the vault's key agree on this sign-in.
struct SignIn {
    /// Changes with the account and with the key.
    identity: String,
    /// The whole file: after a refusal any change of it is a reason to try again.
    file: Vec<u8>,
}

/// `Ok(None)` without a usable sign-in. `Err` with the reason when the vault couldn't look,
/// which says nothing about the sign-in.
async fn sign_in(surface: &Arc<ReadSurface>) -> Result<Option<SignIn>, &'static str> {
    let surface = Arc::clone(surface);
    tokio::task::spawn_blocking(move || {
        let Some(path) = surface.account_tokens.path() else {
            return Ok(None);
        };
        let file = match credentials_core::resolver::read_owner_only_file(&path, 8192) {
            Ok(file) => file,
            Err(MasterKeyError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None)
            }
            Err(_) => return Err("machine_file_unreadable"),
        };
        // The key is looked up for these very bytes: a second reading could find another file.
        let machine = Machine::read(&file).ok_or("machine_file_unreadable")?;
        match candidate_of(&surface.engine, machine) {
            Ok(key) => Ok(Some(SignIn {
                identity: key.identity,
                file,
            })),
            Err(CandidateError::Store) => Err("store_error"),
            Err(CandidateError::NoMachineKey | CandidateError::Unusable) => Ok(None),
        }
    })
    .await
    .unwrap_or(Err("store_error"))
}

/// Wait until the sign-in is another one than `identity`, or can't be read.
async fn sign_in_changed(
    surface: Arc<ReadSurface>,
    identity: String,
) -> Result<Option<SignIn>, &'static str> {
    loop {
        tokio::time::sleep(SIGN_IN_CHECK_INTERVAL).await;
        let now = sign_in(&surface).await?;
        if now.as_ref().map(|now| &now.identity) != Some(&identity) {
            return Ok(now);
        }
    }
}

/// A random duration from zero up to and including `most`.
fn spread(most: Duration) -> Duration {
    let mut bytes = [0; 8];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return Duration::ZERO;
    }
    let most_ms = u64::try_from(most.as_millis()).unwrap_or(u64::MAX - 1);
    Duration::from_millis(u64::from_ne_bytes(bytes) % (most_ms + 1))
}

/// Read the inbox until the task is dropped.
pub(crate) async fn run(surface: Arc<ReadSurface>) {
    run_with_clock(surface, Box::new(crate::callosum_fleet::now_ms)).await;
}

async fn run_with_clock(surface: Arc<ReadSurface>, wall_clock: WallClock) {
    let due = Due::after(Duration::ZERO, &wall_clock);
    Reader {
        surface,
        wall_clock,
        sign_in: None,
        looked: false,
        inbox: Inbox::default(),
        before: None,
        due,
        failures: 0,
        failing: false,
        refused: false,
        unknown: false,
    }
    .run()
    .await;
}

type WallClock = Box<dyn Fn() -> u64 + Send + Sync>;

/// When the next reading is due: after a wait by the running time or by the time of day,
/// whichever comes first. The running time stands still while a Mac or a Linux computer
/// sleeps, so on it alone a day could take several. The time of day alone could be set back.
#[derive(Clone, Copy)]
struct Due {
    at: Instant,
    wall_ms: u64,
}

impl Due {
    fn after(wait: Duration, wall_clock: &WallClock) -> Self {
        let wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        Self {
            at: Instant::now() + wait,
            wall_ms: wall_clock().saturating_add(wait_ms),
        }
    }

    fn passed(&self, wall_clock: &WallClock) -> bool {
        Instant::now() >= self.at || wall_clock() >= self.wall_ms
    }
}

struct Reader {
    surface: Arc<ReadSurface>,
    wall_clock: WallClock,
    sign_in: Option<SignIn>,
    /// Whether the sign-in has been looked at since the start.
    looked: bool,
    inbox: Inbox,
    /// The inbox as it was before the reading that is on its way, until the sign-in was found
    /// to be the same after it.
    before: Option<Inbox>,
    due: Due,
    /// Failed readings in a row, for the length of the next wait.
    failures: usize,
    /// Whether the failure has been logged.
    failing: bool,
    /// Whether the service refused this sign-in and no reading has worked since. The next
    /// reading then takes a fresh token, because the cached one may be the reason.
    refused: bool,
    /// Whether the vault couldn't find out if it is signed in, and has logged that.
    unknown: bool,
}

impl Reader {
    async fn run(mut self) {
        loop {
            let looked = sign_in(&self.surface).await;
            let next_look = Instant::now() + SIGN_IN_CHECK_INTERVAL;
            match looked {
                Ok(now) => {
                    self.unknown = false;
                    self.note_sign_in(now);
                }
                Err(reason) => {
                    // What was read stays, but nothing is asked for a sign-in that may have
                    // ended.
                    self.note_unknown(reason);
                    sleep_until(next_look).await;
                    continue;
                }
            }
            let Some(current) = &self.sign_in else {
                sleep_until(next_look).await;
                continue;
            };
            // The look at the sign-in twice a minute also notices when the time of day has
            // passed the due time while the computer slept.
            if !self.due.passed(&self.wall_clock) {
                sleep_until(self.due.at.min(next_look)).await;
                continue;
            }
            // Without waiting for the old reading: its calls may hang until their
            // deadlines while the person has already signed in with another key.
            let changed = sign_in_changed(Arc::clone(&self.surface), current.identity.clone());
            let changed = tokio::select! {
                read = self.reading() => read.err().map(Err),
                now = changed => Some(now),
            };
            match changed {
                None => {}
                Some(Ok(now)) => self.note_sign_in(now),
                Some(Err(reason)) => {
                    self.note_unknown(reason);
                    // Nobody can tell whether these pages belong to the account whose
                    // warnings are shown, so they are read again later.
                    if let Some(before) = self.before.take() {
                        self.inbox = before;
                    }
                    let wait = self.failure_wait();
                    self.due_in(wait);
                }
            }
        }
    }

    fn show(&self, open: Option<OpenRequests>) {
        self.surface.account_tokens.warnings.set(open);
    }

    fn due_in(&mut self, wait: Duration) {
        self.due = Due::after(wait, &self.wall_clock);
    }

    /// The vault couldn't look, so what it knows about the sign-in stays as it is.
    fn note_unknown(&mut self, reason: &'static str) {
        if !std::mem::replace(&mut self.unknown, true) {
            tracing::warn!(target: "claustrum.account", reason, "can't tell whether this computer is signed in to an account; its warnings may be missing");
        }
    }

    /// Take over what `machine.json` says now. Another key or account drops everything
    /// that was read with the old one.
    fn note_sign_in(&mut self, now: Option<SignIn>) {
        let at_start = !std::mem::replace(&mut self.looked, true);
        let identity = |sign_in: &Option<SignIn>| sign_in.as_ref().map(|s| s.identity.clone());
        if !at_start && identity(&self.sign_in) == identity(&now) {
            if let (Some(old), Some(new)) = (&self.sign_in, &now) {
                if self.failing && old.file != new.file {
                    self.due_in(Duration::ZERO);
                }
            }
            self.sign_in = now;
            return;
        }
        self.inbox = Inbox::default();
        self.before = None;
        self.show(None);
        self.failures = 0;
        self.failing = false;
        self.refused = false;
        self.due_in(Duration::ZERO);
        if now.is_none() {
            tracing::debug!(target: "claustrum.account", "not signed in to an account; its warnings aren't read");
        } else if at_start {
            self.due_in(spread(FIRST_READING_SPREAD));
        }
        self.sign_in = now;
    }

    /// Read once, show the result and send the receipts for it. `Err` with the reason when the
    /// sign-in can't be read afterwards; nothing of this reading was shown then.
    async fn reading(&mut self) -> Result<(), &'static str> {
        self.before = Some(self.inbox.clone());
        let outcome = self.read().await;
        // `machine.json` may have changed since the last look. Nothing that the old key
        // or account brought may be shown then.
        let outcome = match sign_in(&self.surface).await {
            Ok(now) => {
                let identity = |s: &SignIn| s.identity.clone();
                if now.as_ref().map(identity) != self.sign_in.as_ref().map(identity) {
                    self.note_sign_in(now);
                    return Ok(());
                }
                self.before = None;
                outcome
            }
            Err(reason) => return Err(reason),
        };
        let failure = match outcome {
            Ok((http, token)) => {
                if std::mem::take(&mut self.failing) {
                    tracing::info!(target: "claustrum.account", "the account's warnings can be read again");
                }
                self.failures = 0;
                self.refused = false;
                let open = self.inbox.open();
                self.show(Some(open));
                self.due_in(if open.total() > 0 {
                    OPEN_INTERVAL
                } else {
                    SHORTEST_INTERVAL + spread(INTERVAL_SPREAD)
                });
                self.send_receipts(http.as_ref(), &token).await;
                return Ok(());
            }
            Err(failure) => failure,
        };
        if failure.reason == NOT_SIGNED_IN {
            // The vault can't use the key of this sign-in, which is like having none. Nobody
            // refused anything, and looking again asks no service.
            if !std::mem::replace(&mut self.failing, true) {
                tracing::debug!(target: "claustrum.account", "the sign-in can't be used; the account's warnings aren't read");
            }
            self.inbox = Inbox::default();
            self.show(None);
            let wait = self.failure_wait();
            self.due_in(wait);
            return Ok(());
        }
        if !std::mem::replace(&mut self.failing, true) {
            tracing::warn!(target: "claustrum.account", status = failure.status, reason = failure.reason, "the account's warnings can't be read; trying again later");
        }
        let gone = GONE.contains(&failure.reason);
        if gone {
            self.inbox = Inbox::default();
            self.show(None);
        } else if self.inbox.seen {
            // Pages that arrived before the failure count: a request in them may be real,
            // and the next reading corrects one that has ended since.
            self.show(Some(self.inbox.open()));
        }
        let refusal = gone || matches!(failure.status, 401 | 403);
        // This reading had a fresh token if the last one was refused.
        let refused_before = self.refused;
        self.refused |= refusal;
        let wait = if gone || (refusal && refused_before) {
            REFUSED_WAIT
        } else if failure.reason == MORE_PAGES {
            // The reading went forward and goes on from there.
            FAILURE_WAITS[0]
        } else {
            let asked = Duration::from_millis(failure.retry_after_ms.unwrap_or(0));
            self.failure_wait().max(asked.min(REFUSED_WAIT))
        };
        self.due_in(wait);
        Ok(())
    }

    /// The next, longer wait after a failure.
    fn failure_wait(&mut self) -> Duration {
        let wait = FAILURE_WAITS[self.failures.min(FAILURE_WAITS.len() - 1)];
        self.failures += 1;
        wait
    }

    /// A token from the cache, or with `fresh` always from a new exchange.
    async fn token(&self, fresh: bool) -> Result<AccountTokenResult, Failure> {
        let minimum_ms = if fresh { u64::MAX } else { 60_000 };
        let exchange = self.surface.shared_exchange(AUDIENCE, minimum_ms, |_| {
            Ok((DAEMON_PRINCIPAL, String::new()))
        });
        timeout(TOKEN_DEADLINE, exchange)
            .await
            .map_err(|_| Failure::new(0, "account_exchange_unavailable"))?
            .map_err(|error| Failure {
                status: error.status,
                reason: error.code,
                retry_after_ms: error.retry_after_ms,
            })
    }

    /// Follow the cursor to an empty page. Returns what the receipts need.
    async fn read(&mut self) -> Result<(Arc<dyn HttpTransport>, AccountTokenResult), Failure> {
        // After a refusal a cached token may be the reason for it.
        let token = self.token(self.refused).await?;
        let http = match &self.surface.account_tokens.transport {
            Some(http) => Arc::clone(http),
            None => {
                Arc::new(ReqwestTransport::new().map_err(|_| Failure::new(0, "no_connection"))?)
            }
        };
        let (mut unfit, mut unknown) = (0_usize, 0_usize);
        // Without the empty page at the end, a request may still be unread.
        let mut outcome = Err(Failure::new(0, MORE_PAGES));
        for _ in 0..MAX_NOTICE_PAGES {
            match self
                .read_page(http.as_ref(), &token, &mut unfit, &mut unknown)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    outcome = Ok(());
                    break;
                }
                Err(failure) => {
                    outcome = Err(failure);
                    break;
                }
            }
        }
        if unfit + unknown > 0 {
            tracing::info!(target: "claustrum.account", unfit, unknown, "account notices skipped");
        }
        if matches!(&outcome, Err(failure) if failure.status == 401)
            && self.inbox.open().total() > 0
        {
            // The inbox answers a revoked key like any bad token. Only the exchange says
            // that the key is gone, and a cached token has skipped it. Without asking, the
            // text would stay until the next reading.
            if let Err(failure) = self.token(true).await {
                if GONE.contains(&failure.reason) {
                    outcome = Err(failure);
                }
            }
        }
        outcome.map(|()| (http, token))
    }

    /// Read the page behind the cursor. Returns whether there may be another one.
    async fn read_page(
        &mut self,
        http: &dyn HttpTransport,
        token: &AccountTokenResult,
        unfit: &mut usize,
        unknown: &mut usize,
    ) -> Result<bool, Failure> {
        let mut url = format!("{NOTICES_URL}?accept={DELETION_KIND}");
        if let Some(cursor) = &self.inbox.cursor {
            url.push_str("&cursor=");
            url.push_str(cursor);
        }
        let bearer = format!("Bearer {}", token.jwt.expose());
        let headers = [("Authorization", bearer.as_str())];
        let reply = http.get_bounded(&url, &headers, MAX_RESPONSE_BODY_BYTES);
        let BoundedHttpResponse {
            status,
            body,
            retry_after_ms,
            ..
        } = match timeout(CALL_DEADLINE, reply).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) | Err(_) => return Err(Failure::new(0, "no_connection")),
        };
        if matches!(status, 400 | 409) && self.inbox.cursor.is_some() {
            // The service replaced this computer's inbox, for example because the key was
            // approved again, and refuses positions in the old one.
            self.inbox = Inbox::default();
            return Ok(true);
        }
        if status != 200 {
            return Err(Failure {
                retry_after_ms,
                ..Failure::new(status, gone(body.as_deref()).unwrap_or("http_status"))
            });
        }
        let page: Value = body
            .and_then(|body| serde_json::from_slice(&body).ok())
            .ok_or_else(|| Failure::new(status, "unreadable_reply"))?;
        let notices = page["notices"]
            .as_array()
            .ok_or_else(|| Failure::new(status, "unreadable_reply"))?;
        self.inbox.seen = true;
        for value in notices {
            let Some(kind) = value["kind"].as_str() else {
                *unfit += 1;
                continue;
            };
            let Some((kind, view)) = Kind::of(kind) else {
                *unknown += 1;
                continue;
            };
            match Notice::read(value, kind, view) {
                Some(notice) => self.inbox.take(notice),
                None => *unfit += 1,
            }
        }
        // The cursor is where to resume, not a sign that more follows: a full last page
        // has one too, so only an empty page ends the reading.
        let next = usable_cursor(&page["cursor"]);
        let more = !notices.is_empty() && next.is_some();
        if next.is_some() {
            self.inbox.cursor = next;
        }
        Ok(more)
    }

    /// Tell the service that this computer shows the open requests. Nothing depends on a
    /// receipt, so one that fails waits for the next reading.
    async fn send_receipts(&mut self, http: &dyn HttpTransport, token: &AccountTokenResult) {
        // A locked or failing vault doesn't show the text, and then there's nothing to
        // confirm yet.
        let text = self.inbox.open().text();
        if text.is_none() || shown_summary(&self.surface) != text {
            return;
        }
        let bearer = format!("Bearer {}", token.jwt.expose());
        let headers = [("Authorization", bearer.as_str())];
        for (operation_id, operation) in &mut self.inbox.operations {
            if !operation.open || operation.receipt_sent {
                continue;
            }
            let url = format!("{NOTICES_URL}/{}/ack", operation.notice_id);
            let body = json!({
                "server_seq": operation.server_seq.to_string(),
                "kind": operation.kind.wire(),
                "operation_id": operation_id,
                "state_version": operation.state_version.to_string(),
            });
            let body = serde_json::to_vec(&body).expect("JSON value");
            let reply = http.post_bounded(
                &url,
                &headers,
                "application/json",
                body,
                MAX_RESPONSE_BODY_BYTES,
            );
            match timeout(CALL_DEADLINE, reply).await {
                Ok(Ok(reply)) => operation.receipt_sent = reply.status == 200,
                Ok(Err(_)) | Err(_) => return,
            }
        }
    }
}

/// The `summary` of the health reply as the supervisor would get it now.
fn shown_summary(surface: &ReadSurface) -> Option<String> {
    match crate::health_report_with_usage(surface) {
        subc_protocol::session::ModuleControlResponse::HealthCheck { summary, .. } => summary,
        _ => None,
    }
}

#[cfg(test)]
#[path = "account_warnings_tests.rs"]
mod tests;
